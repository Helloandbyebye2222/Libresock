/*
 * libresock - Nagle's algorithm tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 *
 * Two stacks joined by a wire that the test controls.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/tcp_internal.h"
#include "libresock/checksum.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define QUEUE 1024
#define TOTAL 40000

struct frame {
	size_t len;
	unsigned char data[1514];
};

/* wire[i] holds the frames on their way to stack i. */
static struct frame wire[2][QUEUE];
static int head[2], count[2];
static struct ls_netif nif[2];
static struct ls_tcp_conn *conn[2];
static unsigned char got[TOTAL], data[TOTAL], back[TOTAL];
static size_t got_len, sent_len, back_len;
static int echo;
static int bad;

static int xmit(void *ctx, const unsigned char *frame, size_t len)
{
	int to = !*(int *)ctx;
	struct frame *f;

	if (count[to] == QUEUE)
		return 0;
	f = &wire[to][(head[to] + count[to]++) % QUEUE];
	memcpy(f->data, frame, len);
	f->len = len;
	return 0;
}

/* Take the next frame for stack i and deliver it, unless dropped. */
static int step(int i, int drop, ls_time_t now)
{
	struct frame f;

	if (count[i] == 0)
		return 0;
	f = wire[i][head[i]];
	head[i] = (head[i] + 1) % QUEUE;
	count[i]--;
	if (!drop)
		ls_ether_input(&nif[i], f.data, f.len, now);
	return 1;
}

static void flush(ls_time_t now)
{
	while (step(0, 0, now) || step(1, 0, now))
		;
}

/* Stack 1 keeps what arrives and, if asked, echoes it to stack 0. */
static void handler(struct ls_netif *n, struct ls_tcp_conn *c,
		    enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	(void)ctx;
	if (event == LS_TCP_ACCEPT)
		conn[1] = c;
	if (event != LS_TCP_DATA && event != LS_TCP_SENT)
		return;
	if (n == &nif[0]) {
		back_len += ls_tcp_recv(n, c, back + back_len, TOTAL - back_len,
					now);
		return;
	}
	got_len += ls_tcp_recv(n, c, got + got_len, TOTAL - got_len, now);
	if (echo && sent_len < got_len)
		sent_len += ls_tcp_send(n, c, got + sent_len,
					got_len - sent_len, now);
}

static void open_pair(ls_time_t now)
{
	static const unsigned char mac[2][6] = { { 2, 0, 0, 0, 0, 1 },
						 { 2, 0, 0, 0, 0, 2 } };
	static const unsigned char ip[2][4] = { { 10, 0, 0, 1 },
						{ 10, 0, 0, 2 } };
	static const unsigned char secret[LS_TCP_SECRET_LEN] = { 1 };
	static int id[2] = { 0, 1 };
	int i;

	for (i = 0; i < 2; i++) {
		ls_netif_init(&nif[i], mac[i], ip[i], xmit, &id[i]);
		ls_tcp_set_secret(&nif[i], secret);
		head[i] = count[i] = 0;
	}
	got_len = sent_len = back_len = 0;
	echo = 0;
	ls_tcp_listen(&nif[1], 7, handler, NULL);
	conn[0] = ls_tcp_connect(&nif[0], ip[1], 7, handler, NULL, now);
	flush(now);
}

static void send(size_t len, ls_time_t now)
{
	CHECK(ls_tcp_send(&nif[0], conn[0], data, len, now) == len);
}

static void test_hold(void)
{
	/* The first small write goes, the next ones wait and join. */
	open_pair(1);
	send(10, 10);
	send(10, 10);
	send(10, 10);
	CHECK(count[1] == 1);
	flush(10); /* the peer holds its ACK back */
	CHECK(got_len == 10);
	ls_tcp_tick(&nif[1], 10 + LS_TCP_DELACK);
	flush(10 + LS_TCP_DELACK);
	CHECK(got_len == 30);

	/* The end of a large write does not wait. */
	open_pair(1);
	send(2000, 10);
	CHECK(count[1] == 2);
	/* But a small write after it does. */
	send(10, 10);
	CHECK(count[1] == 2);
}

static void test_off(void)
{
	open_pair(1);
	send(10, 10);
	send(10, 10);
	CHECK(count[1] == 1);
	/* Switching it off sends what was held, and holds no more. */
	ls_tcp_set_nodelay(&nif[0], conn[0], 1, 10);
	CHECK(count[1] == 2);
	send(10, 10);
	CHECK(count[1] == 3);
	/* And back on. */
	ls_tcp_set_nodelay(&nif[0], conn[0], 0, 10);
	send(10, 10);
	CHECK(count[1] == 3);
}

static void test_close(void)
{
	/* Closing sends what was held, ahead of the FIN. */
	open_pair(1);
	send(10, 10);
	send(10, 10);
	ls_tcp_close(&nif[0], conn[0], 10);
	CHECK(count[1] == 3);
	flush(10);
	CHECK(got_len == 20);
}

/* Small writes, echoed back, over a wire that loses some frames. */
static void test_echo(int percent)
{
	ls_time_t now = 1;
	size_t out = 0, n;
	int i, turns;

	srand((unsigned int)percent);
	open_pair(now);
	echo = 1;
	for (turns = 0; turns < 200000 && back_len < TOTAL; turns++) {
		if (conn[0]->state == LS_TCP_FREE)
			break;
		n = TOTAL - out < 100 ? TOTAL - out : 100;
		out += ls_tcp_send(&nif[0], conn[0], data + out, n, now);
		for (i = 0; i < 2; i++)
			while (step(i, rand() % 100 < percent, now))
				;
		now += 10;
		for (i = 0; i < 2; i++) {
			ls_arp_tick(&nif[i], now);
			ls_tcp_tick(&nif[i], now);
		}
	}
	CHECK(back_len == TOTAL && memcmp(back, data, TOTAL) == 0);
}

int main(void)
{
	int i;

	for (i = 0; i < TOTAL; i++)
		data[i] = (unsigned char)(i * 7 + i / 251);
	test_hold();
	test_off();
	test_close();
	test_echo(0);
	test_echo(5);
	test_echo(15);
	printf("%s\n", bad ? "Nagle tests failed" : "Nagle tests passed");
	return bad != 0;
}
