/*
 * libresock - TCP keepalive tests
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

struct frame {
	size_t len;
	unsigned char data[1514];
};

/* wire[i] holds the frames on their way to stack i. */
static struct frame wire[2][QUEUE];
static int head[2], count[2];
static struct ls_netif nif[2];
static struct ls_tcp_conn *conn[2];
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

#define IDLE 7200000

static int closes[2];
static enum ls_tcp_error error[2];
static size_t got;

static void handler(struct ls_netif *n, struct ls_tcp_conn *c,
		    enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	int i = n == &nif[1];
	unsigned char buf[16];

	(void)ctx;
	if (event == LS_TCP_ACCEPT)
		conn[1] = c;
	if (event == LS_TCP_DATA)
		got += ls_tcp_recv(n, c, buf, sizeof(buf), now);
	if (event == LS_TCP_CLOSED) {
		closes[i]++;
		error[i] = c->error;
	}
}

static void open_pair(void)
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
		closes[i] = 0;
	}
	got = 0;
	ls_tcp_listen(&nif[1], 7, handler, NULL);
	conn[0] = ls_tcp_connect(&nif[0], ip[1], 7, handler, NULL, 1);
	flush(1);
}

/* Off unless asked for, and off again with 0. */
static void test_off(void)
{
	open_pair();
	ls_tcp_tick(&nif[0], 10 * IDLE);
	CHECK(count[1] == 0);
	ls_tcp_set_keepalive(conn[0], IDLE, 1);
	ls_tcp_set_keepalive(conn[0], 0, 1);
	ls_tcp_tick(&nif[0], 10 * IDLE);
	CHECK(count[1] == 0);
}

/* A live peer answers every probe, for as long as we care to ask. */
static void test_live(void)
{
	ls_time_t now = 1;
	int i;

	open_pair();
	ls_tcp_set_keepalive(conn[0], IDLE, now);
	ls_tcp_tick(&nif[0], now + IDLE - 1);
	CHECK(count[1] == 0);
	for (i = 0; i < 3 * LS_TCP_KA_PROBES; i++) {
		now += IDLE;
		ls_tcp_tick(&nif[0], now);
		CHECK(count[1] == 1);
		flush(now);
		CHECK(conn[0]->ka_probes == 0);
	}
	CHECK(closes[0] == 0 && closes[1] == 0 && got == 0);
	CHECK(conn[0]->state == LS_TCP_ESTABLISHED);
}

/* Data from the peer puts the probe off. */
static void test_traffic(void)
{
	open_pair();
	ls_tcp_set_keepalive(conn[0], IDLE, 1);
	ls_tcp_send(&nif[1], conn[1], (const unsigned char *)"x", 1, IDLE);
	flush(IDLE);
	ls_tcp_tick(&nif[0], IDLE + LS_TCP_DELACK);
	flush(IDLE + LS_TCP_DELACK);
	ls_tcp_tick(&nif[0], 2 * IDLE - 1);
	CHECK(count[1] == 0);
}

static void test_dead(void)
{
	ls_time_t now = 1 + IDLE;
	int i;

	open_pair();
	ls_tcp_set_keepalive(conn[0], IDLE, 1);
	for (i = 0; i < LS_TCP_KA_PROBES; i++) {
		ls_tcp_tick(&nif[0], now);
		CHECK(count[1] == 1);
		count[1] = 0; /* lost */
		ls_tcp_tick(&nif[0], now + LS_TCP_KA_INTERVAL - 1);
		CHECK(count[1] == 0 && closes[0] == 0);
		now += LS_TCP_KA_INTERVAL;
	}
	ls_tcp_tick(&nif[0], now);
	CHECK(closes[0] == 1 && error[0] == LS_TCP_TIMED_OUT);
	CHECK(conn[0]->state == LS_TCP_FREE && count[1] == 1); /* a reset */
}

/* A peer that has forgotten the connection resets it. */
static void test_reset(void)
{
	open_pair();
	ls_tcp_set_keepalive(conn[0], IDLE, 1);
	ls_tcp_abort(&nif[1], conn[1], 2);
	count[0] = 0; /* its reset is lost */
	ls_tcp_tick(&nif[0], 1 + IDLE);
	flush(1 + IDLE);
	CHECK(closes[0] == 1 && error[0] == LS_TCP_RESET);
}

int main(void)
{
	test_off();
	test_live();
	test_traffic();
	test_dead();
	test_reset();
	printf("%s\n",
	       bad ? "keepalive tests failed" : "keepalive tests passed");
	return bad != 0;
}
