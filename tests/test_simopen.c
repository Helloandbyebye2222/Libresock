/*
 * libresock - TCP simultaneous open tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 *
 * Two stacks that connect to each other, over a wire the test controls.
 */
#include <stdio.h>
#include <string.h>

#include "../src/tcp_internal.h"
#include "../src/bytes.h"
#include "libresock/checksum.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define QUEUE 16

struct frame {
	size_t len;
	unsigned char data[1514];
};

/* wire[i] holds the frames on their way to stack i. */
static struct frame wire[2][QUEUE];
static int head[2], count[2];
static struct ls_netif nif[2];
static struct ls_tcp_conn *conn[2];
static int connects[2], accepts, closed[2], bad;
static enum ls_tcp_error error[2];
static char got[2][8];

static int xmit(void *ctx, const unsigned char *frame, size_t len)
{
	int to = !*(int *)ctx;
	struct frame *f;

	/* ARP is answered in advance. */
	if (get16(frame + 12) != LS_ETH_P_IP || count[to] == QUEUE)
		return 0;
	f = &wire[to][(head[to] + count[to]++) % QUEUE];
	memcpy(f->data, frame, len);
	f->len = len;
	return 0;
}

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
	int busy = 1;

	while (busy)
		busy = step(0, 0, now) + step(1, 0, now);
}

static void handler(struct ls_netif *n, struct ls_tcp_conn *c,
		    enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	int i = n == &nif[1];

	(void)ctx;
	if (event == LS_TCP_CONNECTED)
		connects[i]++;
	if (event == LS_TCP_ACCEPT)
		accepts++;
	if (event == LS_TCP_CLOSED) {
		closed[i]++;
		error[i] = c->error;
	}
	if (event == LS_TCP_DATA)
		ls_tcp_recv(n, c, (unsigned char *)got[i], sizeof(got[i]), now);
}

/* Each connects to the port the other will use, and the SYNs cross. */
static void open_both(void)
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
		nif[i].arp.entry[0].used = 1;
		memcpy(nif[i].arp.entry[0].ip, ip[!i], 4);
		memcpy(nif[i].arp.entry[0].mac, mac[!i], 6);
		nif[i].tcp_port = 49999 + i;
		head[i] = count[i] = connects[i] = closed[i] = 0;
		memset(got[i], 0, sizeof(got[i]));
	}
	accepts = 0;
	for (i = 0; i < 2; i++) {
		conn[i] = ls_tcp_connect(&nif[i], ip[!i], 50000 + !i, handler,
					 NULL, 1);
		CHECK(conn[i] != NULL && conn[i]->local_port == 50000u + i);
	}
	CHECK(count[0] == 1 && count[1] == 1);
}

static void check_open(void)
{
	int i;

	for (i = 0; i < 2; i++) {
		CHECK(conn[i]->state == LS_TCP_ESTABLISHED);
		CHECK(connects[i] == 1 && closed[i] == 0);
		CHECK(conn[i]->sack_ok && conn[i]->wscale_ok);
		CHECK(conn[i]->ts_ok);
	}
	CHECK(accepts == 0);
}

static void test_open(void)
{
	int i;

	open_both();
	step(0, 0, 2);
	step(1, 0, 2);
	CHECK(conn[0]->state == LS_TCP_SYN_RCVD);
	CHECK(conn[1]->state == LS_TCP_SYN_RCVD);
	flush(3);
	check_open();
	for (i = 0; i < 2; i++)
		CHECK(ls_tcp_send(&nif[i], conn[i],
				  (const unsigned char *)(i ? "two" : "one"), 3,
				  4) == 3);
	flush(5);
	CHECK(strcmp(got[0], "two") == 0 && strcmp(got[1], "one") == 0);
	ls_tcp_close(&nif[0], conn[0], 6);
	flush(7);
	ls_tcp_close(&nif[1], conn[1], 8);
	flush(9);
	CHECK(closed[0] == 1 && closed[1] == 1);
}

/* Lose the SYN-ACK to stack 0, to stack 1, or both. */
static void test_loss(void)
{
	int lose, i;
	ls_time_t now;

	for (lose = 1; lose <= 3; lose++) {
		open_both();
		step(0, 0, 2);
		step(1, 0, 2);
		for (i = 0; i < 2; i++)
			step(i, lose >> i & 1, 3);
		flush(3);
		for (now = 100; now < 10000; now += 100) {
			ls_tcp_tick(&nif[0], now);
			ls_tcp_tick(&nif[1], now);
			flush(now);
		}
		check_open();
	}
}

/* Stack 0 is left in SYN-RCVD, with its peer's SYN-ACK not delivered. */
static void half_open(void)
{
	open_both();
	step(0, 0, 2);
	CHECK(conn[0]->state == LS_TCP_SYN_RCVD);
}

/* Give stack 0 a segment from the peer with these numbers. */
static void inject(unsigned int flags, uint32_t seq, uint32_t ack)
{
	unsigned char seg[20] = { 0 };

	put16(seg, 50001);
	put16(seg + 2, 50000);
	put32(seg + 4, seq);
	put32(seg + 8, ack);
	seg[12] = 5 << 4;
	seg[13] = (unsigned char)flags;
	put16(seg + 14, 1000);
	put16(seg + 16, ls_checksum_pseudo(nif[1].ip, nif[0].ip, 6, seg, 20));
	ls_tcp_input(&nif[0], nif[1].ip, seg, 20, 3);
}

static void test_failures(void)
{
	ls_time_t now;

	/* A SYN-ACK acknowledging the wrong number is reset. */
	half_open();
	count[1] = 0;
	inject(0x12, conn[0]->rcv_nxt - 1, conn[0]->snd_nxt + 5);
	CHECK(conn[0]->state == LS_TCP_SYN_RCVD && count[1] == 1);
	/* With the wrong sequence number it does not connect. */
	inject(0x12, conn[0]->rcv_nxt + 9, conn[0]->snd_nxt);
	CHECK(conn[0]->state == LS_TCP_SYN_RCVD && connects[0] == 0);

	inject(0x04, conn[0]->rcv_nxt, 0);
	CHECK(conn[0]->state == LS_TCP_FREE);
	CHECK(closed[0] == 1 && error[0] == LS_TCP_REFUSED);

	half_open();
	for (now = 100; now < 2000000; now += 500) {
		ls_tcp_tick(&nif[0], now);
		count[1] = 0;
	}
	CHECK(conn[0]->state == LS_TCP_FREE);
	CHECK(closed[0] == 1 && error[0] == LS_TCP_TIMED_OUT);

	half_open();
	ls_tcp_close(&nif[0], conn[0], 3);
	CHECK(conn[0]->state == LS_TCP_FREE && closed[0] == 1);
}

int main(void)
{
	test_open();
	test_loss();
	test_failures();
	if (bad)
		return 1;
	printf("test_simopen: ok\n");
	return 0;
}
