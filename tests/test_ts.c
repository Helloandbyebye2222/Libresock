/*
 * libresock - TCP timestamp tests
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
#include "../src/bytes.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define QUEUE 1024
#define TOTAL 200000

struct frame {
	size_t len;
	unsigned char data[1514];
};

/* wire[i] holds the frames on their way to stack i. */
static struct frame wire[2][QUEUE];
static int head[2], count[2];
static struct ls_netif nif[2];
static struct ls_tcp_conn *conn[2];
static unsigned char got[TOTAL], data[TOTAL];
static size_t got_len, sent_len;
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

static void handler(struct ls_netif *n, struct ls_tcp_conn *c,
		    enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	(void)ctx;
	if (event == LS_TCP_ACCEPT)
		conn[1] = c;
	if (event == LS_TCP_DATA && n == &nif[1])
		got_len +=
			ls_tcp_recv(n, c, got + got_len, TOTAL - got_len, now);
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
	got_len = sent_len = 0;
	ls_tcp_listen(&nif[1], 7, handler, NULL);
	conn[0] = ls_tcp_connect(&nif[0], ip[1], 7, handler, NULL, now);
	flush(now);
}

/* The frame at position i on its way to stack to. */
static struct frame *queued(int to, int i)
{
	return &wire[to][(head[to] + i) % QUEUE];
}

/* Its TCP header length and data length. */
static size_t header_len(const struct frame *f)
{
	return (size_t)(f->data[46] >> 4) * 4;
}

static size_t data_len(const struct frame *f)
{
	return (size_t)get16(f->data + 16) - 20 - header_len(f);
}

static void test_negotiation(void)
{
	const struct frame *f;

	open_pair(1);
	CHECK(conn[0]->ts_ok && conn[1]->ts_ok);
	CHECK(ls_tcp_send(&nif[0], conn[0], data, 5000, 100) == 5000);
	f = queued(1, 0);
	CHECK(header_len(f) == 32 && data_len(f) == 1448 && f->len == 1514);
	/* 1 1 8 10, our clock, then the peer's from its SYN-ACK. */
	CHECK(f->data[54] == 1 && f->data[55] == 1 && f->data[56] == 8 &&
	      f->data[57] == 10);
	CHECK(get32(f->data + 58) == 100 + conn[0]->ts_offset);
	CHECK(get32(f->data + 62) == 1 + conn[1]->ts_offset);
	CHECK(conn[0]->ts_offset != conn[1]->ts_offset);
	flush(120);
	CHECK(got_len == 5000 && memcmp(got, data, 5000) == 0);
}

/* A peer that leaves the option out of its SYN, or has a tiny MSS. */
static void test_without(unsigned int mss, size_t expect)
{
	static const unsigned char ip[4] = { 10, 0, 0, 2 };
	unsigned char *seg;
	size_t len;

	open_pair(1);
	got_len = 0;
	conn[1] = NULL;
	conn[0] = ls_tcp_connect(&nif[0], ip, 7, handler, NULL, 2);
	seg = queued(1, 0)->data + 34;
	len = header_len(queued(1, 0));
	CHECK(len == 44 && seg[34] == 8);
	if (mss != 0)
		put16(seg + 22, mss);
	else
		memset(seg + 32, 1, 12);
	put16(seg + 16, 0);
	put16(seg + 16, ls_checksum_pseudo(nif[0].ip, nif[1].ip, 6, seg, len));
	step(1, 0, 2);
	CHECK(header_len(queued(0, 0)) == 32); /* no option in the SYN-ACK */
	flush(2);
	CHECK(conn[1] != NULL && !conn[0]->ts_ok && !conn[1]->ts_ok);
	CHECK(ls_tcp_send(&nif[1], conn[1], data, 3000, 3) == 3000);
	CHECK(header_len(queued(0, 0)) == 20);
	CHECK(data_len(queued(0, 0)) == expect);
}

/* Data beyond a gap does not change the echo, and there are 3 blocks. */
static void test_gaps(void)
{
	uint32_t before;
	int i;

	open_pair(1);
	conn[0]->cwnd = 20000;
	before = conn[1]->ts_recent;
	CHECK(ls_tcp_send(&nif[0], conn[0], data, 8 * 1448, 500) == 8 * 1448);
	CHECK(count[1] == 8);
	for (i = 0; i < 8; i++)
		step(1, i % 2 == 0, 510);
	CHECK(conn[1]->ooo_count == 4);
	CHECK(conn[1]->ts_recent == before);
	/* The last ACK: timestamp and 3 blocks fill 40 option bytes. */
	CHECK(header_len(queued(0, count[0] - 1)) == 60);
}

/* The lost segment's retransmission still gives a sample. */
static void test_rtt_after_loss(void)
{
	open_pair(1);
	conn[0]->srtt = 0;
	CHECK(ls_tcp_send(&nif[0], conn[0], data, 100, 1000) == 100);
	step(1, 1, 1000); /* lost */
	ls_tcp_tick(&nif[0], 3000);
	CHECK(count[1] == 1);
	conn[1]->quickacks = 1; /* do not wait for the ACK */
	step(1, 0, 3000);
	step(0, 0, 3040);
	/* 40 ms, not 2040: measured from the copy that arrived. */
	CHECK(conn[0]->srtt == 40);
}

/* A probe carries the option too, and still counts as its full size. */
static void test_probe(void)
{
	ls_time_t now = 10;
	int big = 0, i;

	open_pair(1);
	conn[0]->mss = 1000;
	conn[0]->probe_wait = 0;
	conn[0]->cwnd = 20000;
	CHECK(ls_tcp_send(&nif[0], conn[0], data, 30000, now) == 30000);
	CHECK(conn[0]->probe_size == 1460);
	for (i = 0; i < count[1]; i++)
		big += data_len(queued(1, i)) == 1448;
	CHECK(big == 1);
	for (; now < 5000 && got_len < 30000; now += 10) {
		flush(now);
		ls_tcp_tick(&nif[0], now);
	}
	CHECK(got_len == 30000 && memcmp(got, data, 30000) == 0);
	CHECK(conn[0]->mss == 1460 && conn[0]->probe_size == 0);
}

/*
 * Give stack 1 a segment from its peer, in sequence.  tsval is left out
 * if with is 0.  Returns how many frames it answered with.
 */
static int inject(unsigned int flags, int with, uint32_t tsval,
		  const char *text, ls_time_t now)
{
	unsigned char seg[64] = { 0 };
	size_t hlen = with ? 32 : 20, n = strlen(text);

	put16(seg, conn[1]->port);
	put16(seg + 2, conn[1]->local_port);
	put32(seg + 4, conn[1]->rcv_nxt);
	put32(seg + 8, conn[1]->snd_nxt);
	seg[12] = (unsigned char)((hlen / 4) << 4);
	seg[13] = (unsigned char)flags;
	put16(seg + 14, 1000);
	if (with) {
		seg[20] = seg[21] = 1;
		seg[22] = 8;
		seg[23] = 10;
		put32(seg + 24, tsval);
	}
	memcpy(seg + hlen, text, n);
	put16(seg + 16,
	      ls_checksum_pseudo(nif[0].ip, nif[1].ip, 6, seg, hlen + n));
	count[0] = 0;
	ls_tcp_input(&nif[1], nif[0].ip, seg, hlen + n, now);
	return count[0];
}

static void test_paws(void)
{
	uint32_t recent;

	open_pair(1);
	got_len = 0;
	conn[1]->quickacks = 100; /* so each segment may be echoed */
	conn[1]->ts_recent = 5000;
	/* An old duplicate, in window: acknowledged and dropped. */
	CHECK(inject(ACK, 1, 4999, "old", 10) == 1);
	CHECK(got_len == 0 && conn[1]->ts_recent == 5000);
	/* No timestamp: dropped without an answer. */
	CHECK(inject(ACK, 0, 0, "bare", 10) == 0);
	CHECK(got_len == 0);
	/* The same value and a newer one pass. */
	inject(ACK, 1, 5000, "same", 10);
	inject(ACK, 1, 5001, "new", 10);
	CHECK(got_len == 7 && conn[1]->ts_recent == 5001);

	/* Newer across the wrap. */
	conn[1]->ts_recent = 0xfffffff0u;
	inject(ACK, 1, 5, "wrap", 10);
	CHECK(got_len == 11 && conn[1]->ts_recent == 5);

	/* 24 days of silence, and the old value no longer counts. */
	recent = conn[1]->ts_recent - 1;
	inject(ACK, 1, recent, "x", 10 + TS_MAX_IDLE);
	CHECK(got_len == 11);
	inject(ACK, 1, recent, "idle", 11 + TS_MAX_IDLE);
	CHECK(got_len == 15 && conn[1]->ts_recent == recent);

	/* While an ACK is held, the earliest segment's value is echoed. */
	open_pair(1);
	got_len = 0;
	conn[1]->ts_recent = 5000;
	CHECK(inject(ACK, 1, 5001, "one", 10) == 0);
	CHECK(inject(ACK, 1, 5002, "two", 20) == 0);
	CHECK(got_len == 6 && conn[1]->ts_recent == 5001);
}

/* A reset needs no timestamp, or may carry an old one. */
static void test_reset(int with)
{
	open_pair(1);
	conn[1]->ts_recent = 5000;
	inject(RST, with, 1, "", 10);
	CHECK(conn[1]->state == LS_TCP_FREE);
}

/* Later segments overtake an earlier one with an older timestamp. */
static void test_reorder(void)
{
	struct frame first;

	open_pair(1);
	got_len = 0;
	CHECK(ls_tcp_send(&nif[0], conn[0], data, 1448, 100) == 1448);
	first = *queued(1, 0);
	count[1] = 0;
	CHECK(ls_tcp_send(&nif[0], conn[0], data + 1448, 1448, 200) == 1448);
	step(1, 0, 210);
	ls_ether_input(&nif[1], first.data, first.len, 220);
	CHECK(got_len == 2896 && memcmp(got, data, 2896) == 0);
}

int main(void)
{
	int i;

	for (i = 0; i < TOTAL; i++)
		data[i] = (unsigned char)(i * 7 + i / 251);
	test_negotiation();
	test_without(0, 1460);
	test_without(20, 20);
	test_gaps();
	test_rtt_after_loss();
	test_probe();
	test_paws();
	test_reset(0);
	test_reset(1);
	test_reorder();
	printf("%s\n",
	       bad ? "timestamp tests failed" : "timestamp tests passed");
	return bad != 0;
}
