/*
 * libresock - selective acknowledgement tests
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
#define TOTAL 1200000 /* more than the largest buffer */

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

/* The sequence number of the data frame at position i towards stack 1. */
static uint32_t queued_seq(int i)
{
	const unsigned char *p = wire[1][(head[1] + i) % QUEUE].data + 38;

	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

/* Lose two of seven segments: exactly those two are sent again. */
static void test_holes(void)
{
	struct ls_tcp_conn *c;
	uint32_t first;
	int i, resent[7] = { 0 };

	open_pair(1);
	c = conn[0];
	CHECK(c->sack_ok && conn[1] != NULL && conn[1]->sack_ok);
	c->cwnd = 7000;
	c->mss = 1000 + TS_LEN; /* 1000 bytes of data */
	CHECK(ls_tcp_send(&nif[0], c, data, 7000, 2) == 7000);
	CHECK(count[1] == 7);
	first = queued_seq(0);
	for (i = 0; i < 7; i++)
		step(1, i == 0 || i == 2, 3);
	CHECK(conn[1]->ooo_count == 2);
	/* The range that grew last is first. */
	CHECK(conn[1]->ooo[0].start == first + 3000);
	CHECK(conn[1]->ooo[1].start == first + 1000);

	while (count[0] || count[1]) {
		while (step(0, 0, 4))
			;
		for (i = 0; i < count[1]; i++)
			if (wire[1][(head[1] + i) % QUEUE].len > 100)
				resent[(queued_seq(i) - first) / 1000]++;
		while (step(1, 0, 5))
			;
	}
	for (i = 0; i < 7; i++)
		CHECK(resent[i] == (i == 0 || i == 2));
	CHECK(got_len == 7000 && memcmp(got, data, 7000) == 0);
	CHECK(c->sacked_count == 0 && c->snd_una == c->snd_nxt);
}

static void test_scoreboard(void)
{
	struct ls_tcp_conn *c;
	uint32_t base;

	open_pair(1);
	c = conn[0];
	c->cwnd = 7000;
	c->mss = 1000;
	/* Across the wrap of the sequence numbers. */
	base = 0xfffffc00u;
	c->snd_una = base;
	c->snd_nxt = base + 7000;
	CHECK(ls_tcp_sack_add(c, base + 3000, base + 4000) == 1);
	CHECK(ls_tcp_sack_add(c, base + 1000, base + 2000) == 1);
	CHECK(ls_tcp_sack_add(c, base + 3000, base + 4000) == 0);
	CHECK(c->sacked_count == 2 && c->sacked[0].start == base + 1000);
	CHECK(ls_tcp_sack_add(c, base + 2000, base + 3000) == 1);
	CHECK(c->sacked_count == 1 && c->sacked[0].end == base + 4000);
	c->snd_una = base + 1500;
	ls_tcp_sack_trim(c);
	CHECK(c->sacked[0].start == base + 1500);
	c->snd_una = base + 4000;
	ls_tcp_sack_trim(c);
	CHECK(c->sacked_count == 0);
}

/*
 * Connect with the window scale option of our SYN changed: left out if
 * shift is negative.
 */
static void open_scaled(int shift)
{
	struct frame *f;
	unsigned char *seg, mac[6], ip[4];

	open_pair(1);
	/* Start the listener over: ls_netif_init clears the old one. */
	memcpy(mac, nif[1].mac, 6);
	memcpy(ip, nif[1].ip, 4);
	ls_netif_init(&nif[1], mac, ip, xmit, nif[1].ctx);
	ls_tcp_set_secret(&nif[1], nif[0].tcp_secret);
	ls_tcp_listen(&nif[1], 7, handler, NULL);
	head[0] = head[1] = count[0] = count[1] = 0;
	conn[1] = NULL;
	conn[0] = ls_tcp_connect(&nif[0], nif[1].ip, 7, handler, NULL, 1);

	/* MSS, 1 1 4 2, 1 3 3 shift, then the timestamp. */
	f = &wire[1][head[1]];
	seg = f->data + 34;
	CHECK(seg[12] == 0xb0 && seg[29] == 3 && seg[31] == LS_TCP_WSCALE);
	if (shift < 0)
		memset(seg + 29, 1, 3);
	else
		seg[31] = (unsigned char)shift;
	seg[16] = seg[17] = 0;
	{
		unsigned int sum = ls_checksum_pseudo(nif[0].ip, nif[1].ip,
						      LS_IP_P_TCP, seg, 44);

		seg[16] = (unsigned char)(sum >> 8);
		seg[17] = (unsigned char)sum;
	}
	step(1, 0, 1);
}

static void test_scaling(void)
{
	open_pair(1);
	CHECK(conn[0]->wscale_ok && conn[1]->wscale_ok);
	CHECK(conn[0]->snd_shift == LS_TCP_WSCALE);
	CHECK(conn[1]->snd_shift == LS_TCP_WSCALE);
	/* The handshake's last ACK is scaled: the whole buffer. */
	CHECK(conn[1]->snd_wnd == (LS_TCP_WINDOW >> LS_TCP_WSCALE)
					  << LS_TCP_WSCALE);

	/* Without the option neither side scales. */
	open_scaled(-1);
	flush(2);
	CHECK(conn[1] != NULL && !conn[0]->wscale_ok && !conn[1]->wscale_ok);
	CHECK(conn[0]->snd_wnd <= 0xffff && conn[1]->snd_wnd <= 0xffff);

	/* Too large a shift counts as 14. */
	open_scaled(20);
	CHECK(nif[1].tcp_syn[0].snd_shift == 14);
}

/* A full buffer in flight, every other segment of the first 30 lost. */
static void test_many_holes(void)
{
	ls_time_t now = 2;
	int i;

	open_pair(1);
	conn[0]->cwnd = LS_TCP_SNDBUF;
	sent_len = ls_tcp_send(&nif[0], conn[0], data, LS_TCP_SNDBUF, now);
	for (i = 0; count[1] > 0; i++)
		step(1, i < 30 && i % 2 == 0, now);
	for (; now < 60000 && got_len < sent_len; now += 10) {
		flush(now);
		ls_tcp_tick(&nif[0], now);
	}
	CHECK(got_len == sent_len && memcmp(got, data, got_len) == 0);
}

/* A transfer over a wire that loses some frames, both ways. */
static void test_loss(int percent)
{
	ls_time_t now = 1;
	int i, turns;

	srand((unsigned int)percent);
	open_pair(now);
	for (turns = 0; turns < 200000 && got_len < TOTAL; turns++) {
		if (conn[0]->state == LS_TCP_FREE)
			break;
		sent_len += ls_tcp_send(&nif[0], conn[0], data + sent_len,
					TOTAL - sent_len, now);
		for (i = 0; i < 2; i++)
			while (step(i, rand() % 100 < percent, now))
				;
		now += 10;
		for (i = 0; i < 2; i++) {
			ls_arp_tick(&nif[i], now);
			ls_tcp_tick(&nif[i], now);
		}
	}
	CHECK(got_len == TOTAL && memcmp(got, data, TOTAL) == 0);
}

int main(void)
{
	int i;

	for (i = 0; i < TOTAL; i++)
		data[i] = (unsigned char)(i * 7 + i / 251);
	test_holes();
	test_scoreboard();
	test_scaling();
	test_many_holes();
	test_loss(5);
	test_loss(15);
	printf("%s\n", bad ? "SACK tests failed" : "SACK tests passed");
	return bad != 0;
}
