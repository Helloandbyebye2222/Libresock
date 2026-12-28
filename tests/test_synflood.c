/*
 * libresock - SYN queue and SYN cookie tests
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

static const unsigned char ip1[4] = { 10, 0, 0, 2 };
static const unsigned char data[4000];
static int seen[2][LS_TCP_CLOSED + 1];
static int abort_on[2]; /* the event to abort on, or -1 */
static int reconnect;	/* and then connect again at once */
static struct ls_tcp_conn *again;

static void handler(struct ls_netif *n, struct ls_tcp_conn *c,
		    enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	int i = n == &nif[1];

	(void)ctx;
	seen[i][event]++;
	if (event == LS_TCP_ACCEPT)
		conn[1] = c;
	if ((int)event != abort_on[i])
		return;
	ls_tcp_abort(n, c, now);
	if (reconnect) {
		reconnect = 0;
		again = ls_tcp_connect(n, nif[!i].ip, 7, handler, NULL, now);
	}
}

/* Start a connection; nothing has been delivered yet. */
static void start(void)
{
	static const unsigned char mac[2][6] = { { 2, 0, 0, 0, 0, 1 },
						 { 2, 0, 0, 0, 0, 2 } };
	static const unsigned char ip0[4] = { 10, 0, 0, 1 };
	static const unsigned char secret[LS_TCP_SECRET_LEN] = { 1 };
	static int id[2] = { 0, 1 };
	int i;

	for (i = 0; i < 2; i++) {
		ls_netif_init(&nif[i], mac[i], i ? ip1 : ip0, xmit, &id[i]);
		ls_tcp_set_secret(&nif[i], secret);
		head[i] = count[i] = 0;
		abort_on[i] = -1;
	}
	memset(seen, 0, sizeof(seen));
	reconnect = 0;
	conn[1] = again = NULL;
	ls_tcp_listen(&nif[1], 7, handler, NULL);
	conn[0] = ls_tcp_connect(&nif[0], ip1, 7, handler, NULL, 1);
}

static const unsigned char ip0[4] = { 10, 0, 0, 1 };

/* A bare segment from stack 0's address to port 7 of stack 1. */
static void forge(unsigned int sport, unsigned int flags, uint32_t seq,
		  uint32_t ack, ls_time_t now)
{
	unsigned char seg[24];

	memset(seg, 0, sizeof(seg));
	seg[0] = (unsigned char)(sport >> 8);
	seg[1] = (unsigned char)sport;
	seg[3] = 7;
	seg[4] = (unsigned char)(seq >> 24);
	seg[5] = (unsigned char)(seq >> 16);
	seg[6] = (unsigned char)(seq >> 8);
	seg[7] = (unsigned char)seq;
	seg[8] = (unsigned char)(ack >> 24);
	seg[9] = (unsigned char)(ack >> 16);
	seg[10] = (unsigned char)(ack >> 8);
	seg[11] = (unsigned char)ack;
	seg[12] = 0x60;
	seg[13] = (unsigned char)flags;
	seg[14] = 0x20;
	seg[20] = 2; /* MSS 1460 */
	seg[21] = 4;
	seg[22] = 0x05;
	seg[23] = 0xb4;
	{
		unsigned int sum = ls_checksum_pseudo(ip0, ip1, LS_IP_P_TCP,
						      seg, sizeof(seg));

		seg[16] = (unsigned char)(sum >> 8);
		seg[17] = (unsigned char)sum;
	}
	ls_tcp_input(&nif[1], ip0, seg, sizeof(seg), now);
}

static int queued(void)
{
	int i, n = 0;

	for (i = 0; i < LS_TCP_ALL_SYNS; i++)
		n += nif[1].tcp_syn[i].used;
	return n;
}

static int connections(void)
{
	int i, n = 0;

	for (i = 0; i < LS_TCP_CONNS; i++)
		n += nif[1].tcp[i].state != LS_TCP_FREE;
	return n;
}

static void flood(unsigned int n, ls_time_t now)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		forge(2000 + i, SYN, 100 + i, 0, now);
	count[0] = 0; /* nobody answers the SYN-ACKs */
}

/*
 * Drop the client's entry from the queue, as more SYNs would, so that
 * only its cookie is left.
 */
static void forget_client(void)
{
	int i;

	for (i = 0; i < LS_TCP_ALL_SYNS; i++)
		if (nif[1].tcp_syn[i].port == conn[0]->local_port)
			nif[1].tcp_syn[i].used = 0;
}

/* A listener and a client whose SYN has not left the wire yet. */
static void begin(void)
{
	start();
	/* Resolve ARP first, so that no SYN-ACK waits for it. */
	flush(1);
	ls_tcp_abort(&nif[0], conn[0], 1);
	flush(1);
	memset(seen, 0, sizeof(seen));
	conn[1] = NULL;
}

static void connect_client(ls_time_t now)
{
	conn[0] = ls_tcp_connect(&nif[0], ip1, 7, handler, NULL, now);
}

static void test_queue(void)
{
	begin();
	flood(3, 10);
	CHECK(queued() == 3 && connections() == 0);
	/* Sent again with backoff, then forgotten. */
	ls_tcp_tick(&nif[1], 1009);
	CHECK(count[0] == 0);
	ls_tcp_tick(&nif[1], 1010);
	CHECK(count[0] == 3);
	{
		ls_time_t t;

		for (t = 2000; t <= 60000; t += 50)
			ls_tcp_tick(&nif[1], t);
	}
	CHECK(queued() == 0 && seen[1][LS_TCP_CLOSED] == 0);
	/* A reset removes an entry, but only with the right number. */
	begin();
	flood(1, 10);
	forge(2000, RST, 999, 0, 11);
	CHECK(queued() == 1);
	forge(2000, RST, 101, 0, 11);
	CHECK(queued() == 0);
	/* So does ls_tcp_unlisten, which tells the peer. */
	begin();
	flood(2, 10);
	ls_tcp_unlisten(&nif[1], 7, 11);
	CHECK(queued() == 0 && count[0] == 2);
}

/* The client gets through a flood, and keeps its options. */
static void test_flood(ls_time_t delay, int forgotten)
{
	begin();
	flood(LS_TCP_SYNS * 4, 10);
	CHECK(queued() == LS_TCP_ALL_SYNS && connections() == 0);
	connect_client(20);
	while (step(1, 0, 20)) /* the SYN */
		;
	if (forgotten)
		forget_client();
	flush(20 + delay);
	CHECK(seen[0][LS_TCP_CONNECTED] == 1 && seen[1][LS_TCP_ACCEPT] == 1);
	CHECK(conn[1] != NULL && conn[1]->state == LS_TCP_ESTABLISHED);
	CHECK(conn[1]->sack_ok && conn[1]->wscale_ok && conn[1]->ts_ok);
	CHECK(conn[1]->snd_shift == LS_TCP_WSCALE);
	CHECK(conn[1]->peer_mss == 1460);
	CHECK(queued() == LS_TCP_ALL_SYNS - 1);
	ls_tcp_send(&nif[0], conn[0], data, 4000, 20 + delay);
	flush(20 + delay);
	CHECK(conn[1]->rcv_len == 4000);
}

/* Without a cookie sent, or once it is old, an ACK gets a reset. */
static void test_bad_cookie(void)
{
	begin();
	forge(3000, ACK, 500, 12345, 10);
	CHECK(connections() == 0 && count[0] == 1);
	/* A guess while cookies are in use. */
	begin();
	flood(LS_TCP_SYNS + 1, 10);
	forge(3000, ACK, 500, 12345, 11);
	CHECK(connections() == 0 && count[0] == 1);
	/* A real cookie, returned too late. */
	begin();
	flood(LS_TCP_SYNS, 10);
	connect_client(20);
	while (step(1, 0, 20))
		;
	forget_client();
	flush(20 + 3 * (ls_time_t)LS_TCP_COOKIE_SLOT);
	CHECK(seen[1][LS_TCP_ACCEPT] == 0 && connections() == 0);
	CHECK(seen[0][LS_TCP_CLOSED] == 1);
}

/*
 * A cookie client whose final ACK is lost.  Leaves it connected and the
 * server knowing nothing.
 */
static void lose_cookie_ack(void)
{
	begin();
	flood(LS_TCP_SYNS, 10);
	connect_client(20);
	while (step(1, 0, 20)) /* the SYN */
		;
	while (step(0, 0, 20)) /* the SYN-ACK */
		;
	while (step(1, 1, 20)) /* the ACK */
		;
	forget_client();
	CHECK(seen[0][LS_TCP_CONNECTED] == 1 && connections() == 0);
}

/* Call tick for the client until it has had time to send again. */
static void client_waits(ls_time_t from, ls_time_t to)
{
	ls_time_t t;

	for (t = from; t <= to; t += 50) {
		ls_tcp_tick(&nif[0], t);
		flush(t);
	}
}

/* Data from the client makes up for the lost ACK. */
static void test_lost_ack(void)
{
	lose_cookie_ack();
	ls_tcp_send(&nif[0], conn[0], data, 10, 30);
	flush(30);
	CHECK(seen[1][LS_TCP_ACCEPT] == 1 && conn[1] != NULL);
	CHECK(conn[1] != NULL && conn[1]->rcv_len == 10);
}

/*
 * The first data segment is lost too.  What follows it cannot pass the
 * cookie check, but must not be reset: the first one will come again.
 */
static void test_out_of_order(void)
{
	lose_cookie_ack();
	ls_tcp_send(&nif[0], conn[0], data, 4000, 30);
	CHECK(count[1] > 1);
	step(1, 1, 30);
	flush(30);
	CHECK(seen[0][LS_TCP_CLOSED] == 0 && connections() == 0);
	client_waits(50, 10000);
	CHECK(seen[0][LS_TCP_CLOSED] == 0 && seen[1][LS_TCP_ACCEPT] == 1);
	CHECK(conn[1] != NULL && conn[1]->rcv_len == 4000);
}

/* The same when the client closes at once and its FIN arrives first. */
static void test_early_fin(void)
{
	lose_cookie_ack();
	ls_tcp_send(&nif[0], conn[0], data, 10, 30);
	ls_tcp_close(&nif[0], conn[0], 30);
	step(1, 1, 30); /* the data, leaving the FIN */
	CHECK(count[1] == 1);
	flush(30);
	CHECK(seen[0][LS_TCP_CLOSED] == 0 && connections() == 0);
	client_waits(50, 10000);
	CHECK(seen[1][LS_TCP_ACCEPT] == 1);
	CHECK(conn[1] != NULL && conn[1]->rcv_len == 10);
}

/*
 * The limit that remains: once forgotten, a client that waits for us to
 * speak first has nothing to send again.  When cookies are old, its data
 * is reset.
 */
static void test_server_speaks_first(void)
{
	ls_time_t late = 3 * (ls_time_t)LS_TCP_COOKIE_SLOT;

	lose_cookie_ack();
	client_waits(50, 60000);
	CHECK(seen[1][LS_TCP_ACCEPT] == 0 && connections() == 0);
	CHECK(seen[0][LS_TCP_CLOSED] == 0);
	ls_tcp_send(&nif[0], conn[0], data, 10, late);
	flush(late);
	CHECK(seen[0][LS_TCP_CLOSED] == 1 && connections() == 0);
}

/*
 * While the handshake is still queued, the SYN-ACK comes again and the
 * client answers, without having anything to say.
 */
static void test_resent_synack(void)
{
	begin();
	flood(LS_TCP_SYNS, 10);
	connect_client(20);
	while (step(1, 0, 20)) /* the SYN */
		;
	while (step(0, 0, 20)) /* the SYN-ACK */
		;
	while (step(1, 1, 20)) /* the ACK */
		;
	CHECK(queued() == LS_TCP_SYNS + 1 && connections() == 0);
	ls_tcp_tick(&nif[1], 1020);
	flush(1020);
	CHECK(seen[1][LS_TCP_ACCEPT] == 1 && conn[1] != NULL);
}

/* New SYNs replace rolling entries only, and their cookies still work. */
static void test_rolling(void)
{
	uint32_t iss = 0;
	int i, kept = 0;

	begin();
	flood(LS_TCP_SYNS, 10);
	connect_client(20);
	while (step(1, 0, 20)) /* the SYN */
		;
	while (step(0, 0, 20)) /* the SYN-ACK */
		;
	while (step(1, 1, 20)) /* the ACK */
		;
	for (i = 0; i < LS_TCP_ROLLING_SYNS * 16; i++)
		forge(10000 + i, SYN, 1, 0, 30);
	count[0] = 0;
	CHECK(queued() == LS_TCP_ALL_SYNS);
	for (i = 0; i < LS_TCP_SYNS; i++)
		kept += nif[1].tcp_syn[i].port == 2000 + (unsigned int)i;
	CHECK(kept == LS_TCP_SYNS);
	for (i = 0; i < LS_TCP_ALL_SYNS; i++)
		CHECK(nif[1].tcp_syn[i].port != conn[0]->local_port);
	ls_tcp_send(&nif[0], conn[0], data, 10, 40);
	flush(40);
	CHECK(seen[1][LS_TCP_ACCEPT] == 1 && conn[1] != NULL);
	CHECK(conn[1] != NULL && conn[1]->rcv_len == 10);

	/* A new SYN for a rolling entry gets a cookie too. */
	begin();
	flood(LS_TCP_SYNS, 10);
	forge(5000, SYN, 1, 0, 20);
	forge(5000, SYN, 9, 0, 20);
	for (i = 0; i < LS_TCP_ALL_SYNS; i++) {
		if (nif[1].tcp_syn[i].port == 5000) {
			iss = nif[1].tcp_syn[i].iss;
			nif[1].tcp_syn[i].used = 0;
		}
	}
	forge(5000, ACK, 10, iss + 1, 30);
	CHECK(connections() == 1);
}

/* With every connection taken, a handshake waits in the queue. */
static void test_full_table(void)
{
	int i;

	begin();
	connect_client(20);
	while (step(1, 0, 20)) /* the SYN */
		;
	for (i = 0; i < LS_TCP_CONNS; i++)
		if (nif[1].tcp[i].state == LS_TCP_FREE)
			nif[1].tcp[i].state = LS_TCP_CLOSE_WAIT;
	flush(30);
	CHECK(seen[1][LS_TCP_ACCEPT] == 0 && queued() == 1);
	/* A new SYN is ignored meanwhile. */
	forge(3000, SYN, 1, 0, 30);
	CHECK(queued() == 1 && count[0] == 0);
	memset(nif[1].tcp, 0, sizeof(nif[1].tcp));
	ls_tcp_send(&nif[0], conn[0], data, 10, 40);
	flush(40);
	CHECK(seen[1][LS_TCP_ACCEPT] == 1 && queued() == 0);
	CHECK(conn[1]->rcv_len == 10);
}

int main(void)
{
	test_queue();
	test_flood(0, 0);
	test_flood(0, 1);
	test_flood(LS_TCP_COOKIE_SLOT, 1); /* from the slot before */
	test_bad_cookie();
	test_lost_ack();
	test_out_of_order();
	test_early_fin();
	test_server_speaks_first();
	test_resent_synack();
	test_rolling();
	test_full_table();
	if (bad)
		return 1;
	puts("SYN flood tests passed");
	return 0;
}
