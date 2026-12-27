/*
 * libresock - ls_tcp_abort and ls_tcp_unlisten tests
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

/* Both ends of conn[0]'s connection are freed, each told once. */
static void both_closed(void)
{
	CHECK(conn[0]->state == LS_TCP_FREE && conn[1]->state == LS_TCP_FREE);
	CHECK(seen[0][LS_TCP_CLOSED] == 1 && seen[1][LS_TCP_CLOSED] == 1);
}

static void test_abort(void)
{
	start();
	flush(1);
	ls_tcp_send(&nif[0], conn[0], data, 4000, 2);
	count[1] = 0;
	ls_tcp_abort(&nif[0], conn[0], 2);
	CHECK(conn[0]->state == LS_TCP_FREE && conn[0]->error == LS_TCP_OK);
	CHECK(count[1] == 1); /* the reset */
	ls_tcp_abort(&nif[0], conn[0], 2);
	CHECK(count[1] == 1 && seen[0][LS_TCP_CLOSED] == 1);
	/* The reset matches what the peer expects, once data is lost. */
	start();
	flush(1);
	ls_tcp_abort(&nif[0], conn[0], 2);
	flush(2);
	both_closed();
	CHECK(conn[1]->error == LS_TCP_RESET);

	/* Before the answer to our SYN there is nothing to reset. */
	start();
	count[1] = 0;
	ls_tcp_abort(&nif[0], conn[0], 2);
	CHECK(count[1] == 0 && seen[0][LS_TCP_CLOSED] == 1);
}

static void test_in_handlers(void)
{
	/* CONNECTED, with data queued by nobody: the peer is reset. */
	start();
	abort_on[0] = LS_TCP_CONNECTED;
	flush(1);
	CHECK(conn[0]->state == LS_TCP_FREE && seen[0][LS_TCP_CLOSED] == 1);
	CHECK(nif[1].tcp[0].state == LS_TCP_FREE);

	/* ACCEPT. */
	start();
	abort_on[1] = LS_TCP_ACCEPT;
	flush(1);
	both_closed();

	/* SENT, with more waiting to go: none of it goes. */
	start();
	flush(1);
	abort_on[0] = LS_TCP_SENT;
	conn[0]->cwnd = 1460;
	ls_tcp_send(&nif[0], conn[0], data, 4000, 2);
	step(1, 0, 2);
	ls_tcp_tick(&nif[1], 2 + LS_TCP_DELACK);
	step(0, 0, 200);
	CHECK(count[1] == 1); /* only the reset */
	flush(200);
	both_closed();

	/*
	 * DATA, then connect again at once.  The FIN in the same segment
	 * must not be reported, to the old connection or the new one.
	 */
	start();
	flush(1);
	CHECK(ls_tcp_listen(&nif[0], 7, handler, NULL) == 0);
	abort_on[1] = LS_TCP_DATA;
	reconnect = 1;
	conn[0]->cwnd = 0; /* hold the data, to go with the FIN */
	ls_tcp_send(&nif[0], conn[0], data, 10, 2);
	conn[0]->cwnd = 4000;
	ls_tcp_close(&nif[0], conn[0], 2);
	{
		/* Put the FIN on the data segment. */
		struct frame *f = &wire[1][head[1]];
		unsigned char *seg = f->data + 34;
		unsigned int sum;

		seg[13] |= 0x01;
		seg[16] = seg[17] = 0;
		sum = ls_checksum_pseudo(nif[0].ip, nif[1].ip, LS_IP_P_TCP, seg,
					 f->len - 34);
		seg[16] = (unsigned char)(sum >> 8);
		seg[17] = (unsigned char)sum;
		count[1] = 1;
	}
	step(1, 0, 2);
	CHECK(again == conn[1] && again->state == LS_TCP_SYN_SENT);
	CHECK(seen[1][LS_TCP_DATA] == 1 && seen[1][LS_TCP_PEER_CLOSED] == 0);
	CHECK(seen[1][LS_TCP_CLOSED] == 1);

	/* PEER_CLOSED. */
	start();
	flush(1);
	abort_on[1] = LS_TCP_PEER_CLOSED;
	ls_tcp_close(&nif[0], conn[0], 2);
	flush(2);
	both_closed();

	/* CLOSED: a second abort does nothing. */
	start();
	flush(1);
	abort_on[1] = LS_TCP_CLOSED;
	ls_tcp_abort(&nif[0], conn[0], 2);
	step(1, 0, 2);
	CHECK(count[0] == 0 && seen[1][LS_TCP_CLOSED] == 1);
}

static void test_unlisten(void)
{
	/* A half-open handshake is reset; the application never sees it. */
	start();
	step(1, 0, 1); /* ARP request */
	step(0, 0, 1); /* ARP reply */
	step(1, 0, 1); /* SYN */
	CHECK(nif[1].tcp[0].state == LS_TCP_SYN_RCVD);
	CHECK(ls_tcp_unlisten(&nif[1], 7, 1) == 0);
	CHECK(nif[1].tcp[0].state == LS_TCP_FREE);
	flush(1);
	CHECK(seen[1][LS_TCP_ACCEPT] == 0 && seen[1][LS_TCP_CLOSED] == 0);
	CHECK(seen[0][LS_TCP_CLOSED] == 1 && conn[0]->state == LS_TCP_FREE);
	CHECK(ls_tcp_unlisten(&nif[1], 7, 1) == -1);
	CHECK(ls_tcp_unlisten(&nif[1], 0, 1) == -1);

	/* Accepted connections stay, new ones are refused. */
	start();
	flush(1);
	CHECK(ls_tcp_unlisten(&nif[1], 7, 1) == 0);
	CHECK(conn[1]->state == LS_TCP_ESTABLISHED);
	conn[0] = ls_tcp_connect(&nif[0], ip1, 7, handler, NULL, 2);
	flush(2);
	CHECK(conn[0]->state == LS_TCP_FREE &&
	      conn[0]->error == LS_TCP_REFUSED);
	CHECK(ls_tcp_listen(&nif[1], 7, handler, NULL) == 0);
}

int main(void)
{
	test_abort();
	test_in_handlers();
	test_unlisten();
	printf("%s\n", bad ? "abort tests failed" : "abort tests passed");
	return bad != 0;
}
