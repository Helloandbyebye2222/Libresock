/*
 * libresock - ICMP error tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 *
 * Two stacks joined by a wire.  The test turns a frame left on the wire
 * into the ICMP error that a router might send back about it.
 */
#include <stdio.h>
#include <string.h>

#include "../src/bytes.h"
#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/icmp.h"
#include "libresock/ip.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define QUEUE	64
#define QUOTE	28 /* IPv4 header and 8 bytes */
#define UNREACH 3

struct frame {
	size_t len;
	unsigned char data[1514];
};

static struct frame wire[2][QUEUE];
static int head[2], count[2];
static struct ls_netif nif[2];
static const unsigned char ip[2][4] = { { 10, 0, 0, 1 }, { 10, 0, 0, 2 } };
static unsigned char quote[QUOTE]; /* of the last packet taken */
static int closed, errors, bad;
static enum ls_tcp_error why;
static enum ls_udp_error udp_why;
static struct ls_udp_peer udp_peer;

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

static void flush(ls_time_t now)
{
	int i;

	while (count[0] || count[1]) {
		for (i = 0; i < 2; i++) {
			struct frame f;

			if (count[i] == 0)
				continue;
			f = wire[i][head[i]];
			head[i] = (head[i] + 1) % QUEUE;
			count[i]--;
			ls_ether_input(&nif[i], f.data, f.len, now);
		}
	}
}

/* Lose what is on the wire, keeping a quote of the first packet. */
static void take(void)
{
	CHECK(count[1] > 0);
	memcpy(quote, wire[1][head[1]].data + 14, QUOTE);
	count[0] = count[1] = 0;
}

/* Deliver to stack 0 an error quoting len bytes of q. */
static void icmp(unsigned int type, unsigned int code, const unsigned char *q,
		 size_t len, ls_time_t now)
{
	unsigned char msg[8 + QUOTE];

	memset(msg, 0, sizeof(msg));
	msg[0] = (unsigned char)type;
	msg[1] = (unsigned char)code;
	memcpy(msg + 8, q, len);
	put16(msg + 2, ls_checksum(msg, 8 + len));
	ls_icmp_input(&nif[0], ip[1], msg, 8 + len, now);
}

/* Errors quoting something that is not quite our packet. */
static void forged(unsigned int code, ls_time_t now)
{
	/* version, header length, fragment, protocol, addresses, ports */
	static const int at[] = { 0, 0, 7, 9, 12, 16, 21, 23 };
	static const int flip[] = { 0x20, 0x0f, 1, 0x40, 1, 1, 1, 1 };
	unsigned char q[QUOTE];
	size_t i;

	for (i = 0; i < sizeof(at) / sizeof(at[0]); i++) {
		memcpy(q, quote, QUOTE);
		q[at[i]] ^= flip[i];
		icmp(UNREACH, code, q, QUOTE, now);
	}
	for (i = 0; i < QUOTE; i++)
		icmp(UNREACH, code, quote, i, now);
}

static void udp_data(struct ls_netif *n, const struct ls_udp_peer *peer,
		     const unsigned char *data, size_t len, ls_time_t now,
		     void *ctx)
{
	(void)n, (void)peer, (void)data, (void)len, (void)now, (void)ctx;
}

static void udp_error(struct ls_netif *n, const struct ls_udp_peer *peer,
		      enum ls_udp_error error, ls_time_t now, void *ctx)
{
	(void)n, (void)now, (void)ctx;
	errors++;
	udp_why = error;
	udp_peer = *peer;
}

static void handler(struct ls_netif *n, struct ls_tcp_conn *c,
		    enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	(void)n, (void)now, (void)ctx;
	if (event == LS_TCP_CLOSED && n == &nif[0]) {
		closed++;
		why = c->error;
	}
}

static void start(void)
{
	static const unsigned char mac[2][6] = { { 2, 0, 0, 0, 0, 1 },
						 { 2, 0, 0, 0, 0, 2 } };
	static const unsigned char secret[LS_TCP_SECRET_LEN] = { 1 };
	static int id[2] = { 0, 1 };
	int i;

	for (i = 0; i < 2; i++) {
		ls_netif_init(&nif[i], mac[i], ip[i], xmit, &id[i]);
		ls_tcp_set_secret(&nif[i], secret);
		head[i] = count[i] = 0;
	}
	closed = errors = 0;
	/* Resolve ARP, with a datagram to a port that is not there. */
	ls_udp_send(&nif[0], ip[1], 5000, 9, NULL, 0, 1);
	flush(1);
}

static void test_udp(void)
{
	start();
	CHECK(ls_udp_set_error_handler(&nif[0], 5000, udp_error) == -1);
	CHECK(ls_udp_set_error_handler(&nif[0], 0, udp_error) == -1);
	CHECK(ls_udp_bind(&nif[0], 5000, udp_data, NULL) == 0);
	CHECK(ls_udp_set_error_handler(&nif[0], 5000, udp_error) == 0);
	/* A closed port on a real peer. */
	ls_udp_send(&nif[0], ip[1], 5000, 9, NULL, 0, 2);
	flush(2);
	CHECK(errors == 1 && udp_why == LS_UDP_PORT_UNREACHABLE);
	CHECK(udp_peer.port == 9 && udp_peer.local_port == 5000);
	CHECK(memcmp(udp_peer.ip, ip[1], 4) == 0);

	ls_udp_send(&nif[0], ip[1], 5000, 9, NULL, 0, 3);
	take();
	icmp(UNREACH, 0, quote, QUOTE, 3);
	icmp(UNREACH, 1, quote, QUOTE, 3);
	CHECK(errors == 3 && udp_why == LS_UDP_HOST_UNREACHABLE);
	/* Ignored: other errors, and quotes that are not ours. */
	icmp(UNREACH, 13, quote, QUOTE, 3);
	icmp(11, 0, quote, QUOTE, 3);
	{
		unsigned char q[QUOTE];

		memcpy(q, quote, QUOTE);
		q[12] ^= 1; /* source address */
		icmp(UNREACH, 3, q, QUOTE, 3);
		memcpy(q, quote, QUOTE);
		q[21] ^= 1; /* source port */
		icmp(UNREACH, 3, q, QUOTE, 3);
		memcpy(q, quote, QUOTE);
		q[7] = 1; /* not the first fragment */
		icmp(UNREACH, 3, q, QUOTE, 3);
		memcpy(q, quote, QUOTE);
		q[0] = 0x4f; /* a header longer than the quote */
		icmp(UNREACH, 3, q, QUOTE, 3);
	}
	{
		size_t i;

		for (i = 0; i < QUOTE; i++)
			icmp(UNREACH, 3, quote, i, 3);
	}
	CHECK(errors == 3);
	/* A new binding starts without the handler. */
	ls_udp_unbind(&nif[0], 5000);
	ls_udp_bind(&nif[0], 5000, udp_data, NULL);
	icmp(UNREACH, 3, quote, QUOTE, 3);
	CHECK(errors == 3);
}

/* A connection attempt whose SYN is lost. */
static struct ls_tcp_conn *attempt(void)
{
	struct ls_tcp_conn *c;

	start();
	ls_tcp_listen(&nif[1], 7, handler, NULL);
	c = ls_tcp_connect(&nif[0], ip[1], 7, handler, NULL, 2);
	take();
	return c;
}

static void run_out(void)
{
	ls_time_t t;

	for (t = 100; t < 2000000 && !closed; t += 100) {
		ls_tcp_tick(&nif[0], t);
		count[0] = count[1] = 0;
	}
}

static void test_connecting(void)
{
	struct ls_tcp_conn *c;

	attempt();
	icmp(UNREACH, 3, quote, QUOTE, 3);
	CHECK(closed == 1 && why == LS_TCP_REFUSED);
	attempt();
	icmp(UNREACH, 2, quote, QUOTE, 3);
	CHECK(closed == 1 && why == LS_TCP_UNREACHABLE);
	/* Soft: the retries go on, and say why they ran out. */
	c = attempt();
	icmp(UNREACH, 1, quote, QUOTE, 3);
	icmp(UNREACH, 13, quote, QUOTE, 3);
	icmp(11, 0, quote, QUOTE, 3);
	CHECK(closed == 0 && c->state == LS_TCP_SYN_SENT);
	run_out();
	CHECK(closed == 1 && why == LS_TCP_UNREACHABLE);
	/* Forged ones count for nothing. */
	c = attempt();
	forged(3, 3);
	quote[27] ^= 1; /* the sequence number */
	icmp(UNREACH, 3, quote, QUOTE, 3);
	CHECK(closed == 0 && c->soft_error == 0);
	run_out();
	CHECK(closed == 1 && why == LS_TCP_TIMED_OUT);
}

/* An open connection with data in flight, which is lost. */
static struct ls_tcp_conn *open_conn(void)
{
	struct ls_tcp_conn *c;

	start();
	ls_tcp_listen(&nif[1], 7, handler, NULL);
	c = ls_tcp_connect(&nif[0], ip[1], 7, handler, NULL, 2);
	flush(2);
	ls_tcp_send(&nif[0], c, (const unsigned char *)"x", 1, 3);
	take();
	return c;
}

static void test_open(void)
{
	struct ls_tcp_conn *c;

	c = open_conn();
	icmp(UNREACH, 3, quote, QUOTE, 4);
	icmp(UNREACH, 2, quote, QUOTE, 4);
	CHECK(closed == 0 && c->state == LS_TCP_ESTABLISHED && c->soft_error);
	run_out();
	CHECK(closed == 1 && why == LS_TCP_UNREACHABLE);
	/* An acknowledgement shows that the path works again. */
	c = open_conn();
	icmp(UNREACH, 1, quote, QUOTE, 4);
	ls_tcp_tick(&nif[0], 5000);
	flush(5000);
	ls_tcp_tick(&nif[1], 5500); /* its delayed ACK */
	flush(5500);
	CHECK(c->snd_una == c->snd_nxt && !c->soft_error);
	/* The quoted data is acknowledged now. */
	icmp(UNREACH, 1, quote, QUOTE, 5501);
	CHECK(!c->soft_error);
}

int main(void)
{
	test_udp();
	test_connecting();
	test_open();
	if (bad)
		return 1;
	puts("ICMP error tests passed");
	return 0;
}
