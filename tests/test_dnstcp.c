/*
 * libresock - DNS over TCP tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 *
 * A resolver and a small name server, on two stacks joined by a wire.
 */
#include <stdio.h>
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/dns.h"
#include "libresock/ether.h"
#include "../src/bytes.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define QUEUE 64

enum mode { ANSWER, SILENT, EARLY_CLOSE, TOO_LONG, TC_AGAIN, WRONG_ID };

struct frame {
	size_t len;
	unsigned char data[1514];
};

/* wire[i] holds the frames on their way to stack i. */
static struct frame wire[2][QUEUE];
static int head[2], count[2];
static struct ls_netif nif[2]; /* 0: resolver, 1: server */
static struct ls_dns dns;
static int bad, results, piece, served;
static enum mode mode;
static enum ls_dns_status last;
static unsigned char last_ip[4];
static struct ls_tcp_conn *peer_conn;
static unsigned char reply[LS_DNS_TCP_MAX + 2];
static size_t reply_len, reply_sent;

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

static void flush(ls_time_t now)
{
	int i, busy = 1;

	while (busy) {
		busy = 0;
		for (i = 0; i < 2; i++) {
			struct frame f;

			if (count[i] == 0)
				continue;
			f = wire[i][head[i]];
			head[i] = (head[i] + 1) % QUEUE;
			count[i]--;
			ls_ether_input(&nif[i], f.data, f.len, now);
			busy = 1;
		}
	}
}

/* Over UDP, only say that the reply is truncated. */
static void udp_server(struct ls_netif *n, const struct ls_udp_peer *peer,
		       const unsigned char *data, size_t len, ls_time_t now,
		       void *ctx)
{
	unsigned char msg[LS_DNS_MAX_QUERY];

	(void)ctx;
	memcpy(msg, data, len);
	msg[2] = 0x83; /* response, TC */
	ls_udp_send(n, peer->ip, peer->local_port, peer->port, msg, len, now);
}

/*
 * The full answer: TXT records, enough to pass 512 bytes, then an A
 * record.
 */
static void build_reply(const unsigned char *query, size_t qlen)
{
	static const unsigned char a[16] = { 0xc0, 12, 0, 1, 0, 1, 0, 0,
					     0,	   60, 0, 4, 1, 2, 3, 4 };
	static const unsigned char txt[12] = { 0xc0, 12, 0, 16, 0, 1,
					       0,    0,	 0, 60, 0, 200 };
	unsigned char *m = reply + 2;
	size_t len = qlen;
	int i;

	memcpy(m, query, qlen);
	m[2] = 0x81;
	m[3] = 0x80;
	m[7] = 11;
	for (i = 0; i < 10; i++) {
		memcpy(m + len, txt, sizeof(txt));
		memset(m + len + sizeof(txt), 'x', 200);
		len += sizeof(txt) + 200;
	}
	memcpy(m + len, a, sizeof(a));
	len += sizeof(a);
	if (mode == TC_AGAIN)
		m[2] |= 0x02;
	if (mode == WRONG_ID)
		m[1] ^= 1;
	put16(reply, mode == TOO_LONG ? LS_DNS_TCP_MAX + 1 : (unsigned int)len);
	reply_len = len + 2;
	reply_sent = 0;
}

static void tcp_server(struct ls_netif *n, struct ls_tcp_conn *c,
		       enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	unsigned char q[2 + LS_DNS_MAX_QUERY];
	size_t len;

	(void)ctx;
	if (event == LS_TCP_ACCEPT)
		peer_conn = c;
	if (event == LS_TCP_PEER_CLOSED)
		ls_tcp_close(n, c, now);
	if (event != LS_TCP_DATA)
		return;
	len = ls_tcp_recv(n, c, q, sizeof(q), now);
	CHECK(len > 2 && get16(q) == len - 2);
	served++;
	if (mode == SILENT)
		return;
	build_reply(q + 2, len - 2);
	if (mode == EARLY_CLOSE) {
		ls_tcp_send(n, c, reply, 100, now);
		ls_tcp_close(n, c, now);
		reply_len = 0;
	}
}

static void done(struct ls_netif *n, const char *name, enum ls_dns_status s,
		 const unsigned char *ip, ls_time_t now, void *ctx)
{
	(void)n;
	(void)name;
	(void)now;
	(void)ctx;
	results++;
	last = s;
	if (ip != NULL)
		memcpy(last_ip, ip, 4);
}

static void setup(enum mode m, int listening)
{
	static const unsigned char mac[2][6] = { { 2, 0, 0, 0, 0, 1 },
						 { 2, 0, 0, 0, 0, 2 } };
	static const unsigned char ip[2][4] = { { 10, 0, 0, 2 },
						{ 10, 0, 0, 1 } };
	static const unsigned char secret[LS_TCP_SECRET_LEN] = { 1 };
	static int id[2] = { 0, 1 };
	int i;

	for (i = 0; i < 2; i++) {
		ls_netif_init(&nif[i], mac[i], ip[i], xmit, &id[i]);
		nif[i].netmask[0] = nif[i].netmask[1] = 255;
		nif[i].netmask[2] = 255;
		ls_tcp_set_secret(&nif[i], secret);
		nif[i].arp.entry[0].used = 1;
		memcpy(nif[i].arp.entry[0].ip, ip[!i], 4);
		memcpy(nif[i].arp.entry[0].mac, mac[!i], 6);
		head[i] = count[i] = 0;
	}
	CHECK(ls_dns_init(&dns, &nif[0], ip[1], secret) == 0);
	CHECK(ls_udp_bind(&nif[1], 53, udp_server, NULL) == 0);
	if (listening)
		CHECK(ls_tcp_listen(&nif[1], 53, tcp_server, NULL) == 0);
	mode = m;
	results = served = 0;
	reply_len = reply_sent = 0;
	peer_conn = NULL;
}

/* Run until ms, the server sending its reply one piece at a time. */
static void run(ls_time_t from, ls_time_t to)
{
	ls_time_t now;

	for (now = from; now <= to; now += 10) {
		if (reply_sent < reply_len) {
			size_t n = reply_len - reply_sent;

			if (n > (size_t)piece)
				n = (size_t)piece;
			reply_sent += ls_tcp_send(&nif[1], peer_conn,
						  reply + reply_sent, n, now);
		}
		flush(now);
		ls_tcp_tick(&nif[0], now);
		ls_tcp_tick(&nif[1], now);
		ls_dns_tick(&dns, now);
	}
}

static void expect(enum mode m, int listening, enum ls_dns_status want)
{
	int i;

	setup(m, listening);
	CHECK(ls_dns_resolve(&dns, "big.io", done, NULL, 0) == 0);
	run(10, 8000);
	CHECK(results == 1 && last == want);
	CHECK(dns.query[0].done == NULL && dns.query[0].conn == NULL);
	/* No connection is left pointing at the query slot. */
	for (i = 0; i < LS_TCP_CONNS; i++)
		CHECK(nif[0].tcp[i].state == LS_TCP_FREE ||
		      nif[0].tcp[i].ctx == NULL);
}

static void test_answers(void)
{
	static const int pieces[3] = { 4, 7, 1460 };
	int i;

	for (i = 0; i < 3; i++) {
		piece = pieces[i];
		expect(ANSWER, 1, LS_DNS_OK);
		CHECK(served == 1 && last_ip[3] == 4);
	}
	/* The answer is cached. */
	CHECK(ls_dns_resolve(&dns, "big.io", done, NULL, 8000) == 0);
	run(8010, 8100);
	CHECK(results == 2 && served == 1);
}

static void test_failures(void)
{
	piece = 1460;
	expect(ANSWER, 0, LS_DNS_TRUNCATED); /* refused */
	expect(EARLY_CLOSE, 1, LS_DNS_TRUNCATED);
	expect(TOO_LONG, 1, LS_DNS_TRUNCATED);
	expect(TC_AGAIN, 1, LS_DNS_TRUNCATED);
	expect(WRONG_ID, 1, LS_DNS_SERVER_FAILURE);
	expect(SILENT, 1, LS_DNS_TIMEOUT);
}

static void test_reset(void)
{
	unsigned char seg[20] = { 0 };
	struct ls_tcp_conn *c;

	setup(SILENT, 1);
	CHECK(ls_dns_resolve(&dns, "big.io", done, NULL, 0) == 0);
	run(10, 100);
	c = dns.query[0].conn;
	CHECK(c != NULL && results == 0);
	if (c == NULL)
		return;
	put16(seg, 53);
	put16(seg + 2, c->local_port);
	put32(seg + 4, c->rcv_nxt);
	seg[12] = 5 << 4;
	seg[13] = 0x04; /* RST */
	put16(seg + 16,
	      ls_checksum_pseudo(nif[1].ip, nif[0].ip, 6, seg, sizeof(seg)));
	ls_tcp_input(&nif[0], nif[1].ip, seg, sizeof(seg), 110);
	CHECK(results == 1 && last == LS_DNS_TRUNCATED);
}

/* Without a secret, or with no free connection, there is no retry. */
static void test_no_connection(void)
{
	int i;

	setup(ANSWER, 1);
	nif[0].tcp_has_secret = 0;
	CHECK(ls_dns_resolve(&dns, "big.io", done, NULL, 0) == 0);
	run(10, 100);
	CHECK(results == 1 && last == LS_DNS_TRUNCATED);

	setup(ANSWER, 1);
	for (i = 0; i < LS_TCP_CONNS; i++)
		nif[0].tcp[i].state = LS_TCP_ESTABLISHED;
	CHECK(ls_dns_resolve(&dns, "big.io", done, NULL, 0) == 0);
	flush(10);
	CHECK(results == 1 && last == LS_DNS_TRUNCATED);
}

int main(void)
{
	test_answers();
	test_failures();
	test_reset();
	test_no_connection();
	if (bad)
		return 1;
	printf("test_dnstcp: ok\n");
	return 0;
}
