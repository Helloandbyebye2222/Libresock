/*
 * libresock - TCP tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/icmp.h"
#include "../src/tcp_internal.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define FIN		0x01
#define SYN		0x02
#define RST		0x04
#define ACK		0x10
#define LS_TCP_REC_NONE 0

static struct ls_netif nif;
static unsigned char sent[1600];
static size_t first_len; /* data in the first frame sent */
static int sent_count, accepts, peer_closes, closes, bad;
static int auto_close;
static unsigned int window = 8192;
static int payload;
static int datas, connects, last_error;
static struct ls_tcp_conn *conn;
static unsigned int syn_mss; /* MSS option on the peer's SYN; 0: none */

static const unsigned char our_ip[4] = { 10, 0, 0, 2 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };

static int fake_xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	memcpy(sent, frame, len);
	if (sent_count == 0)
		first_len = len - 54;
	sent_count++;
	return 0;
}

static void handler(struct ls_netif *n, struct ls_tcp_conn *c,
		    enum ls_tcp_event e, ls_time_t now, void *ctx)
{
	(void)ctx;
	if (e == LS_TCP_ACCEPT) {
		accepts++;
		conn = c;
	} else if (e == LS_TCP_CONNECTED) {
		connects++;
	} else if (e == LS_TCP_PEER_CLOSED) {
		peer_closes++;
		if (auto_close)
			ls_tcp_close(n, c, now);
	} else if (e == LS_TCP_DATA) {
		datas++;
	} else if (e == LS_TCP_CLOSED) {
		closes++;
		last_error = c->error;
	}
}

static uint32_t get32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

#define S_SPORT ((unsigned int)(sent[34] << 8 | sent[35]))

/* Fields of the last segment the stack sent. */
#define S_FLAGS sent[47]
#define S_SEQ	get32(sent + 38)
#define S_ACK	get32(sent + 42)

static void feed(unsigned int dport, uint32_t seq, uint32_t ack,
		 unsigned int flags, size_t dlen, int corrupt, ls_time_t now)
{
	unsigned char p[12 + 20 + 100];
	unsigned char *s = p + 12, *copy;
	size_t len = 20 + dlen;
	unsigned int sum;
	int i;

	memset(p, 0, sizeof(p));
	memcpy(p, peer_ip, 4);
	memcpy(p + 4, our_ip, 4);
	p[9] = 6;
	p[11] = (unsigned char)len;
	s[0] = 0x0f;
	s[1] = 0xa0; /* source port 4000 */
	s[2] = (unsigned char)(dport >> 8);
	s[3] = (unsigned char)dport;
	for (i = 0; i < 4; i++) {
		s[4 + i] = (unsigned char)(seq >> (24 - 8 * i));
		s[8 + i] = (unsigned char)(ack >> (24 - 8 * i));
	}
	s[12] = 0x50;
	s[13] = (unsigned char)flags;
	s[14] = (unsigned char)(window >> 8);
	s[15] = (unsigned char)window;
	for (i = 0; payload && i < (int)dlen; i++)
		s[20 + i] = (unsigned char)(seq + i);
	if ((flags & SYN) && syn_mss != 0) {
		s[12] = 0x60;
		s[20] = 2;
		s[21] = 4;
		s[22] = (unsigned char)(syn_mss >> 8);
		s[23] = (unsigned char)syn_mss;
		len += 4;
		p[11] = (unsigned char)len;
	}
	sum = ls_checksum(p, 12 + len) ^ (corrupt ? 1 : 0);
	s[16] = (unsigned char)(sum >> 8);
	s[17] = (unsigned char)sum;
	copy = malloc(len);
	if (copy == NULL)
		exit(1);
	memcpy(copy, s, len);
	ls_tcp_input(&nif, peer_ip, copy, len, now);
	free(copy);
}

static const unsigned char secret[LS_TCP_SECRET_LEN] = { 1, 2, 3, 4 };

/* Fresh stack; the peer starts at sequence number 1000. */
static void reset(void)
{
	static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 2 };
	static const unsigned char arp[42] = {
		2, 0, 0, 0, 0, 2, 2, 0,	 0, 0, 0, 1, 8, 6, 0, 1, 8, 0,	6, 4, 0,
		2, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1, 2, 0, 0, 0, 0, 2, 10, 0, 0, 2
	};

	ls_netif_init(&nif, mac, our_ip, fake_xmit, NULL);
	ls_ether_input(&nif, arp, sizeof(arp), 0);
	ls_tcp_set_secret(&nif, secret);
	ls_tcp_listen(&nif, 9, handler, NULL);
	sent_count = accepts = peer_closes = closes = auto_close = 0;
	conn = NULL;
	window = 8192;
	datas = connects = last_error = 0;
	syn_mss = 0;
}

/* Complete a handshake; returns our next sequence number. */
static uint32_t open_conn(void)
{
	uint32_t next;

	feed(9, 1000, 0, SYN, 0, 0, 0);
	next = S_SEQ + 1;
	feed(9, 1001, next, ACK, 0, 0, 0);
	return next;
}

static const unsigned char bulk[8192]; /* several segments */

/* A connection (MSS 536) with a full send buffer. */
static uint32_t open_full(void)
{
	uint32_t n;

	reset();
	n = open_conn();
	sent_count = 0;
	ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 10);
	return n;
}

static void ack_to(uint32_t ack, ls_time_t now)
{
	sent_count = 0;
	feed(9, 1001, ack, ACK, 0, 0, now);
}

static void test_delack(void)
{
	uint32_t n;

	/* One small segment waits for the timer. */
	reset();
	n = open_conn();
	sent_count = 0;
	feed(9, 1001, n, ACK, 100, 0, 1000);
	CHECK(sent_count == 0);
	ls_tcp_tick(&nif, 1000 + LS_TCP_DELACK - 1);
	CHECK(sent_count == 0);
	ls_tcp_tick(&nif, 1000 + LS_TCP_DELACK);
	CHECK(sent_count == 1 && S_ACK == 1101);
	ls_tcp_tick(&nif, 5000);
	CHECK(sent_count == 1);

	/* Two full segments (536) are acknowledged at once. */
	reset();
	n = open_conn();
	sent_count = 0;
	{
		int i;

		/* 100 bytes at a time: the 11th passes 1072. */
		for (i = 0; i < 10; i++)
			feed(9, 1001 + 100 * i, n, ACK, 100, 0, 1000);
		CHECK(sent_count == 0);
		feed(9, 2001, n, ACK, 100, 0, 1000);
		CHECK(sent_count == 1 && S_ACK == 2101);
	}

	/* A gap, its filling, a repeat and a FIN do not wait. */
	reset();
	n = open_conn();
	sent_count = 0;
	feed(9, 1011, n, ACK, 10, 0, 0);
	CHECK(sent_count == 1 && S_ACK == 1001);
	feed(9, 1001, n, ACK, 10, 0, 0);
	CHECK(sent_count == 2 && S_ACK == 1021);
	feed(9, 1001, n, ACK, 10, 0, 0);
	CHECK(sent_count == 3 && S_ACK == 1021);
	feed(9, 1021, n, FIN | ACK, 10, 0, 0);
	CHECK(sent_count == 4 && S_ACK == 1032);

	/* After a loss, segments are acknowledged one by one for a while. */
	reset();
	n = open_conn();
	feed(9, 1011, n, ACK, 10, 0, 0);
	feed(9, 1001, n, ACK, 10, 0, 0);
	sent_count = 0;
	feed(9, 1021, n, ACK, 10, 0, 0);
	CHECK(sent_count == 1 && S_ACK == 1031);
	conn->quickacks = 0;
	feed(9, 1031, n, ACK, 10, 0, 0);
	CHECK(sent_count == 1);

	/* Data going out carries the ACK. */
	reset();
	n = open_conn();
	feed(9, 1001, n, ACK, 10, 0, 1000);
	sent_count = 0;
	ls_tcp_send(&nif, conn, bulk, 5, 1010);
	CHECK(sent_count == 1 && S_ACK == 1011 && !conn->ack_pending);
	ls_tcp_tick(&nif, 1000 + LS_TCP_DELACK);
	CHECK(sent_count == 1);
}

static void test_window(void)
{
	uint32_t n;
	unsigned int w;

	/* Slow start: one more segment for each one acknowledged. */
	n = open_full();
	CHECK(conn->cwnd == 4 * 536 && sent_count == 4);
	ack_to(n + 536, 20);
	CHECK(conn->cwnd == 5 * 536 && sent_count == 2);

	/* Congestion avoidance: about one segment per window. */
	conn->ssthresh = conn->cwnd;
	w = conn->cwnd;
	ack_to(n + 1072, 30);
	CHECK(conn->cwnd == w + 536 * 536 / w);

	/* A pause longer than the timeout shrinks the window. */
	reset();
	n = open_conn();
	ls_tcp_send(&nif, conn, bulk, 10, 10);
	feed(9, 1001, n + 10, ACK, 0, 0, 20);
	conn->cwnd = 8000;
	ls_tcp_send(&nif, conn, bulk, 10, 100000);
	CHECK(conn->cwnd == 4 * 536);

	/* A repeated SYN-ACK: start with one segment. */
	reset();
	feed(9, 1000, 0, SYN, 0, 0, 0);
	n = S_SEQ + 1;
	feed(9, 1000, 0, SYN, 0, 0, 0);
	feed(9, 1001, n, ACK, 0, 0, 0);
	CHECK(conn->cwnd == 536);
}

static void test_timeout(void)
{
	uint32_t n;

	n = open_full();
	sent_count = 0;
	ls_tcp_tick(&nif, 10 + LS_TCP_MIN_RTO);
	CHECK(sent_count == 1 && S_SEQ == n);
	CHECK(conn->cwnd == 536 && conn->ssthresh == 4 * 536 / 2);

	/* The same segment again: ssthresh stays. */
	conn->snd_nxt += 4000;
	ls_tcp_tick(&nif, 10000);
	CHECK(conn->ssthresh == 4 * 536 / 2);
	conn->snd_nxt -= 4000;
	conn->recover = conn->snd_nxt;

	/* Each partial ACK brings the next lost segment. */
	ack_to(n + 536, 10001);
	CHECK(sent_count == 1 && S_SEQ == n + 536);
	ack_to(n + 4 * 536, 10002);
	CHECK(conn->recovery == 0);

	/* A shut window is not congestion. */
	n = open_full();
	window = 0;
	ack_to(n + 4 * 536, 20);
	conn->snd_wnd = 0;
	{
		unsigned int w = conn->cwnd;

		ls_tcp_tick(&nif, 100000);
		ls_tcp_tick(&nif, 200000);
		CHECK(conn->cwnd == w);
	}
}

static void test_fast_recovery(void)
{
	uint32_t n;
	int i;

	/* Grow the window, so that there is more in flight. */
	n = open_full();
	ack_to(n + 536, 20);
	ack_to(n + 1072, 21);
	CHECK(conn->cwnd == 6 * 536 && conn->snd_nxt == n + 8 * 536);

	/* Segments 3 and 5 are lost.  Early duplicates send new data. */
	ack_to(n + 1072, 30);
	CHECK(sent_count == 1 && S_SEQ == n + 8 * 536);
	ack_to(n + 1072, 30);
	CHECK(sent_count == 1 && S_SEQ == n + 9 * 536);
	ack_to(n + 1072, 30);
	CHECK(sent_count == 1 && S_SEQ == n + 1072);
	CHECK(conn->ssthresh == 3 * 536 && conn->cwnd == 6 * 536);
	ack_to(n + 1072, 31);
	CHECK(conn->cwnd == 7 * 536);

	/* A partial ACK resends the second loss at once. */
	ack_to(n + 4 * 536, 40);
	CHECK(conn->recovery != 0 && sent_count >= 1);
	CHECK(conn->cwnd == 6 * 536);

	/* Everything sent before the loss: back to ssthresh. */
	ack_to(conn->recover, 50);
	CHECK(conn->recovery == 0 && conn->cwnd == 3 * 536);

	/* Duplicates right after a timeout do not cut twice. */
	n = open_full();
	ls_tcp_tick(&nif, 10 + LS_TCP_MIN_RTO);
	for (i = 0; i < 4; i++)
		ack_to(n, 300);
	CHECK(conn->cwnd == 536 && sent_count == 0);
}

#define S_DLEN ((size_t)((sent[16] << 8 | sent[17]) - 40))

/* A connection with an MSS of 1460 and 8192 bytes in flight. */
static uint32_t open_big(void)
{
	uint32_t n;

	reset();
	n = open_conn();
	conn->mss = 1460;
	conn->cwnd = 8192;
	ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 10);
	sent_count = 0;
	return n;
}

/*
 * A router's "fragmentation needed" about our segment at seq.  The byte at
 * offset at is changed by xor before the ICMP checksum is filled in.
 */
static void too_big(uint32_t seq, unsigned int mtu, size_t at, int xor,
		    size_t len)
{
	static const unsigned char router[4] = { 10, 0, 0, 1 };
	unsigned char m[36] = { 3,  4,	 0, 0, 0,    0, 0,  0, 0x45, 0,
				5,  220, 0, 0, 0x40, 0, 64, 6, 0,    0,
				10, 0,	 0, 2, 10,   0, 0,  1 };
	unsigned char *copy;
	unsigned int sum;
	int i;

	m[6] = (unsigned char)(mtu >> 8);
	m[7] = (unsigned char)mtu;
	m[28] = 0;
	m[29] = 9; /* our port */
	m[30] = 0x0f;
	m[31] = 0xa0; /* theirs, 4000 */
	for (i = 0; i < 4; i++)
		m[32 + i] = (unsigned char)(seq >> (24 - 8 * i));
	m[at] ^= (unsigned char)xor;
	sum = ls_checksum(m, len);
	m[2] ^= (unsigned char)(sum >> 8);
	m[3] ^= (unsigned char)sum;
	copy = malloc(len);
	if (copy == NULL)
		exit(1);
	memcpy(copy, m, len);
	ls_icmp_input(&nif, router, copy, len, 20);
	free(copy);
}

static void test_frag_needed(void)
{
	/* code, protocol, our address, theirs, both ports */
	static const size_t field[] = { 1, 17, 23, 27, 29, 31 };
	unsigned int cwnd;
	uint32_t n;
	size_t i;

	n = open_big();
	cwnd = conn->cwnd;
	too_big(n, 1000, 0, 0, 36);
	CHECK(conn->mss == 960 && conn->cwnd == cwnd);
	CHECK(sent_count == 1 && S_SEQ == n && S_DLEN == 960);
	sent_count = 0;
	too_big(n, 1000, 0, 0, 36); /* a repeat */
	too_big(n, 1400, 0, 0, 36); /* never up */
	CHECK(conn->mss == 960 && sent_count == 0);
	ack_to(n + 960, 30); /* the next piece */
	CHECK(sent_count == 1 && S_SEQ == n + 960 && S_DLEN == 960);
	ack_to(n + 8192, 40);
	CHECK(conn->recovery == LS_TCP_REC_NONE && sent_count == 0);

	n = open_big();
	for (i = 0; i < sizeof(field) / sizeof(field[0]); i++)
		too_big(n, 1000, field[i], 2, 36);
	too_big(n - 1, 1000, 0, 0, 36);	   /* already acknowledged */
	too_big(n + 8192, 1000, 0, 0, 36); /* never sent */
	for (i = 8; i < 36; i++)
		too_big(n, 1000, 0, 0, i); /* cut short */
	CHECK(conn->mss == 1460 && sent_count == 0);

	n = open_big();
	too_big(n, 0, 0, 0, 36); /* an old router */
	CHECK(conn->mss == 536 && S_DLEN == 536);
	n = open_big();
	too_big(n, 68, 0, 0, 36); /* the floor */
	CHECK(conn->mss == 536);
}

static void test_pmtu_cache(void)
{
	unsigned char ip[4] = { 10, 0, 1, 0 };
	struct ls_tcp_conn *c;
	uint32_t n;
	int i;

	/* What one connection learns, the next ones start with. */
	n = open_big();
	too_big(n, 1000, 0, 0, 36);
	syn_mss = 1460;
	conn->state = LS_TCP_FREE;
	open_conn();
	CHECK(conn->mss == 960 && conn->peer_mss == 1460);
	c = ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL, 30);
	feed(S_SPORT, 7000, S_SEQ + 1, SYN | ACK, 0, 0, 40);
	CHECK(c->mss == 960 && c->peer_mss == 1460);
	/* No probe until 10 minutes after the reduction, at 20. */
	CHECK(ls_tcp_probe_next(c, 20 + LS_TCP_PROBE_WAIT - 1) == 0);
	CHECK(ls_tcp_probe_next(c, 20 + LS_TCP_PROBE_WAIT) == 1460);
	/* The peer's limit still wins when it is smaller. */
	CHECK(ls_tcp_pmtu_mss(&nif, peer_ip, 700) == 700);

	/* A full cache replaces the oldest entry. */
	reset();
	for (i = 0; i <= LS_TCP_PMTUS; i++) {
		ip[3] = (unsigned char)i;
		ls_tcp_pmtu_lower(&nif, ip, 900, 100 + i);
	}
	CHECK(ls_tcp_pmtu_mss(&nif, ip, 1460) == 900);
	ip[3] = 1;
	CHECK(ls_tcp_pmtu_mss(&nif, ip, 1460) == 900);
	ip[3] = 0;
	CHECK(ls_tcp_pmtu_mss(&nif, ip, 1460) == 1460);
}

/* 8192 bytes to send at MSS 960, with a probe of 1460 due. */
static uint32_t open_probe(void)
{
	uint32_t n;

	reset();
	n = open_conn();
	conn->mss = 960;
	conn->peer_mss = 1460;
	conn->cwnd = 8192;
	conn->probe_wait = 0;
	sent_count = 0;
	ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 10);
	return n;
}

static void dupacks(uint32_t ack, int count)
{
	sent_count = 0;
	while (count-- > 0)
		feed(9, 1001, ack, ACK, 0, 0, 20);
}

static void test_probe(void)
{
	unsigned int cwnd, rto;
	uint32_t n;
	unsigned int i;

	n = open_probe();
	CHECK(conn->probe_size == 1460 && first_len == 1460);
	CHECK(sent_count > 3);
	ack_to(n + 1460, 20);
	CHECK(conn->mss == 1460 && conn->probe_size == 0);

	/* Lost, seen by duplicate ACKs: resent small, window kept. */
	n = open_probe();
	cwnd = conn->cwnd;
	dupacks(n, 3);
	CHECK(conn->probe_size == 0 && conn->probe_bad == 1460);
	CHECK(first_len == 960 && conn->cwnd == cwnd && conn->mss == 960);
	ack_to(n + 960, 30);
	CHECK(first_len == 960);
	ack_to(conn->snd_nxt, 40);
	CHECK(conn->recovery == LS_TCP_REC_NONE);
	/* Binary search, after the short wait. */
	CHECK(ls_tcp_probe_next(conn, 20 + LS_TCP_PROBE_GAP - 1) == 0);
	CHECK(ls_tcp_probe_next(conn, 20 + LS_TCP_PROBE_GAP) == 1210);

	/* Lost, seen by the timer: no backoff. */
	open_probe();
	cwnd = conn->cwnd;
	rto = conn->rto;
	sent_count = 0;
	ls_tcp_tick(&nif, 10 + rto);
	CHECK(conn->probe_bad == 1460 && first_len == 960);
	CHECK(conn->cwnd == cwnd && conn->rto == rto && conn->retries == 0);

	/* A router's answer narrows the search. */
	n = open_probe();
	too_big(n, 1240, 0, 0, 36);
	CHECK(conn->mss == 960 && conn->probe_bad == 1201);
	ack_to(conn->snd_nxt, 30);
	CHECK(ls_tcp_probe_next(conn, 20 + LS_TCP_PROBE_GAP) == 1200);

	/* The search ends when the gap is small, for 10 minutes. */
	n = open_probe();
	conn->probe_bad = 1480;
	conn->mss = 1440;
	ack_to(n + 1460, 20);
	CHECK(conn->mss == 1460 && conn->probe_wait == LS_TCP_PROBE_WAIT);
	open_probe();
	conn->probe_bad = 980;
	dupacks(conn->probe_seq, 3);
	CHECK(conn->probe_bad == 0 && conn->probe_wait == LS_TCP_PROBE_WAIT);

	/* A busy sender: everything buffered is already in flight. */
	n = open_probe();
	ack_to(conn->snd_nxt, 20);
	conn->probe_size = 0;
	conn->mss = 960;
	conn->probe_wait = 1000000;
	ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 30);
	CHECK(conn->snd_nxt - conn->snd_una == sizeof(bulk));
	conn->probe_wait = 0;
	n = conn->snd_una;
	for (i = 1; i <= 8 && conn->probe_size == 0; i++) {
		ack_to(n + 960 * i, 40);
		ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 40);
	}
	CHECK(conn->probe_size == 1460);

	/* The wait is a setting of the interface. */
	n = open_probe();
	nif.tcp_probe_wait = 1000;
	too_big(n + 1460, 900, 0, 0, 36);
	CHECK(conn->probe_wait == 1000);

	/* An older loss: the probe is dropped, not judged. */
	n = open_probe();
	ack_to(n + 1460, 20);
	conn->probe_size = 1460;
	conn->probe_seq = conn->snd_una + 960;
	cwnd = conn->cwnd;
	dupacks(conn->snd_una, 3);
	CHECK(conn->probe_size == 0 && conn->probe_bad == 0);
	CHECK(conn->recovery == LS_TCP_REC_FAST && conn->cwnd < cwnd);
}

/* 8192 bytes in flight at MSS 1460; returns after count timeouts. */
static uint32_t open_stuck(int count)
{
	uint32_t n = open_big();

	conn->peer_mss = 1460;
	while (count-- > 0) {
		sent_count = 0;
		ls_tcp_tick(&nif, conn->timer + conn->rto);
	}
	return n;
}

static void test_black_hole(void)
{
	uint32_t n;
	int i;

	n = open_stuck(1);
	CHECK(conn->mss == 1460 && first_len == 1460);
	n = open_stuck(2);
	CHECK(conn->mss == 536 && first_len == 536 && conn->cwnd == 536);
	/* It gets through, and so does the check: it was an outage. */
	ack_to(n + 536, 5000);
	CHECK(conn->bh_mss == 0 && conn->probe_hint == 1460);
	CHECK(ls_tcp_pmtu_mss(&nif, peer_ip, 1460) == 536);
	ack_to(conn->snd_nxt, 5010);
	ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 5010);
	for (i = 0; i < 8 && conn->probe_size == 0; i++) {
		ack_to(conn->snd_una + 536, 5020);
		ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 5020);
	}
	CHECK(conn->probe_size == 1460);
	ack_to(conn->probe_seq + 1460, 5030);
	CHECK(conn->mss == 1460);
	CHECK(ls_tcp_pmtu_mss(&nif, peer_ip, 1460) == 1460);

	/* The check is lost: a black hole, so search below it. */
	n = open_stuck(2);
	ack_to(conn->snd_nxt, 5000);
	ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 5000);
	for (i = 0; i < 8 && conn->probe_size == 0; i++) {
		ack_to(conn->snd_una + 536, 5010);
		ls_tcp_send(&nif, conn, bulk, sizeof(bulk), 5010);
	}
	ack_to(conn->probe_seq, 5020);
	dupacks(conn->probe_seq, 3);
	CHECK(conn->mss == 536 && conn->probe_bad == 1460);
	ack_to(conn->snd_nxt, 5030);
	CHECK(ls_tcp_probe_next(conn, 20 + LS_TCP_PROBE_GAP) == 998);

	/* Nothing gets through: an outage, not the size. */
	open_stuck(4);
	CHECK(conn->mss == 536);
	ls_tcp_tick(&nif, conn->timer + conn->rto);
	CHECK(conn->mss == 1460 && conn->bh_mss == 0);
	CHECK(ls_tcp_pmtu_mss(&nif, peer_ip, 1460) == 1460);

	/* Small segments are not suspected. */
	reset();
	n = open_conn();
	conn->mss = 1460;
	ls_tcp_send(&nif, conn, bulk, 500, 10);
	for (i = 0; i < 3; i++)
		ls_tcp_tick(&nif, conn->timer + conn->rto);
	CHECK(conn->mss == 1460 && conn->bh_mss == 0);
}

int main(void)
{
	uint32_t n;
	int i;

	reset();
	feed(80, 1000, 0, SYN, 0, 0, 0);
	CHECK(S_FLAGS == (RST | ACK) && S_ACK == 1001);
	feed(9, 1000, 555, ACK, 0, 0, 0);
	CHECK(S_FLAGS == RST && S_SEQ == 555);
	sent_count = 0;
	feed(9, 1000, 0, SYN, 0, 1, 0);	 /* bad checksum */
	feed(80, 1000, 0, RST, 0, 0, 0); /* never answer RST */
	CHECK(sent_count == 0);

	/* Handshake, with a repeated SYN and a wrong ACK. */
	reset();
	feed(9, 1000, 0, SYN, 0, 0, 0);
	n = S_SEQ + 1;
	CHECK(S_FLAGS == (SYN | ACK) && S_ACK == 1001);
	CHECK(sent[34 + 12] == 0x60 && sent[54] == 2); /* MSS option */
	feed(9, 1000, 0, SYN, 0, 0, 0);
	CHECK(S_FLAGS == (SYN | ACK) && S_SEQ == n - 1 && accepts == 0);
	feed(9, 1001, n + 5, ACK, 0, 0, 0);
	CHECK(S_FLAGS == RST && accepts == 0);
	feed(9, 1001, n, ACK, 0, 0, 0);
	CHECK(accepts == 1 && conn->state == LS_TCP_ESTABLISHED);
	CHECK(conn->mss == 536);

	/* In-order data is acknowledged, a little later; a gap is not. */
	sent_count = 0;
	feed(9, 1001, n, ACK, 10, 0, 0);
	CHECK(sent_count == 0);
	ls_tcp_tick(&nif, LS_TCP_DELACK);
	CHECK(sent_count == 1 && S_ACK == 1011);
	feed(9, 1050, n, ACK, 10, 0, 0);
	CHECK(S_ACK == 1011);
	feed(9, 1006, n, ACK, 10, 0, 0); /* overlaps what we have */
	CHECK(S_ACK == 1016);

	/* Passive close. */
	feed(9, 1016, n, FIN | ACK, 0, 0, 0);
	CHECK(S_FLAGS == ACK && S_ACK == 1017 && peer_closes == 1);
	CHECK(conn->state == LS_TCP_CLOSE_WAIT);
	ls_tcp_close(&nif, conn, 0);
	CHECK(S_FLAGS == (FIN | ACK) && S_SEQ == n);
	feed(9, 1017, n + 1, ACK, 0, 0, 0);
	CHECK(conn->state == LS_TCP_FREE && closes == 1);

	/* Data and then an active close, across a sequence number wrap. */
	reset();
	n = open_conn();
	CHECK(accepts == 1);
	/* The start depends on the key, so move it next to the wrap. */
	n = 0xfffffff0u;
	conn->snd_una = conn->snd_nxt = conn->snd_wl2 = n;
	{
		static const unsigned char data[15];

		CHECK(ls_tcp_send(&nif, conn, data, 15, 0) == 15);
		feed(9, 1001, n + 15, ACK, 0, 0, 0);
		n += 15;
		CHECK(n == 0xffffffffu && conn->snd_len == 0);
	}
	ls_tcp_close(&nif, conn, 0);
	feed(9, 1001, n + 1, ACK, 0, 0, 0);
	CHECK(conn->state == LS_TCP_FIN_WAIT_2);
	feed(9, 1001, n + 1, FIN | ACK, 0, 0, 5);
	CHECK(S_ACK == 1002 && conn->state == LS_TCP_TIME_WAIT && closes == 1);
	sent_count = 0;
	feed(9, 1001, n + 1, FIN | ACK, 0, 0, 30); /* FIN again */
	CHECK(sent_count == 1 && S_ACK == 1002);
	ls_tcp_tick(&nif, 30 + LS_TCP_LINGER - 1);
	CHECK(conn->state == LS_TCP_TIME_WAIT);
	ls_tcp_tick(&nif, 30 + LS_TCP_LINGER);
	CHECK(conn->state == LS_TCP_FREE && closes == 1);

	/* Simultaneous close. */
	reset();
	n = open_conn();
	ls_tcp_close(&nif, conn, 0);
	feed(9, 1001, n, FIN | ACK, 0, 0, 0);
	CHECK(conn->state == LS_TCP_CLOSING);
	feed(9, 1002, n + 1, ACK, 0, 0, 0);
	CHECK(conn->state == LS_TCP_TIME_WAIT && closes == 1);

	/* A handler that closes from inside the callback. */
	reset();
	n = open_conn();
	auto_close = 1;
	feed(9, 1001, n, FIN | ACK, 0, 0, 0);
	CHECK(S_FLAGS == (FIN | ACK) && conn->state == LS_TCP_LAST_ACK);

	/* RST must be exact. */
	reset();
	n = open_conn();
	feed(9, 1100, 0, RST, 0, 0, 0);
	CHECK(S_FLAGS == ACK && conn->state == LS_TCP_ESTABLISHED);
	feed(9, 1001, 0, RST, 0, 0, 0);
	CHECK(conn->state == LS_TCP_FREE && closes == 1);

	/* An unanswered SYN-ACK is retried, then dropped silently. */
	reset();
	feed(9, 1000, 0, SYN, 0, 0, 0);
	sent_count = 0;
	for (i = 1; i < 2000; i++)
		ls_tcp_tick(&nif, i * 100);
	CHECK(sent_count == LS_TCP_SYN_RETRIES && closes == 0);
	CHECK(!nif.tcp_syn[0].used && nif.tcp[0].state == LS_TCP_FREE);

	/* The timeout follows the measured round trip (RFC 6298). */
	{
		static const unsigned char data[10];

		reset();
		feed(9, 1000, 0, SYN, 0, 0, 0);
		n = S_SEQ + 1;
		CHECK(nif.tcp_syn[0].used && nif.tcp_syn[0].sent == 1);
		feed(9, 1001, n, ACK, 0, 0, 400);
		CHECK(conn->srtt == 400 && conn->rttvar == 200);
		CHECK(conn->rto == 1200);
		ls_tcp_send(&nif, conn, data, 10, 1000);
		feed(9, 1001, n + 10, ACK, 0, 0, 1080);
		CHECK(conn->srtt == 360 && conn->rttvar == 230);
		CHECK(conn->rto == 1280);

		/* A timeout doubles it, and Karn's rule skips the sample. */
		ls_tcp_send(&nif, conn, data, 10, 2000);
		ls_tcp_tick(&nif, 3280);
		CHECK(conn->rto == 2560);
		feed(9, 1001, n + 20, ACK, 0, 0, 3300);
		CHECK(conn->srtt == 360 && conn->rto == 2560);
	}

	/* Active open. */
	{
		static const unsigned char bcast_ip[4] = { 224, 0, 0, 1 };
		static const unsigned char absent[4] = { 10, 0, 0, 9 };
		struct ls_tcp_conn *c;
		unsigned int p;

		reset();
		CHECK(ls_tcp_connect(&nif, our_ip, 4000, handler, NULL, 0) ==
		      NULL);
		CHECK(ls_tcp_connect(&nif, bcast_ip, 80, handler, NULL, 0) ==
		      NULL);
		CHECK(ls_tcp_connect(&nif, peer_ip, 0, handler, NULL, 0) ==
		      NULL);
		c = ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL, 0);
		CHECK(c != NULL && c->state == LS_TCP_SYN_SENT);
		p = S_SPORT;
		n = S_SEQ + 1;
		CHECK(p >= LS_TCP_EPHEMERAL && S_FLAGS == SYN && sent[54] == 2);
		/* A wrong ACK is reset, a RST without ACK ignored. */
		feed(p, 7000, n + 9, SYN | ACK, 0, 0, 5);
		CHECK(S_FLAGS == RST && c->state == LS_TCP_SYN_SENT);
		feed(p, 7000, 0, RST, 0, 0, 5);
		CHECK(c->state == LS_TCP_SYN_SENT && closes == 0);
		feed(p, 7000, n, SYN | ACK, 0, 0, 30);
		CHECK(connects == 1 && c->state == LS_TCP_ESTABLISHED);
		CHECK(S_FLAGS == ACK && S_ACK == 7001 && c->srtt == 30);
		/* The SYN-ACK again: just acknowledge it. */
		feed(p, 7000, n, SYN | ACK, 0, 0, 40);
		CHECK(connects == 1 && S_FLAGS == ACK);

		/* Refused. */
		reset();
		c = ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL, 0);
		feed(S_SPORT, 0, S_SEQ + 1, RST | ACK, 0, 0, 1);
		CHECK(c->state == LS_TCP_FREE && closes == 1);
		CHECK(last_error == LS_TCP_REFUSED && connects == 0);

		/* No answer. */
		reset();
		c = ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL, 0);
		sent_count = 0;
		for (i = 1; i < 2000; i++)
			ls_tcp_tick(&nif, i * 100);
		CHECK(sent_count == LS_TCP_RETRIES && closes == 1);
		CHECK(last_error == LS_TCP_TIMED_OUT);

		/* Unknown MAC address: ARP first, the SYN waits for it. */
		reset();
		c = ls_tcp_connect(&nif, absent, 80, handler, NULL, 0);
		CHECK(sent[13] == 6 && c->rto == LS_TCP_INIT_RTO);
		CHECK(c->syn_tx == 1 && nif.arp.pending_count == 1);

		/* Giving up before the answer. */
		ls_tcp_close(&nif, c, 0);
		CHECK(c->state == LS_TCP_FREE && closes == 1);

		/* Ports are not reused at once, and the table fills. */
		reset();
		c = ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL, 0);
		p = c->local_port;
		ls_tcp_close(&nif, c, 0);
		c = ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL, 0);
		CHECK(c->local_port != p);
		for (i = 1; i < LS_TCP_CONNS; i++)
			CHECK(ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL,
					     0) != NULL);
		CHECK(ls_tcp_connect(&nif, peer_ip, 4000, handler, NULL, 0) ==
		      NULL);
	}

	/* Segments beyond a gap are kept and joined up. */
	{
		unsigned char got[200];

		reset();
		n = open_conn();
		payload = 1;
		feed(9, 1021, n, ACK, 10, 0, 0);
		feed(9, 1041, n, ACK, 10, 0, 0);
		CHECK(S_ACK == 1001 && conn->rcv_len == 0 && datas == 0);
		CHECK(conn->ooo_count == 2);
		feed(9, 1031, n, ACK, 10, 0, 0); /* joins the two */
		CHECK(conn->ooo_count == 1);
		feed(9, 1001, n, ACK, 20, 0, 0); /* fills the gap */
		CHECK(S_ACK == 1051 && conn->rcv_len == 50 && datas == 1);
		CHECK(conn->ooo_count == 0);
		CHECK(ls_tcp_recv(&nif, conn, got, sizeof(got), 0) == 50);
		for (i = 0; i < 50; i++)
			CHECK(got[i] == (unsigned char)(1001 + i));

		/* Reading must not disturb data held beyond the gap. */
		feed(9, 1051, n, ACK, 10, 0, 0);
		feed(9, 1071, n, ACK, 10, 0, 0);
		CHECK(ls_tcp_recv(&nif, conn, got, 4, 0) == 4);
		feed(9, 1061, n, ACK, 10, 0, 0);
		CHECK(S_ACK == 1081 && conn->rcv_len == 26);
		CHECK(ls_tcp_recv(&nif, conn, got, sizeof(got), 0) == 26);
		for (i = 0; i < 26; i++)
			CHECK(got[i] == (unsigned char)(1055 + i));

		/* More gaps than we track: the extra one is dropped. */
		for (i = 0; i <= LS_TCP_OOO; i++)
			feed(9, 1101 + 20 * i, n, ACK, 10, 0, 0);
		CHECK(conn->ooo_count == LS_TCP_OOO);

		/* Nothing outside the window is stored. */
		reset();
		n = open_conn();
		feed(9, 1001 + LS_TCP_WINDOW - 4, n, ACK, 10, 0, 0);
		CHECK(conn->ooo_count == 1 &&
		      conn->ooo[0].end == 1001 + LS_TCP_WINDOW);
		payload = 0;
	}

	/* Initial sequence numbers (RFC 6528). */
	{
		static const unsigned char other[LS_TCP_SECRET_LEN] = { 9 };
		static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 2 };
		uint32_t first, second;

		/* No secret, no connections. */
		ls_netif_init(&nif, mac, our_ip, fake_xmit, NULL);
		CHECK(ls_tcp_listen(&nif, 9, handler, NULL) == -1);
		CHECK(ls_tcp_connect(&nif, peer_ip, 80, handler, NULL, 0) ==
		      NULL);

		reset();
		feed(9, 1000, 0, SYN, 0, 0, 100);
		first = S_SEQ;
		reset();
		feed(9, 1000, 0, SYN, 0, 0, 100);
		CHECK(S_SEQ == first);
		/* The clock part: 250 per millisecond. */
		reset();
		feed(9, 1000, 0, SYN, 0, 0, 101);
		CHECK(S_SEQ == first + 250);
		/* Another port or another key: an unrelated number. */
		reset();
		ls_tcp_listen(&nif, 10, handler, NULL);
		feed(10, 1000, 0, SYN, 0, 0, 100);
		second = S_SEQ;
		CHECK(second != first);
		reset();
		ls_tcp_set_secret(&nif, other);
		feed(9, 1000, 0, SYN, 0, 0, 100);
		CHECK(S_SEQ != first && S_SEQ != second);
	}

	/* RFC 5961: data with too old or too new an ACK is dropped. */
	reset();
	n = open_conn();
	CHECK(conn->max_wnd == 8192);
	feed(9, 1001, n - 8193, ACK, 10, 0, 0);
	CHECK(S_FLAGS == ACK && S_ACK == 1001 && conn->rcv_len == 0);
	feed(9, 1001, n + 1, ACK, 10, 0, 0);
	CHECK(conn->rcv_len == 0);
	feed(9, 1001, n - 8192, ACK, 10, 0, 0);
	CHECK(conn->rcv_len == 10 && conn->snd_una == n);

	/* Receive, then read. */
	{
		static unsigned char big[LS_TCP_SNDBUF + 100];
		unsigned char got[200];

		reset();
		n = open_conn();
		feed(9, 1001, n, ACK, 10, 0, 0);
		CHECK(datas == 1 && conn->rcv_len == 10);
		CHECK(ls_tcp_recv(&nif, conn, got, 4, 0) == 4);
		CHECK(ls_tcp_recv(&nif, conn, got, sizeof(got), 0) == 6);

		/* Send: split by MSS (536 here), then retransmitted. */
		for (i = 0; i < (int)sizeof(big); i++)
			big[i] = (unsigned char)(i * 7);
		sent_count = 0;
		CHECK(ls_tcp_send(&nif, conn, big, 1000, 10) == 1000);
		CHECK(sent_count == 2 && conn->snd_nxt == n + 1000);
		CHECK(S_SEQ == n + 536 &&
		      memcmp(sent + 54, big + 536, 464) == 0);
		sent_count = 0;
		ls_tcp_tick(&nif, 10 + LS_TCP_MIN_RTO - 1);
		CHECK(sent_count == 0);
		ls_tcp_tick(&nif, 10 + LS_TCP_MIN_RTO);
		CHECK(sent_count == 1 && S_SEQ == n && conn->cwnd == 536);
		sent_count = 0;
		feed(9, 1011, n + 536, ACK, 0, 0, 12); /* partial ACK */
		CHECK(sent_count == 1 && S_SEQ == n + 536);
		CHECK(conn->snd_len == 464 && conn->snd_una == n + 536);
		CHECK(memcmp(conn->sndbuf + conn->snd_head, big + 536, 464) ==
		      0);

		/* Still repairing the timeout: duplicates do not resend. */
		sent_count = 0;
		for (i = 0; i < 3; i++)
			feed(9, 1011, n + 536, ACK, 0, 0, 12);
		CHECK(sent_count == 0);

		/* FIN waits for queued data. */
		feed(9, 1011, n + 1000, ACK, 0, 0, 12);
		window = 100;
		feed(9, 1011, n + 1000, ACK, 0, 0, 12);
		CHECK(ls_tcp_send(&nif, conn, big, 150, 12) == 150);
		ls_tcp_close(&nif, conn, 12);
		CHECK(!conn->fin_sent && conn->state == LS_TCP_FIN_WAIT_1);
		feed(9, 1011, n + 1100, ACK, 0, 0, 12);
		CHECK(conn->fin_sent && S_FLAGS == (FIN | ACK));
		feed(9, 1011, n + 1151, ACK, 0, 0, 12);
		CHECK(conn->state == LS_TCP_FIN_WAIT_2);

		/* A shut window is probed, and never kills the link. */
		reset();
		window = 0;
		n = open_conn();
		sent_count = 0;
		CHECK(ls_tcp_send(&nif, conn, big, sizeof(big), 0) ==
		      LS_TCP_SNDBUF);
		CHECK(sent_count == 0);
		for (i = 1; i < 500; i++) {
			ls_tcp_tick(&nif, i * 1000);
			feed(9, 1001, n, ACK, 0, 0, i * 1000);
		}
		CHECK(sent_count > 5 && conn->state == LS_TCP_ESTABLISHED);
		window = 8192;
		feed(9, 1001, n + 1, ACK, 0, 0, 500000);
		/* It opens: cwnd now limits what goes out. */
		CHECK(conn->snd_nxt > n + 1 &&
		      conn->snd_nxt <= n + conn->cwnd + 1);

		/* A full receive buffer shuts our window. */
		reset();
		n = open_conn();
		for (i = 0; i < LS_TCP_WINDOW / 100 + 10; i++)
			feed(9, 1001 + 100 * i, n, ACK, 100, 0, 0);
		CHECK(conn->rcv_len == LS_TCP_WINDOW);
		CHECK(sent[48] == 0 && sent[49] == 0);
		sent_count = 0;
		CHECK(ls_tcp_recv(&nif, conn, big, 2000, 0) == 2000);
		CHECK(sent_count == 1 && sent[48] == 2000 >> 8);
	}

	test_frag_needed();
	test_pmtu_cache();
	test_probe();
	test_black_hole();
	test_delack();
	test_window();
	test_timeout();
	test_fast_recovery();

	printf("%s\n", bad ? "TCP tests failed" : "TCP tests passed");
	return bad != 0;
}
