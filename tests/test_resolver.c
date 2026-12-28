/*
 * libresock - resolver tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libresock/dns.h"
#include "libresock/ether.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

static const unsigned char our_mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char our_ip[4] = { 10, 0, 0, 2 };
static const unsigned char server[4] = { 10, 0, 0, 1 };
static const unsigned char secret[16] = "0123456789abcde";

static struct ls_netif nif;
static struct ls_dns dns;
static int bad, queries, loss, results;
static unsigned char query[600]; /* last DNS message sent */
static size_t query_len;
static unsigned int query_port;
static unsigned char query_to[4];
static enum ls_dns_status last;
static unsigned char last_ip[4];
static char last_name[LS_DNS_MAX_NAME + 1];
static const char *chain; /* looked up from the callback */

static int fake_xmit(void *ctx, const unsigned char *f, size_t len)
{
	(void)ctx;
	if (f[12] != 8 || f[13] != 0 || len < 42)
		return 0; /* ARP */
	queries++;
	memcpy(query_to, f + 30, 4);
	query_port = ((unsigned int)f[34] << 8) | f[35];
	query_len = (((size_t)f[38] << 8) | f[39]) - 8;
	memcpy(query, f + 42, query_len);
	return 0;
}

static void done(struct ls_netif *n, const char *name, enum ls_dns_status s,
		 const unsigned char *ip, ls_time_t now, void *ctx)
{
	const char *next = chain;

	(void)n;
	(void)ctx;
	results++;
	last = s;
	strcpy(last_name, name);
	CHECK((ip != NULL) == (s == LS_DNS_OK));
	if (ip != NULL)
		memcpy(last_ip, ip, 4);
	chain = NULL;
	if (next != NULL)
		CHECK(ls_dns_resolve(&dns, next, done, NULL, now) == 0);
}

static void arp_reply(ls_time_t now)
{
	unsigned char f[60] = { 2,  0, 0, 0, 0, 2, 2, 0, 0, 0, 0,  1, 8, 6,
				0,  1, 8, 0, 6, 4, 0, 2, 2, 0, 0,  0, 0, 1,
				10, 0, 0, 1, 2, 0, 0, 0, 0, 2, 10, 0, 0, 2 };

	ls_ether_input(&nif, f, sizeof(f), now);
}

static void setup(void)
{
	ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);
	nif.netmask[0] = nif.netmask[1] = nif.netmask[2] = 255;
	CHECK(ls_dns_init(&dns, &nif, server, secret) == 0);
	queries = results = 0;
	chain = NULL;
	arp_reply(0);
}

/* Answer the last query from src:sport with address 1.2.3.n. */
static void answer(const unsigned char *src, unsigned int sport,
		   unsigned int id_change, int rcode, int ttl, int n,
		   ls_time_t now)
{
	unsigned char seg[700] = { 0 }, *m = seg + 8;
	size_t len = query_len;

	memcpy(m, query, query_len);
	m[1] ^= (unsigned char)id_change;
	m[2] = 0x81;
	m[3] = (unsigned char)(0x80 | rcode);
	if (rcode == 0) {
		unsigned char rr[16] = { 0xc0, 12, 0, 1, 0, 1, 0, 0,
					 0,    0,  0, 4, 1, 2, 3, 0 };

		rr[8] = (unsigned char)(ttl >> 8);
		rr[9] = (unsigned char)ttl;
		rr[15] = (unsigned char)n;
		m[7] = 1;
		memcpy(m + len, rr, sizeof(rr));
		len += sizeof(rr);
	}
	len += 8;
	seg[0] = (unsigned char)(sport >> 8);
	seg[1] = (unsigned char)sport;
	seg[2] = (unsigned char)(query_port >> 8);
	seg[3] = (unsigned char)query_port;
	seg[4] = (unsigned char)(len >> 8);
	seg[5] = (unsigned char)len;
	ls_udp_input(&nif, src, nif.ip, seg, len, now);
}

static void ok(int ttl, int n, ls_time_t now)
{
	answer(server, 53, 0, 0, ttl, n, now);
}

static void test_arp_delay(void)
{
	setup();
	nif.arp.entry[0].used = 0; /* forget the server's MAC */
	CHECK(ls_dns_resolve(&dns, "A.io.", done, NULL, 0) == 0);
	ls_dns_tick(&dns, 100);
	CHECK(queries == 0);
	arp_reply(150);
	ls_dns_tick(&dns, 200);
	CHECK(queries == 1);
	ok(60, 4, 210);
	CHECK(results == 1 && last == LS_DNS_OK && last_ip[3] == 4);
	CHECK(strcmp(last_name, "a.io") == 0);
}

static void test_retry_and_timeout(void)
{
	unsigned int port, id;
	ls_time_t t;

	setup();
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 0) == 0);
	port = query_port;
	id = query[1];
	for (t = 100; t < 7000; t += 100) {
		ls_dns_tick(&dns, t);
		CHECK(queries == (t < 1000 ? 1 : t < 3000 ? 2 : 3));
	}
	CHECK(query_port == port && query[1] == id && results == 0);
	ls_dns_tick(&dns, 7000);
	CHECK(results == 1 && last == LS_DNS_TIMEOUT);
	ok(60, 4, 7001); /* too late */
	CHECK(results == 1);
}

static void test_forged(void)
{
	static const unsigned char other[4] = { 10, 0, 0, 9 };

	setup();
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 0) == 0);
	answer(other, 53, 0, 0, 60, 9, 1);  /* wrong address */
	answer(server, 54, 0, 0, 60, 9, 1); /* wrong port */
	answer(server, 53, 1, 0, 60, 9, 1); /* wrong ID */
	query[13] = 'b';
	ok(60, 9, 1); /* wrong question */
	query[13] = 'a';
	CHECK(results == 0);
	ok(60, 4, 2);
	CHECK(results == 1 && last_ip[3] == 4);
}

static void test_errors(void)
{
	int i;
	char name[8] = "n0.io";

	setup();
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 0) == 0);
	answer(server, 53, 0, 3, 0, 0, 1);
	CHECK(results == 1 && last == LS_DNS_NO_NAME);
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 2) == 0);
	answer(server, 53, 0, 2, 0, 0, 3);
	CHECK(results == 2 && last == LS_DNS_SERVER_FAILURE);
	CHECK(queries == 2); /* failures are not cached */

	CHECK(ls_dns_resolve(&dns, "a..io", done, NULL, 4) == -1);
	for (i = 0; i < LS_DNS_QUERIES; i++, name[1]++)
		CHECK(ls_dns_resolve(&dns, name, done, NULL, 4) == 0);
	CHECK(ls_dns_resolve(&dns, "x.io", done, NULL, 4) == -1);
	ls_dns_tick(&dns, 8000);
	CHECK(results == 2 + LS_DNS_QUERIES);
	for (i = 0; i < LS_UDP_PORTS; i++)
		CHECK(nif.udp[i].port == 0); /* all released */
}

static void lookup(const char *name, int ttl, int n, ls_time_t now)
{
	int before = queries;

	CHECK(ls_dns_resolve(&dns, name, done, NULL, now) == 0);
	CHECK(queries == before + 1);
	ok(ttl, n, now);
}

static void test_cache(void)
{
	char name[8] = "n0.io";
	int i, before;

	setup();
	lookup("a.io", 60, 4, 0);
	before = results;
	CHECK(ls_dns_resolve(&dns, "A.IO.", done, NULL, 1000) == 0);
	CHECK(results == before && queries == 1); /* not yet */
	chain = "a.io";
	ls_dns_tick(&dns, 1001);
	CHECK(results == before + 1 && last_ip[3] == 4);
	ls_dns_tick(&dns, 1002); /* the chained one */
	CHECK(results == before + 2 && queries == 1);
	lookup("a.io", 0, 5, 60000);  /* expired */
	lookup("a.io", 60, 6, 60001); /* TTL 0 not kept */

	/* Fill the cache; the entry closest to expiring is replaced. */
	setup();
	for (i = 0; i < LS_DNS_CACHE; i++, name[1]++)
		lookup(name, i == 3 ? 100 : 200, i, 0);
	lookup("new.io", 200, 1, 1);
	before = queries;
	CHECK(ls_dns_resolve(&dns, "n0.io", done, NULL, 2) == 0);
	CHECK(queries == before);
	ls_dns_tick(&dns, 3);
	lookup("n3.io", 200, 3, 4);
}

/* Lose 5% of queries and of replies, as libresockd -l 5 would. */
static void test_loss(void)
{
	int i, good = 0;
	ls_time_t t = 0;

	setup();
	srand(1);
	for (i = 0; i < 200; i++) {
		char name[16];
		int seen = queries, before = results;

		sprintf(name, "h%d.io", i);
		CHECK(ls_dns_resolve(&dns, name, done, NULL, t) == 0);
		while (results == before) {
			if (queries != seen) {
				seen = queries;
				if (rand() % 100 >= 5 && rand() % 100 >= 5)
					ok(60, 1, t);
			}
			if (results == before)
				ls_dns_tick(&dns, t += 100);
		}
		good += last == LS_DNS_OK;
		loss += queries;
	}
	CHECK(good >= 198);
}

static const unsigned char second[4] = { 10, 0, 0, 5 };

/* Two servers, both with a known MAC address. */
static void setup_two(void)
{
	setup();
	nif.arp.entry[1] = nif.arp.entry[0];
	memcpy(nif.arp.entry[1].ip, second, 4);
	CHECK(ls_dns_add_server(&dns, second) == 0);
	CHECK(ls_dns_add_server(&dns, second) == 0 && dns.servers == 2);
}

/* Done when: a lookup succeeds with the first server down. */
static void test_first_down(void)
{
	setup_two();
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 0) == 0);
	CHECK(memcmp(query_to, server, 4) == 0);
	answer(second, 53, 0, 0, 60, 9, 10); /* not asked yet */
	CHECK(results == 0);
	ls_dns_tick(&dns, 1000);
	CHECK(queries == 2 && memcmp(query_to, second, 4) == 0);
	answer(second, 53, 0, 0, 60, 4, 1010);
	CHECK(results == 1 && last == LS_DNS_OK && last_ip[3] == 4);
}

static void test_server_failure(void)
{
	setup_two();
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 0) == 0);
	answer(server, 53, 0, 2, 0, 0, 10);
	/* The second is asked at once. */
	CHECK(results == 0 && queries == 2);
	CHECK(memcmp(query_to, second, 4) == 0);
	answer(server, 53, 0, 2, 0, 0, 11); /* a duplicate */
	CHECK(results == 0 && queries == 2);
	answer(second, 53, 0, 5, 0, 0, 20);
	CHECK(results == 1 && last == LS_DNS_SERVER_FAILURE);
}

static void test_cancel(void)
{
	int a, b, i;

	setup();
	CHECK(ls_dns_resolve(&dns, "a.io", done, &a, 0) == 0);
	CHECK(ls_dns_resolve(&dns, "b.io", done, &b, 0) == 0);
	CHECK(ls_dns_cancel(&dns, done, &a) == 1);
	CHECK(ls_dns_cancel(&dns, done, &a) == 0);
	ls_dns_tick(&dns, 7000);
	CHECK(results == 1 && strcmp(last_name, "b.io") == 0);
	for (i = 0; i < LS_UDP_PORTS; i++)
		CHECK(nif.udp[i].port == 0);
}

/* "No such name" with an SOA record: cached for its MINIMUM, 30 s. */
static void test_negative_cache(void)
{
	static const unsigned char soa[] = { 0xc0, 12, 0,  6, 0, 1, 0, 0, 1,
					     0,	   0,  22, 0, 0, 0, 0, 0, 1,
					     0,	   0,  0,  1, 0, 0, 0, 1, 0,
					     0,	   0,  1,  0, 0, 0, 30 };
	unsigned char m[600];
	struct ls_dns_answer got;
	unsigned char seg[700] = { 0, 53 };
	size_t len;

	setup();
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 0) == 0);
	memcpy(m, query, query_len);
	m[2] = 0x81;
	m[3] = 0x83;
	m[9] = 1; /* one authority record */
	memcpy(m + query_len, soa, sizeof(soa));
	len = query_len + sizeof(soa);
	CHECK(ls_dns_parse_reply(m, len, ((unsigned int)m[0] << 8) | m[1],
				 "a.io", &got) == LS_DNS_NO_NAME);
	CHECK(got.ttl == 30);
	memcpy(seg + 8, m, len);
	seg[2] = (unsigned char)(query_port >> 8);
	seg[3] = (unsigned char)query_port;
	seg[4] = (unsigned char)((len + 8) >> 8);
	seg[5] = (unsigned char)(len + 8);
	ls_udp_input(&nif, server, nif.ip, seg, len + 8, 0);
	CHECK(results == 1 && last == LS_DNS_NO_NAME);
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 29000) == 0);
	ls_dns_tick(&dns, 29001);
	CHECK(results == 2 && last == LS_DNS_NO_NAME && queries == 1);
	CHECK(ls_dns_resolve(&dns, "a.io", done, NULL, 30000) == 0);
	CHECK(queries == 2);
}

int main(void)
{
	test_first_down();
	test_server_failure();
	test_cancel();
	test_negative_cache();
	test_arp_delay();
	test_retry_and_timeout();
	test_forged();
	test_errors();
	test_cache();
	test_loss();
	if (bad)
		return 1;
	printf("test_resolver: ok\n");
	return 0;
}
