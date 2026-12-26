/*
 * libresock - Ethernet and ARP tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libresock/ether.h"
#include "libresock/ip.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

static unsigned char sent[1600];
static size_t sent_len;
static int sent_count;
static int bad;

static int fake_xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	memcpy(sent, frame, len);
	sent_len = len;
	sent_count++;
	return 0;
}

static const unsigned char our_mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char our_ip[4] = { 10, 0, 0, 2 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };

/* "Who has 10.0.0.2?  Tell 10.0.0.1" */
static const unsigned char request[42] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0,  1, 8, 6,
	0,    1,    8,	  0,	6,    4,    0, 1, 2, 0, 0,  0, 0, 1,
	10,   0,    0,	  1,	0,    0,    0, 0, 0, 0, 10, 0, 0, 2
};

/* Use an exact-size heap copy so AddressSanitizer catches over-reads. */
static void feed(struct ls_netif *nif, const unsigned char *f, size_t len,
		 ls_time_t now)
{
	unsigned char *copy = malloc(len ? len : 1);

	if (copy == NULL)
		exit(1);
	memcpy(copy, f, len);
	ls_ether_input(nif, copy, len, now);
	free(copy);
}

/* Feed the request with one byte changed; expect silence. */
static void rejects(struct ls_netif *nif, size_t off, unsigned char val)
{
	unsigned char f[42];
	int before = sent_count;

	memcpy(f, request, sizeof(f));
	f[off] = val;
	feed(nif, f, sizeof(f), 0);
	CHECK(sent_count == before);
}

/* An ARP reply from 10.0.0.1. */
static void answer(struct ls_netif *nif, ls_time_t now)
{
	unsigned char r[42];

	memcpy(r, request, sizeof(r));
	memcpy(r, our_mac, 6);
	r[21] = 2;
	memcpy(r + 38, nif->ip, 4);
	feed(nif, r, sizeof(r), now);
}

static void test_pending(void)
{
	static const unsigned char other[4] = { 10, 0, 0, 9 };
	static struct ls_netif nif;
	unsigned char data[1] = { 0 };
	int i;

	ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);

	/* Held, with one request; the fourth for a hop does not fit. */
	sent_count = 0;
	for (i = 0; i < LS_ARP_PER_HOP; i++) {
		data[0] = (unsigned char)i;
		CHECK(ls_ip_output(&nif, peer_ip, 17, data, 1, 0) == 0);
	}
	CHECK(ls_ip_output(&nif, peer_ip, 17, data, 1, 0) == -1);
	CHECK(sent_count == 1 && sent[13] == 0x06);

	/* The reply releases them in order. */
	sent_count = 0;
	answer(&nif, 10);
	CHECK(sent_count == LS_ARP_PER_HOP && sent[13] == 0x00);
	CHECK(sent[34] == LS_ARP_PER_HOP - 1);
	CHECK(nif.arp.pending_count == 0);

	/* No refresh while fresh, one per second close to expiry. */
	sent_count = 0;
	ls_ip_output(&nif, peer_ip, 17, data, 1, 100);
	CHECK(sent_count == 1);
	sent_count = 0;
	i = 10 + LS_ARP_TTL - LS_ARP_REFRESH;
	ls_ip_output(&nif, peer_ip, 17, data, 1, i);
	ls_ip_output(&nif, peer_ip, 17, data, 1, i + 1);
	CHECK(sent_count == 3); /* one request, two packets */

	/* Requests repeat, then the packet is given up. */
	sent_count = 0;
	CHECK(ls_ip_output(&nif, other, 17, data, 1, 0) == 0);
	ls_arp_tick(&nif, LS_ARP_RETRY - 1);
	CHECK(sent_count == 1);
	ls_arp_tick(&nif, LS_ARP_RETRY);
	CHECK(sent_count == 2);
	ls_arp_tick(&nif, LS_ARP_HOLD);
	CHECK(sent_count == 2 && nif.arp.pending_count == 0);

	/* The queue is bounded across hops. */
	for (i = 0; i < LS_ARP_PENDING + 1; i++) {
		unsigned char ip[4] = { 10, 0, 0, 20 };

		ip[3] = (unsigned char)(20 + i);
		CHECK(ls_ip_output(&nif, ip, 17, data, 1, 0) ==
		      (i < LS_ARP_PENDING ? 0 : -1));
	}

	/* Nothing stale or from an old address is sent. */
	for (i = 0; i < 2; i++) {
		ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);
		ls_ip_output(&nif, peer_ip, 17, data, 1, 0);
		if (i == 1)
			nif.ip[3] = 3;
		sent_count = 0;
		answer(&nif, i == 0 ? LS_ARP_HOLD : 10);
		CHECK(sent_count == 0 && nif.arp.pending_count == 0);
	}
}

int main(void)
{
	static struct ls_netif nif;
	unsigned char f[42];
	const unsigned char *mac;
	size_t len;
	int i;

	ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);

	for (len = 0; len < sizeof(request); len++)
		feed(&nif, request, len, 0);
	CHECK(sent_count == 0);

	rejects(&nif, 0, 0x04);	 /* not our MAC or broadcast */
	rejects(&nif, 13, 0x00); /* not ARP */
	rejects(&nif, 15, 2);	 /* hardware type */
	rejects(&nif, 18, 8);	 /* hardware length */
	rejects(&nif, 19, 16);	 /* protocol length */
	rejects(&nif, 21, 3);	 /* operation */
	rejects(&nif, 22, 3);	 /* group sender MAC */
	rejects(&nif, 31, 2);	 /* sender claims our IP */
	rejects(&nif, 41, 9);	 /* for another host */
	CHECK(ls_arp_lookup(&nif.arp, peer_ip, 0) == NULL);

	feed(&nif, request, sizeof(request), 100);
	CHECK(sent_count == 1);
	CHECK(sent_len == LS_ETH_MIN_LEN);
	CHECK(memcmp(sent, request + 6, 6) == 0);
	CHECK(memcmp(sent + 6, our_mac, 6) == 0);
	CHECK(sent[21] == 2);
	CHECK(memcmp(sent + 22, our_mac, 6) == 0);
	CHECK(memcmp(sent + 28, our_ip, 4) == 0);
	CHECK(memcmp(sent + 38, peer_ip, 4) == 0);
	for (i = 42; i < LS_ETH_MIN_LEN; i++)
		CHECK(sent[i] == 0);

	mac = ls_arp_lookup(&nif.arp, peer_ip, 100);
	CHECK(mac != NULL && memcmp(mac, request + 6, 6) == 0);
	CHECK(ls_arp_lookup(&nif.arp, peer_ip, 100 + LS_ARP_TTL) == NULL);

	/* A full cache evicts the oldest entry. */
	memcpy(f, request, sizeof(f));
	for (i = 0; i < LS_ARP_CACHE_SIZE; i++) {
		f[31] = (unsigned char)(10 + i);
		feed(&nif, f, sizeof(f), 101 + i);
	}
	CHECK(ls_arp_lookup(&nif.arp, peer_ip, 140) == NULL);
	CHECK(ls_arp_lookup(&nif.arp, f + 28, 140) != NULL);

	test_pending();

	printf("%s\n", bad ? "ARP tests failed" : "ARP tests passed");
	return bad != 0;
}
