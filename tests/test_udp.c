/*
 * libresock - UDP tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

static unsigned char sent[1600];
static int sent_count, got_count, bad;
static size_t got_len;
static struct ls_udp_peer got_peer;

static int fake_xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	memcpy(sent, frame, len);
	sent_count++;
	return 0;
}

static void handler(struct ls_netif *nif, const struct ls_udp_peer *peer,
		    const unsigned char *data, size_t len, ls_time_t now,
		    void *ctx)
{
	(void)nif;
	(void)data;
	(void)now;
	(void)ctx;
	got_count++;
	got_len = len;
	got_peer = *peer;
}

static const unsigned char our_mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char our_ip[4] = { 10, 0, 0, 2 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };

/* Exact-size heap copy so AddressSanitizer catches over-reads. */
static void feed(struct ls_netif *nif, const unsigned char *seg, size_t len)
{
	unsigned char *copy = malloc(len ? len : 1);

	if (copy == NULL)
		exit(1);
	memcpy(copy, seg, len);
	ls_udp_input(nif, peer_ip, copy, len, 0);
	free(copy);
}

int main(void)
{
	static struct ls_netif nif;
	/* 10.0.0.1:4000 -> 10.0.0.2:7, "hi!", checksum filled below */
	unsigned char seg[11] = {
		0x0f, 0xa0, 0, 7, 0, 11, 0, 0, 'h', 'i', '!'
	};
	unsigned char pseudo[12 + 11] = {
		10, 0, 0, 1, 10, 0, 0, 2, 0, 17, 0, 11
	};
	/* ARP reply teaching the stack the peer's address */
	static const unsigned char arp[42] = {
		2, 0, 0, 0, 0, 2, 2, 0,	 0, 0, 0, 1, 8, 6, 0, 1, 8, 0,	6, 4, 0,
		2, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1, 2, 0, 0, 0, 0, 2, 10, 0, 0, 2
	};
	unsigned char copy[11];
	unsigned int sum, p;
	size_t i;

	ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);
	memcpy(pseudo + 12, seg, 11);
	sum = ls_checksum(pseudo, sizeof(pseudo));
	seg[6] = (unsigned char)(sum >> 8);
	seg[7] = (unsigned char)(sum & 0xff);

	CHECK(ls_udp_bind(&nif, 0, handler, NULL) == -1);
	CHECK(ls_udp_bind(&nif, 7, NULL, NULL) == -1);
	CHECK(ls_udp_bind(&nif, 7, handler, NULL) == 0);
	CHECK(ls_udp_bind(&nif, 7, handler, NULL) == -1);

	for (i = 0; i < sizeof(seg); i++)
		feed(&nif, seg, i);
	CHECK(got_count == 0);

	memcpy(copy, seg, 11);
	copy[10] = '?';
	feed(&nif, copy, 11);
	memcpy(copy, seg, 11);
	copy[5] = 7;
	feed(&nif, copy, 11);
	memcpy(copy, seg, 11);
	copy[5] = 12;
	feed(&nif, copy, 11);
	CHECK(got_count == 0);

	feed(&nif, seg, 11);
	CHECK(got_count == 1 && got_len == 3);
	CHECK(got_peer.port == 4000 && got_peer.local_port == 7);

	memcpy(copy, seg, 11);
	copy[6] = copy[7] = 0;
	feed(&nif, copy, 11);
	CHECK(got_count == 2); /* checksum is optional */

	ls_udp_unbind(&nif, 7);
	feed(&nif, seg, 11);
	CHECK(got_count == 2);
	for (p = 1; p <= LS_UDP_PORTS; p++)
		CHECK(ls_udp_bind(&nif, p, handler, NULL) == 0);
	CHECK(ls_udp_bind(&nif, 999, handler, NULL) == -1);

	ls_ether_input(&nif, arp, sizeof(arp), 0);
	CHECK(ls_udp_send(&nif, peer_ip, 7, 4000, seg + 8, 3, 0) == 0);
	CHECK(sent_count == 1 && sent[23] == 17);
	memcpy(pseudo, our_ip, 4);
	memcpy(pseudo + 4, peer_ip, 4);
	memcpy(pseudo + 12, sent + 34, 11);
	CHECK(ls_checksum(pseudo, sizeof(pseudo)) == 0);
	CHECK(memcmp(sent + 42, "hi!", 3) == 0);
	CHECK(ls_udp_send(&nif, peer_ip, 7, 4000, seg, LS_UDP_MAX_DATA + 1,
			  0) == -1);
	CHECK(ls_udp_send(&nif, peer_ip, 7, 0, seg, 3, 0) == -1);

	printf("%s\n", bad ? "UDP tests failed" : "UDP tests passed");
	return bad != 0;
}
