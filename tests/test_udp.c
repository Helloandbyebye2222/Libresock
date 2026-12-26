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
#include "libresock/icmp.h"
#include "libresock/ip.h"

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
	ls_udp_input(nif, peer_ip, our_ip, copy, len, 0);
	free(copy);
}

/* A frame from the peer to our MAC, with a checksummed UDP datagram. */
static void receive(struct ls_netif *nif, const unsigned char *dst,
		    unsigned int proto, unsigned int port)
{
	unsigned char f[14 + 20 + 11] = { 0 };
	unsigned char *ip = f + 14, *seg = ip + 20;
	unsigned int sum;

	memcpy(f, our_mac, 6);
	f[6] = 2;
	f[11] = 1;
	f[12] = 8;
	ip[0] = 0x45;
	ip[3] = 20 + 11;
	ip[8] = 64;
	ip[9] = (unsigned char)proto;
	memcpy(ip + 12, peer_ip, 4);
	memcpy(ip + 16, dst, 4);
	sum = ls_checksum(ip, 20);
	ip[10] = (unsigned char)(sum >> 8);
	ip[11] = (unsigned char)(sum & 0xff);
	seg[1] = 67;
	seg[3] = (unsigned char)port;
	seg[5] = 11;
	memcpy(seg + 8, "hi!", 3);
	sum = ls_checksum_pseudo(peer_ip, dst, LS_IP_P_UDP, seg, 11);
	seg[6] = (unsigned char)(sum >> 8);
	seg[7] = (unsigned char)(sum & 0xff);
	ls_ether_input(nif, f, sizeof(f), 0);
}

static void test_broadcast(void)
{
	static struct ls_netif nif;
	static const unsigned char zero[4] = { 0 };
	static const unsigned char all[6] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	/* ARP request for 0.0.0.0 */
	static const unsigned char arp[42] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2,	0, 0, 0, 0,
		1,    8,    6,	  0,	1,    8,    0,	6, 4, 0, 1,
		2,    0,    0,	  0,	0,    1,    10, 0, 0, 1
	};
	int configured;

	for (configured = 0; configured < 2; configured++) {
		const unsigned char *ip = configured ? our_ip : zero;

		ls_netif_init(&nif, our_mac, ip, fake_xmit, NULL);
		CHECK(ls_udp_bind(&nif, 68, handler, NULL) == 0);
		CHECK(ls_udp_bind(&nif, 7, handler, NULL) == 0);

		/* Sent at once, with no ARP request. */
		sent_count = 0;
		CHECK(ls_udp_send(&nif, all, 68, 67, all, 3, 0) == 0);
		CHECK(sent_count == 1);
		CHECK(memcmp(sent, all, 6) == 0);
		CHECK(sent[12] == 8 && sent[13] == 0);
		CHECK(memcmp(sent + 26, ip, 4) == 0);
		CHECK(memcmp(sent + 30, all, 4) == 0);

		sent_count = 0;
		got_count = 0;
		receive(&nif, all, LS_IP_P_UDP, 68);
		CHECK(got_count == 1 && got_len == 3);
		receive(&nif, all, LS_IP_P_UDP, 7);
		receive(&nif, all, LS_IP_P_UDP, 9);
		CHECK(got_count == 1 && sent_count == 0);
	}

	ls_netif_init(&nif, our_mac, zero, fake_xmit, NULL);
	CHECK(ls_udp_bind(&nif, 68, handler, NULL) == 0);
	CHECK(ls_udp_bind(&nif, 7, handler, NULL) == 0);
	sent_count = 0;
	got_count = 0;
	/* Unicast to the address being offered. */
	receive(&nif, our_ip, LS_IP_P_UDP, 68);
	CHECK(got_count == 1);
	receive(&nif, our_ip, LS_IP_P_UDP, 7);
	receive(&nif, our_ip, LS_IP_P_UDP, 9);
	receive(&nif, our_ip, LS_IP_P_ICMP, 68);
	receive(&nif, our_ip, LS_IP_P_TCP, 68);
	ls_ether_input(&nif, arp, sizeof(arp), 0);
	CHECK(got_count == 1 && sent_count == 0);
	/* No unicast without an address, not even an ARP request. */
	CHECK(ls_udp_send(&nif, peer_ip, 68, 67, all, 3, 0) == -1);
	CHECK(sent_count == 0);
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

	test_broadcast();
	got_count = 0;
	sent_count = 0;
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
