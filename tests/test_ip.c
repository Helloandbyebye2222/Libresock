/*
 * libresock - IPv4 and ICMP tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libresock/checksum.h"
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
static const unsigned char peer_mac[6] = { 2, 0, 0, 0, 0, 1 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };

static void put16(unsigned char *p, unsigned int v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)(v & 0xff);
}

/* Recompute both checksums, so a test fails only for its own reason. */
static void seal(unsigned char *f, size_t icmp_len)
{
	unsigned char *ip = f + 14;
	size_t hlen = (size_t)(ip[0] & 0x0f) * 4;

	put16(ip + 10, 0);
	put16(ip + 10, ls_checksum(ip, hlen));
	put16(ip + hlen + 2, 0);
	put16(ip + hlen + 2, ls_checksum(ip + hlen, icmp_len));
}

/* Build an echo request; returns the frame length. */
static size_t echo(unsigned char *f, size_t data)
{
	size_t icmp_len = 8 + data, i;

	memset(f, 0, 14 + 20 + icmp_len);
	memcpy(f, our_mac, 6);
	memcpy(f + 6, peer_mac, 6);
	put16(f + 12, 0x0800);
	f[14] = 0x45;
	put16(f + 16, (unsigned int)(20 + icmp_len));
	f[22] = 64;
	f[23] = 1;
	memcpy(f + 26, peer_ip, 4);
	memcpy(f + 30, our_ip, 4);
	f[34] = 8;
	put16(f + 38, 0x1234);
	put16(f + 40, 1);
	for (i = 0; i < data; i++)
		f[42 + i] = (unsigned char)i;
	seal(f, icmp_len);
	return 14 + 20 + icmp_len;
}

/* Use an exact-size heap copy so AddressSanitizer catches over-reads. */
static void feed(struct ls_netif *nif, const unsigned char *f, size_t len)
{
	unsigned char *copy = malloc(len ? len : 1);

	if (copy == NULL)
		exit(1);
	memcpy(copy, f, len);
	ls_ether_input(nif, copy, len, 0);
	free(copy);
}

/* One changed byte must produce silence. */
static void rejects(struct ls_netif *nif, size_t off, unsigned char val,
		    int reseal)
{
	unsigned char f[128];
	size_t len = echo(f, 8);
	int before = sent_count;

	f[off] = val;
	if (reseal)
		seal(f, 16);
	feed(nif, f, len);
	if (sent_count != before)
		fprintf(stderr, "accepted byte %lu = %u\n", (unsigned long)off,
			val);
	CHECK(sent_count == before);
}

static void test_route(void)
{
	static const unsigned char mask[4] = { 255, 255, 255, 0 };
	static const unsigned char holes[4] = { 255, 0, 255, 0 };
	static const unsigned char gw[4] = { 10, 0, 0, 1 };
	static const unsigned char outside[4] = { 10, 0, 1, 1 };
	static const unsigned char bcast[4] = { 10, 0, 0, 255 };
	static const unsigned char far[4] = { 192, 0, 2, 7 };
	static const unsigned char reply[42] = {
		2, 0, 0, 0, 0, 2, 2, 0,	 0, 0, 0, 1, 8, 6, 0, 1, 8, 0,	6, 4, 0,
		2, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1, 2, 0, 0, 0, 0, 2, 10, 0, 0, 2
	};
	static struct ls_netif nif;
	unsigned char f[128];
	size_t len;

	ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);
	CHECK(ls_ip_next_hop(&nif, far) == far); /* no netmask yet */
	CHECK(ls_netif_set_route(&nif, holes, gw) == -1);
	CHECK(ls_netif_set_route(&nif, mask, outside) == -1);
	CHECK(ls_netif_set_route(&nif, mask, our_ip) == -1);
	CHECK(ls_netif_set_route(&nif, mask, bcast) == -1);

	/* A netmask without a gateway: off-subnet hosts are unreachable. */
	CHECK(ls_netif_set_route(&nif, mask, NULL) == 0);
	sent_count = 0;
	CHECK(ls_ip_output(&nif, far, 17, f, 8, 0) == -1);
	CHECK(sent_count == 0);

	/* With a gateway, ARP asks for it, not for the far host. */
	CHECK(ls_netif_set_route(&nif, mask, gw) == 0);
	len = echo(f, 8);
	memcpy(f + 26, far, 4);
	seal(f, 16);
	feed(&nif, f, len);
	CHECK(sent_count == 1 && sent[13] == 0x06 && sent[21] == 1);
	CHECK(memcmp(sent + 38, gw, 4) == 0);

	/* The reply goes to the gateway's MAC, addressed to the far host. */
	feed(&nif, reply, sizeof(reply));
	sent_count = 0;
	feed(&nif, f, len);
	CHECK(sent_count == 1 && memcmp(sent, peer_mac, 6) == 0);
	CHECK(memcmp(sent + 30, far, 4) == 0);

	/* Never answer our subnet's broadcast address. */
	memcpy(f + 26, bcast, 4);
	seal(f, 16);
	sent_count = 0;
	feed(&nif, f, len);
	CHECK(sent_count == 0);
}

int main(void)
{
	static const unsigned char vec[8] = { 0x00, 0x01, 0xf2, 0x03,
					      0xf4, 0xf5, 0xf6, 0xf7 };
	static struct ls_netif nif;
	static unsigned char f[1600];
	size_t len, i;

	CHECK(ls_checksum(vec, sizeof(vec)) == 0x220d);
	ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);

	/* Unknown peer: we ask for its address instead of replying. */
	len = echo(f, 8);
	feed(&nif, f, len);
	CHECK(sent_count == 1 && sent[13] == 0x06 && sent[21] == 1);
	CHECK(memcmp(sent + 38, peer_ip, 4) == 0);

	/* The peer answers. */
	{
		unsigned char r[42] = { 2, 0, 0, 0, 0, 2,  2,  0, 0, 0, 0,
					1, 8, 6, 0, 1, 8,  0,  6, 4, 0, 2,
					2, 0, 0, 0, 0, 1,  10, 0, 0, 1, 2,
					0, 0, 0, 0, 2, 10, 0,  0, 2 };
		feed(&nif, r, sizeof(r));
	}

	sent_count = 0;
	for (i = 0; i < len; i++)
		feed(&nif, f, i);
	CHECK(sent_count == 0);

	rejects(&nif, 14, 0x65, 1); /* version */
	rejects(&nif, 14, 0x44, 0); /* header too short */
	rejects(&nif, 14, 0x4f, 0); /* header longer than packet */
	rejects(&nif, 17, 19, 1);   /* total shorter than header */
	rejects(&nif, 16, 9, 1);    /* total longer than frame */
	rejects(&nif, 24, 0xee, 0); /* IP checksum */
	rejects(&nif, 20, 0x20, 1); /* first fragment */
	rejects(&nif, 21, 1, 1);    /* later fragment */
	rejects(&nif, 23, 99, 1);   /* protocol */
	rejects(&nif, 33, 3, 1);    /* not our IP */
	rejects(&nif, 26, 224, 1);  /* multicast source */
	rejects(&nif, 34, 0, 1);    /* not an echo request */
	rejects(&nif, 35, 1, 1);    /* bad code */
	rejects(&nif, 42, 0xee, 0); /* ICMP checksum */

	/* Good requests: empty, odd length, and the largest that fits. */
	for (i = 0; i < 3; i++) {
		static const size_t sizes[3] = { 0, 33, 1472 };

		sent_count = 0;
		len = echo(f, sizes[i]);
		feed(&nif, f, len);
		CHECK(sent_count == 1);
		CHECK(sent_len == (len < 60 ? 60 : len));
		CHECK(memcmp(sent, peer_mac, 6) == 0);
		CHECK(ls_checksum(sent + 14, 20) == 0);
		CHECK(ls_checksum(sent + 34, 8 + sizes[i]) == 0);
		CHECK(memcmp(sent + 26, our_ip, 4) == 0);
		CHECK(memcmp(sent + 30, peer_ip, 4) == 0);
		CHECK(sent[34] == 0);
		CHECK(memcmp(sent + 38, f + 38, 4 + sizes[i]) == 0);
	}

	/* Ethernet padding must not end up in the reply. */
	len = echo(f, 2);
	memset(f + len, 0xaa, 60 - len);
	feed(&nif, f, 60);
	CHECK(sent[17] == 30 && sent[44] == 0 && sent[59] == 0);

	/* UDP to an unbound port: port unreachable, rate limited. */
	len = echo(f, 8);
	f[23] = 17;
	put16(f + 34, 4000);
	put16(f + 36, 9999);
	put16(f + 38, 16);
	put16(f + 40, 0); /* no UDP checksum */
	put16(f + 24, 0);
	put16(f + 24, ls_checksum(f + 14, 20));
	sent_count = 0;
	feed(&nif, f, len);
	CHECK(sent_count == 1 && sent[23] == 1);
	CHECK(sent[34] == 3 && sent[35] == 3);
	CHECK(ls_checksum(sent + 34, 8 + 28) == 0);
	CHECK(memcmp(sent + 42, f + 14, 28) == 0);
	for (i = 0; i < 20; i++)
		feed(&nif, f, len);
	CHECK(sent_count == 10);

	test_route();

	printf("%s\n", bad ? "IP tests failed" : "IP tests passed");
	return bad != 0;
}
