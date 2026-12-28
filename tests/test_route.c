/*
 * libresock - routing table tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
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

static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char ip[4] = { 10, 0, 0, 2 };
static const unsigned char mask[4] = { 255, 255, 255, 0 };
static const unsigned char gw[4] = { 10, 0, 0, 1 };
static const unsigned char gw_a[4] = { 10, 0, 0, 3 };
static const unsigned char gw_b[4] = { 10, 0, 0, 4 };
static const unsigned char net16[4] = { 192, 168, 0, 0 };
static const unsigned char net24[4] = { 192, 168, 5, 0 };
static const unsigned char in16[4] = { 192, 168, 9, 1 };
static const unsigned char in24[4] = { 192, 168, 5, 1 };
static const unsigned char far[4] = { 8, 8, 8, 8 };
static const unsigned char near[4] = { 10, 0, 0, 77 };

static struct ls_netif nif;
static unsigned char asked[4]; /* the target of the last ARP request */
static int bad;

static int xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	if (len >= 42 && frame[13] == 6)
		memcpy(asked, frame + 38, 4);
	return 0;
}

/* Is a packet for dst sent to hop?  NULL: there is no route. */
static int via(const unsigned char *dst, const unsigned char *hop)
{
	const unsigned char *got = ls_ip_next_hop(&nif, dst);

	if (got == NULL || hop == NULL)
		return got == hop;
	return memcmp(got, hop, 4) == 0;
}

static void start(void)
{
	ls_netif_init(&nif, mac, ip, xmit, NULL);
	CHECK(ls_netif_set_route(&nif, mask, NULL) == 0);
}

static void test_prefixes(void)
{
	start();
	CHECK(via(in24, NULL) && via(near, near));
	CHECK(ls_netif_add_route(&nif, net16, 16, gw_a) == 0);
	CHECK(ls_netif_add_route(&nif, net24, 24, gw_b) == 0);
	CHECK(via(in16, gw_a) && via(in24, gw_b));
	CHECK(via(far, NULL));
	CHECK(ls_netif_set_route(&nif, mask, gw) == 0);
	CHECK(via(far, gw) && via(in16, gw_a) && via(near, near));
	CHECK(ls_netif_del_route(&nif, net24, 24) == 0);
	CHECK(via(in24, gw_a));
	CHECK(ls_netif_del_route(&nif, net24, 24) == -1);
}

/* A host route beats our subnet; a shorter prefix does not. */
static void test_own_subnet(void)
{
	static const unsigned char ten[4] = { 10, 0, 0, 0 };

	start();
	CHECK(ls_netif_add_route(&nif, ten, 8, gw_a) == 0);
	CHECK(ls_netif_add_route(&nif, ten, 24, gw_a) == 0);
	CHECK(via(near, near));
	CHECK(ls_netif_add_route(&nif, near, 32, gw_b) == 0);
	CHECK(via(near, gw_b));
}

static void test_invalid(void)
{
	unsigned char dst[4] = { 172, 16, 0, 0 };
	int i;

	start();
	CHECK(ls_netif_add_route(&nif, net16, 0, gw) == -1);
	CHECK(ls_netif_add_route(&nif, net16, 33, gw) == -1);
	CHECK(ls_netif_add_route(&nif, in16, 16, gw) == -1); /* host bits */
	CHECK(ls_netif_add_route(&nif, net16, 16, far) == -1);
	CHECK(ls_netif_add_route(&nif, net16, 16, ip) == -1);
	for (i = 0; i < LS_ROUTES; i++) {
		dst[2] = (unsigned char)i;
		CHECK(ls_netif_add_route(&nif, dst, 24, gw_a) == 0);
	}
	CHECK(ls_netif_add_route(&nif, net16, 16, gw_a) == -1); /* full */
	CHECK(ls_netif_add_route(&nif, dst, 24, gw_b) == 0);	/* replaced */
	CHECK(via(dst, gw_b));
}

/* After a move to another subnet, the old gateway is not used. */
static void test_new_address(void)
{
	static const unsigned char moved[4] = { 10, 0, 1, 2 };

	start();
	CHECK(ls_netif_add_route(&nif, net16, 16, gw_a) == 0);
	memcpy(nif.ip, moved, 4);
	CHECK(via(in16, NULL));
}

/* Done when: two subnets are reached through two gateways. */
static void test_output(void)
{
	static const unsigned char data[8] = { 0 };

	start();
	CHECK(ls_netif_add_route(&nif, net16, 16, gw_a) == 0);
	CHECK(ls_netif_add_route(&nif, net24, 24, gw_b) == 0);
	CHECK(ls_ip_output(&nif, in16, LS_IP_P_UDP, data, 8, 1000) == 0);
	CHECK(memcmp(asked, gw_a, 4) == 0);
	CHECK(ls_ip_output(&nif, in24, LS_IP_P_UDP, data, 8, 1000) == 0);
	CHECK(memcmp(asked, gw_b, 4) == 0);
}

int main(void)
{
	test_prefixes();
	test_own_subnet();
	test_invalid();
	test_new_address();
	test_output();
	if (bad) {
		fprintf(stderr, "routing tests failed\n");
		return 1;
	}
	printf("routing tests passed\n");
	return 0;
}
