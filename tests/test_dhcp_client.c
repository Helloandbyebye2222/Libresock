/*
 * libresock - DHCP client tests, with a fake clock and server
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <string.h>

#include "libresock/dhcp_client.h"
#include "libresock/ether.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char zero[4] = { 0 };
static const unsigned char server[4] = { 10, 0, 0, 1 };
static const unsigned char addr[4] = { 10, 0, 0, 50 };
static const unsigned char other[4] = { 10, 0, 0, 60 };

static struct ls_netif nif;
static struct ls_dhcp dhcp;
static unsigned char sent[1600]; /* the last DHCP frame */
static int dhcp_count, arp_count, configured, lost, closed, bad;
static ls_time_t now;

static int xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	if (frame[13] == 6) {
		arp_count++;
	} else if (frame[23] == 17) {
		memcpy(sent, frame, len);
		dhcp_count++;
	}
	return 0;
}

static void event(struct ls_netif *n, enum ls_dhcp_event e,
		  const struct ls_dhcp_reply *lease, ls_time_t t, void *ctx)
{
	(void)n;
	(void)lease;
	(void)t;
	(void)ctx;
	if (e == LS_DHCP_CONFIGURED)
		configured++;
	else
		lost++;
}

static void tcp_event(struct ls_netif *n, struct ls_tcp_conn *c,
		      enum ls_tcp_event e, ls_time_t t, void *ctx)
{
	(void)n;
	(void)t;
	(void)ctx;
	if (e == LS_TCP_CLOSED && c->error == LS_TCP_ADDR_LOST)
		closed++;
}

/* Advance the clock in 100 ms steps. */
static void run(ls_time_t ms)
{
	ls_time_t end = now + ms;

	while (now < end) {
		now += 100;
		ls_dhcp_tick(&dhcp, now);
	}
}

/* The type of the last message sent. */
static int last(void)
{
	return sent[42 + 242];
}

/* A reply to the last message.  A lease of 800 s, no netmask. */
static void answer(int type, const unsigned char *ip)
{
	unsigned char seg[8 + 300] = { 0, 67, 0, 68, 1, 52 };
	unsigned char *m = seg + 8;
	const unsigned char opts[] = { 53, 1, (unsigned char)type,
				       54, 4, 10,
				       0,  0, 1,
				       51, 4, 0,
				       0,  3, 32,
				       3,  4, 10,
				       0,  0, 1,
				       255 };

	m[0] = 2;
	m[1] = 1;
	m[2] = 6;
	memcpy(m + 4, sent + 46, 4);
	memcpy(m + 16, ip, 4);
	memcpy(m + 28, mac, 6);
	memcpy(m + 236, sent + 42 + 236, 4);
	memcpy(m + 240, opts, sizeof(opts));
	ls_udp_input(&nif, server, nif.ip, seg, sizeof(seg), now);
}

/* The host at ip says it has that address. */
static void arp_reply(const unsigned char *ip)
{
	unsigned char f[42] = { 2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0,
				9, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2 };

	f[22] = 2;
	f[27] = 9;
	memcpy(f + 28, ip, 4);
	memcpy(f + 32, mac, 6);
	ls_ether_input(&nif, f, sizeof(f), now);
}

static void start(void)
{
	static const unsigned char secret[LS_TCP_SECRET_LEN] = { 1 };

	now = 1000;
	dhcp_count = arp_count = configured = lost = closed = 0;
	ls_netif_init(&nif, mac, zero, xmit, NULL);
	ls_tcp_set_secret(&nif, secret);
	CHECK(ls_dhcp_start(&dhcp, &nif, secret, event, NULL, now) == 0);
}

static void bind(void)
{
	start();
	run(100);
	answer(LS_DHCP_OFFER, addr);
	run(100);
	answer(LS_DHCP_ACK, addr);
	run(2500);
	CHECK(dhcp.state == LS_DHCP_BOUND && configured == 1);
}

static void test_bind(void)
{
	start();
	run(100);
	CHECK(dhcp_count == 1 && last() == LS_DHCP_DISCOVER);
	/* Lost packets: sends at about 0, 4, 12 and 28 seconds. */
	run(3800);
	CHECK(dhcp_count == 1);
	run(1400);
	CHECK(dhcp_count == 2);
	answer(LS_DHCP_OFFER, addr);
	run(100);
	CHECK(last() == LS_DHCP_REQUEST);
	/* No answer to the REQUEST: start over. */
	run(70000);
	CHECK(last() == LS_DHCP_DISCOVER);
	answer(LS_DHCP_OFFER, addr);
	run(100);
	answer(LS_DHCP_NAK, zero);
	CHECK(dhcp.state == LS_DHCP_SELECTING && lost == 0);

	bind();
	/* Two probes and an announcement. */
	CHECK(arp_count == 3 && memcmp(nif.ip, addr, 4) == 0);
	CHECK(nif.netmask[0] == 255 && nif.netmask[1] == 0);
	CHECK(memcmp(nif.gateway, server, 4) == 0);
}

static void test_conflict(void)
{
	int n;

	start();
	run(100);
	answer(LS_DHCP_OFFER, addr);
	run(100);
	answer(LS_DHCP_ACK, addr);
	run(500);
	arp_reply(addr);
	run(100);
	CHECK(last() == LS_DHCP_DECLINE && configured == 0);
	CHECK(memcmp(nif.ip, zero, 4) == 0);
	n = dhcp_count;
	run(9000);
	CHECK(dhcp_count == n);
	run(1500);
	CHECK(last() == LS_DHCP_DISCOVER);
}

static void test_renew(void)
{
	int n;

	bind();
	n = dhcp_count;
	run(390000);
	CHECK(dhcp_count == n);
	arp_reply(server); /* not used: the server's MAC is unknown */
	run(20000);
	CHECK(dhcp.state == LS_DHCP_RENEWING);
	/* Nobody answers: rebind at 700 s, expire at 800 s. */
	run(300000);
	CHECK(dhcp.state == LS_DHCP_REBINDING && sent[0] == 0xff);
	CHECK(memcmp(sent + 42 + 12, addr, 4) == 0 && lost == 0);
	answer(LS_DHCP_ACK, addr);
	CHECK(dhcp.state == LS_DHCP_BOUND && configured == 2 && lost == 0);

	run(801000);
	CHECK(lost == 1 && memcmp(nif.ip, zero, 4) == 0);
	CHECK(dhcp.state == LS_DHCP_SELECTING);
}

static void test_address_taken(void)
{
	int n;

	bind();
	CHECK(ls_tcp_connect(&nif, server, 80, tcp_event, NULL, now) != NULL);
	n = dhcp_count;
	arp_reply(addr);
	CHECK(memcmp(nif.ip, addr, 4) == 0);
	run(1000);
	CHECK(dhcp.state == LS_DHCP_BOUND && lost == 0 && dhcp_count == n);
	arp_reply(addr);
	CHECK(memcmp(nif.ip, zero, 4) == 0 && closed == 1);
	run(100);
	CHECK(lost == 1 && dhcp_count == n + 1 && last() == LS_DHCP_DECLINE);
	run(9000);
	CHECK(dhcp_count == n + 1);
	run(1500);
	CHECK(last() == LS_DHCP_DISCOVER && lost == 1);
}

static void test_loss(int type, const unsigned char *ip)
{
	bind();
	CHECK(ls_tcp_connect(&nif, server, 80, tcp_event, NULL, now) != NULL);
	run(701000);
	CHECK(dhcp.state == LS_DHCP_REBINDING);
	answer(type, ip);
	CHECK(lost == 1 && closed == 1);
	CHECK(ls_tcp_connect(&nif, server, 80, tcp_event, NULL, now) == NULL);
}

int main(void)
{
	test_bind();
	test_conflict();
	test_renew();
	test_address_taken();
	test_loss(LS_DHCP_NAK, zero);
	CHECK(dhcp.state == LS_DHCP_SELECTING);
	test_loss(LS_DHCP_ACK, other);
	run(2500);
	CHECK(configured == 2 && memcmp(nif.ip, other, 4) == 0);
	if (bad) {
		fprintf(stderr, "DHCP client tests failed\n");
		return 1;
	}
	printf("DHCP client tests passed\n");
	return 0;
}
