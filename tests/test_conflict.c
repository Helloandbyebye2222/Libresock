/*
 * libresock - address announcement and conflict tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <string.h>

#include "libresock/ether.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char peer_mac[6] = { 2, 0, 0, 0, 0, 9 };
static const unsigned char ip[4] = { 10, 0, 0, 2 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };
static const unsigned char zero[4] = { 0 };

static struct ls_netif nif;
static unsigned char sent[1600]; /* the last frame */
static int frames, bad;

static int xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	memcpy(sent, frame, len);
	frames++;
	return 0;
}

/* An ARP packet from sha, which says it is spa. */
static void arp(int oper, const unsigned char *sha, const unsigned char *spa,
		ls_time_t now)
{
	unsigned char f[42] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0,
		0,    0,    8,	  6,	0,    1,    8, 0, 6, 4
	};

	memcpy(f + 6, sha, 6);
	f[21] = (unsigned char)oper;
	memcpy(f + 22, sha, 6);
	memcpy(f + 28, spa, 4);
	memcpy(f + 38, ip, 4);
	ls_ether_input(&nif, f, sizeof(f), now);
}

/* Was the last frame a broadcast announcement of our address? */
static int announced(void)
{
	return sent[0] == 0xff && sent[13] == 6 && sent[21] == 1 &&
	       memcmp(sent + 28, ip, 4) == 0 && memcmp(sent + 38, ip, 4) == 0;
}

static void start(void)
{
	frames = 0;
	ls_netif_init(&nif, mac, ip, xmit, NULL);
	ls_arp_announce(&nif, 1000);
}

static void test_announce(void)
{
	start();
	CHECK(frames == 1 && announced());
	ls_arp_tick(&nif, 2900);
	CHECK(frames == 1);
	ls_arp_tick(&nif, 3000);
	CHECK(frames == 2 && announced());
	ls_arp_tick(&nif, 60000);
	CHECK(frames == 2);
}

static void test_own_frames(void)
{
	start();
	arp(1, mac, ip, 1100);
	arp(1, mac, ip, 1200);
	CHECK(frames == 1 && !nif.arp_defended && !nif.arp_lost);
}

static void test_defend(int oper)
{
	start();
	arp(oper, peer_mac, ip, 5000);
	CHECK(frames == 2 && announced() && !nif.arp_lost);
	CHECK(ls_arp_lookup(&nif.arp, ip, 5000) == NULL);
	/* Much later: a new conflict, defended again. */
	arp(oper, peer_mac, ip, 15000);
	CHECK(frames == 3 && !nif.arp_lost);
	arp(oper, peer_mac, ip, 24999);
	CHECK(frames == 3 && nif.arp_lost);
	CHECK(memcmp(nif.ip, zero, 4) == 0);
	/* With no address, nothing more is sent. */
	arp(1, peer_mac, ip, 25000);
	ls_arp_tick(&nif, 30000);
	CHECK(frames == 3);
}

static int closed;

static void event(struct ls_netif *n, struct ls_tcp_conn *c,
		  enum ls_tcp_event e, ls_time_t now, void *ctx)
{
	(void)n;
	(void)now;
	(void)ctx;
	if (e == LS_TCP_CLOSED && c->error == LS_TCP_ADDR_LOST)
		closed++;
}

/* A connection attempt ends, with nothing sent from a lost address. */
static void test_connection(void)
{
	struct ls_tcp_conn *c;
	static const unsigned char secret[LS_TCP_SECRET_LEN] = { 1 };

	start();
	ls_tcp_set_secret(&nif, secret);
	arp(2, peer_mac, peer_ip, 1100);
	c = ls_tcp_connect(&nif, peer_ip, 80, event, NULL, 1200);
	CHECK(c != NULL);
	/* Open the connection, so that giving up has a peer to reset. */
	if (c != NULL)
		c->state = LS_TCP_ESTABLISHED;
	arp(2, peer_mac, ip, 1300);
	frames = 0;
	arp(2, peer_mac, ip, 1400);
	/* One TCP segment with RST, sent from the address. */
	CHECK(frames == 1 && sent[23] == 6 && (sent[47] & 0x04));
	CHECK(memcmp(sent + 26, ip, 4) == 0);
	CHECK(nif.arp_lost && closed == 1);
	CHECK(c != NULL && c->state == LS_TCP_FREE);
}

static void test_probe_free(void)
{
	ls_netif_init(&nif, mac, zero, xmit, NULL);
	frames = 0;
	ls_arp_probe_start(&nif, ip, 1000);
	CHECK(ls_arp_probe_tick(&nif, 1000) == LS_ARP_PROBING);
	/* Sent from 0.0.0.0, asking for the address. */
	CHECK(frames == 1 && memcmp(sent + 28, zero, 4) == 0);
	CHECK(memcmp(sent + 38, ip, 4) == 0);
	CHECK(ls_arp_probe_tick(&nif, 1900) == LS_ARP_PROBING && frames == 1);
	CHECK(ls_arp_probe_tick(&nif, 2000) == LS_ARP_PROBING && frames == 2);
	CHECK(ls_arp_probe_tick(&nif, 2900) == LS_ARP_PROBING);
	CHECK(ls_arp_probe_tick(&nif, 3000) == LS_ARP_FREE && frames == 2);
}

static void test_probe_taken(void)
{
	ls_netif_init(&nif, mac, zero, xmit, NULL);
	ls_arp_probe_start(&nif, ip, 1000);
	ls_arp_probe_tick(&nif, 1000);
	arp(2, peer_mac, ip, 1100);
	CHECK(ls_arp_probe_tick(&nif, 1200) == LS_ARP_TAKEN);
}

/* Another host probing for the same address. */
static void test_probe_rival(void)
{
	ls_netif_init(&nif, mac, zero, xmit, NULL);
	ls_arp_probe_start(&nif, ip, 1000);
	arp(1, peer_mac, zero, 1100);
	CHECK(ls_arp_probe_tick(&nif, 1200) == LS_ARP_TAKEN);
}

int main(void)
{
	test_probe_free();
	test_probe_taken();
	test_probe_rival();
	test_announce();
	test_own_frames();
	test_defend(1);
	test_defend(2);
	test_connection();
	if (bad) {
		fprintf(stderr, "address conflict tests failed\n");
		return 1;
	}
	printf("address conflict tests passed\n");
	return 0;
}
