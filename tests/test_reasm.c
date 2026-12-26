/*
 * libresock - IPv4 reassembly tests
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
#include "../src/bytes.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define MF 0x2000

static const unsigned char our_mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char our_ip[4] = { 10, 0, 0, 2 };
static const unsigned char peer_mac[6] = { 2, 0, 0, 0, 0, 1 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };

static struct ls_netif nif;
static unsigned char data[65536]; /* a UDP datagram to port 7 */
static unsigned char sent[1600];
static size_t got_len;
static int got, got_right, sent_count, bad;

static int fake_xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	memcpy(sent, frame, len);
	/* Not the ARP requests. */
	if (get16(frame + 12) == LS_ETH_P_IP)
		sent_count++;
	return 0;
}

static void receive(struct ls_netif *n, const struct ls_udp_peer *peer,
		    const unsigned char *d, size_t len, ls_time_t now,
		    void *ctx)
{
	(void)n;
	(void)peer;
	(void)now;
	(void)ctx;
	got++;
	got_len = len;
	got_right = memcmp(d, data + 8, len) == 0;
}

static void reset(unsigned int udp_len)
{
	size_t i;

	for (i = 0; i < sizeof(data); i++)
		data[i] = (unsigned char)(i * 7);
	put16(data, 4000);
	put16(data + 2, 7);
	put16(data + 4, udp_len);
	put16(data + 6, 0); /* no checksum */
	ls_netif_init(&nif, our_mac, our_ip, fake_xmit, NULL);
	ls_udp_bind(&nif, 7, receive, NULL);
	got = got_right = sent_count = 0;
	got_len = 0;
}

/*
 * Feed bytes off to off + len of data as one fragment of datagram id.
 * The heap copy is exactly sized, so that over-reads are caught.
 */
static void frag_to(const unsigned char *dst, unsigned int id, size_t off,
		    size_t len, unsigned int more, ls_time_t now)
{
	unsigned char *f = calloc(1, 34 + len);

	if (f == NULL)
		exit(1);
	memcpy(f, our_mac, 6);
	memcpy(f + 6, peer_mac, 6);
	put16(f + 12, LS_ETH_P_IP);
	f[14] = 0x45;
	put16(f + 16, (unsigned int)(20 + len));
	put16(f + 18, id);
	put16(f + 20, more | (unsigned int)(off / 8));
	f[22] = 64;
	f[23] = LS_IP_P_UDP;
	memcpy(f + 26, peer_ip, 4);
	memcpy(f + 30, dst, 4);
	put16(f + 24, ls_checksum(f + 14, 20));
	if (off + len <= sizeof(data))
		memcpy(f + 34, data + off, len);
	ls_ether_input(&nif, f, 34 + len, now);
	free(f);
}

static void frag(unsigned int id, size_t off, size_t len, unsigned int more)
{
	frag_to(our_ip, id, off, len, more, 1);
}

static void test_order(void)
{
	reset(1400);
	frag(1, 0, 600, MF);
	frag(1, 600, 600, MF);
	CHECK(got == 0);
	frag(1, 1200, 200, 0);
	CHECK(got == 1 && got_len == 1392 && got_right);

	reset(1400);
	frag(2, 1200, 200, 0);
	frag(2, 600, 600, MF);
	frag(2, 0, 600, MF);
	CHECK(got == 1 && got_len == 1392 && got_right);
}

static void test_overlap(void)
{
	/* A repeat is ignored. */
	reset(1400);
	frag(1, 0, 800, MF);
	frag(1, 0, 800, MF);
	frag(1, 800, 600, 0);
	CHECK(got == 1 && got_right);

	/* A partial overlap drops it all. */
	reset(1400);
	frag(1, 0, 800, MF);
	frag(1, 400, 800, MF);
	frag(1, 800, 600, 0);
	CHECK(got == 0);

	/* So does the same range with other bytes. */
	reset(1400);
	frag(1, 0, 800, MF);
	data[100] ^= 1;
	frag(1, 0, 800, MF);
	frag(1, 800, 600, 0);
	CHECK(got == 0);

	/* Data past the last fragment, then two different ends. */
	reset(1400);
	frag(1, 800, 800, MF);
	frag(1, 800, 600, 0);
	frag(1, 0, 800, MF);
	CHECK(got == 0);
	reset(1400);
	frag(1, 800, 600, 0);
	frag(1, 800, 400, 0);
	frag(1, 0, 800, MF);
	CHECK(got == 0);
}

static void test_limits(void)
{
	size_t off;

	/* A middle fragment that is not whole blocks is left out. */
	reset(1400);
	frag(1, 0, 801, MF);
	frag(1, 800, 600, 0);
	CHECK(got == 0);

	/* Past the largest datagram. */
	reset(1400);
	frag(1, 65512, 8, 0);
	CHECK(!nif.reasm[0].used);

	/* The largest: taken whole, though UDP then refuses its size. */
	reset(65515);
	for (off = 0; off < 64000; off += 1480)
		frag(1, off, 1480, MF);
	frag(1, off, 65515 - off, 0);
	CHECK(!nif.reasm[0].used && sent_count == 0);

	/* Only to our own address. */
	reset(1400);
	frag_to((const unsigned char *)"\xff\xff\xff\xff", 1, 0, 800, MF, 1);
	CHECK(!nif.reasm[0].used);
}

static void test_slots(void)
{
	unsigned int i;

	/* Ids are kept apart; a fifth datagram replaces the oldest. */
	reset(1400);
	for (i = 1; i <= LS_IP_REASM_SLOTS + 1; i++)
		frag_to(our_ip, i, 0, 800, MF, i);
	frag_to(our_ip, 2, 800, 600, 0, 10);
	CHECK(got == 1 && got_right);
	frag_to(our_ip, 1, 800, 600, 0, 11);
	CHECK(got == 1);
}

static void test_timeout(void)
{
	reset(1400);
	frag(1, 0, 800, MF);
	ls_ip_tick(&nif, LS_IP_REASM_TIMEOUT);
	CHECK(nif.reasm[0].used);
	/* The reply waits for ARP, so give the address first. */
	nif.arp.entry[0].used = 1;
	memcpy(nif.arp.entry[0].ip, peer_ip, 4);
	memcpy(nif.arp.entry[0].mac, peer_mac, 6);
	nif.arp.entry[0].updated = LS_IP_REASM_TIMEOUT;
	ls_ip_tick(&nif, LS_IP_REASM_TIMEOUT + 1);
	CHECK(!nif.reasm[0].used && sent_count == 1);
	CHECK(sent[34] == 11 && sent[35] == 1 && sent[42] == 0x45);
	CHECK(ls_checksum(sent + 34, 8 + 28) == 0);

	/* Silent without the first fragment; a late one starts afresh. */
	reset(1400);
	frag(1, 800, 600, 0);
	frag_to(our_ip, 1, 0, 800, MF, LS_IP_REASM_TIMEOUT + 1);
	CHECK(got == 0 && sent_count == 0 && nif.reasm[0].used);
}

int main(void)
{
	test_order();
	test_overlap();
	test_limits();
	test_slots();
	test_timeout();
	if (bad)
		return 1;
	printf("test_reasm: ok\n");
	return 0;
}
