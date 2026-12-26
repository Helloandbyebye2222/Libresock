/*
 * libresock - fuzz target for IPv4 reassembly
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdlib.h>
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/ip.h"
#include "bytes.h"

/*
 * The input is a list of fragments: a control byte, the flags and offset
 * field, a 16-bit length and that many bytes of data.  The headers are
 * otherwise valid, so that every input reaches reassembly.
 */
#define ID_MASK 0x07 /* more datagrams than there are slots */
#define ICMP	0x08 /* instead of UDP */
#define LATER	0x10 /* let time pass first */

static const unsigned char our_mac[6] = { 0x02, 0, 0, 0, 0, 0x02 };
static const unsigned char peer_mac[6] = { 0x02, 0, 0, 0, 0, 0x01 };
static const unsigned char our_ip[4] = { 10, 0, 0, 2 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };

static struct ls_netif nif;

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

static int xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	(void)frame;
	(void)len;
	return 0;
}

static void udp_echo(struct ls_netif *n, const struct ls_udp_peer *peer,
		     const unsigned char *data, size_t len, ls_time_t now,
		     void *ctx)
{
	(void)ctx;
	ls_udp_send(n, peer->ip, peer->local_port, peer->port, data, len, now);
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	ls_time_t now = 1;

	ls_netif_init(&nif, our_mac, our_ip, xmit, NULL);
	ls_udp_bind(&nif, 7, udp_echo, NULL);
	nif.arp.entry[0].used = 1;
	memcpy(nif.arp.entry[0].ip, peer_ip, 4);
	memcpy(nif.arp.entry[0].mac, peer_mac, 6);

	while (size >= 5) {
		unsigned int control = data[0];
		unsigned int field = get16(data + 1) & 0x3fff;
		size_t len = get16(data + 3);
		unsigned char *f;

		data += 5;
		size -= 5;
		if (len > size)
			len = size;
		if (len > LS_ETH_MTU - LS_IP_HDR_LEN)
			len = LS_ETH_MTU - LS_IP_HDR_LEN;
		/* Exactly this size, so that any overrun is caught. */
		f = calloc(1, 34 + len);
		if (f == NULL)
			break;
		memcpy(f, our_mac, 6);
		memcpy(f + 6, peer_mac, 6);
		put16(f + 12, LS_ETH_P_IP);
		f[14] = 0x45;
		put16(f + 16, (unsigned int)(20 + len));
		put16(f + 18, control & ID_MASK);
		put16(f + 20, field);
		f[22] = 64;
		f[23] = control & ICMP ? LS_IP_P_ICMP : LS_IP_P_UDP;
		memcpy(f + 26, peer_ip, 4);
		memcpy(f + 30, our_ip, 4);
		put16(f + 24, ls_checksum(f + 14, 20));
		memcpy(f + 34, data, len);
		data += len;
		size -= len;
		if (control & LATER) {
			now += (ls_time_t)(control >> 5) * 7000 + 1;
			ls_ip_tick(&nif, now);
		}
		ls_ether_input(&nif, f, 34 + len, now);
		free(f);
	}
	return 0;
}
