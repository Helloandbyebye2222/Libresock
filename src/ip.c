/*
 * libresock - IPv4 (RFC 791)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/icmp.h"
#include "libresock/ip.h"
#include "bytes.h"

#define IP_TTL		 64
#define DHCP_CLIENT_PORT 68

/* Is ip the broadcast address of our subnet?  /31 and /32 have none. */
static int subnet_broadcast(const struct ls_netif *nif, const unsigned char *ip)
{
	int i;

	if (nif->netmask[0] == 0 || nif->netmask[3] >= 254)
		return 0;
	for (i = 0; i < 4; i++)
		if (ip[i] != (unsigned char)(nif->ip[i] | ~nif->netmask[i]))
			return 0;
	return 1;
}

const unsigned char *ls_ip_next_hop(const struct ls_netif *nif,
				    const unsigned char *dst)
{
	static const unsigned char none[4] = { 0 };
	int i;

	for (i = 0; i < 4; i++)
		if ((dst[i] ^ nif->ip[i]) & nif->netmask[i])
			return memcmp(nif->gateway, none, 4) != 0 ? nif->gateway
								  : NULL;
	return dst;
}

/* Reject sources we must never reply to. */
static int bad_source(const struct ls_netif *nif, const unsigned char *ip)
{
	return ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 ||
	       memcmp(ip, nif->ip, 4) == 0 || subnet_broadcast(nif, ip);
}

/* A whole datagram addressed to us. */
static void deliver(struct ls_netif *nif, const unsigned char *pkt, size_t hlen,
		    size_t total, ls_time_t now)
{
	if (pkt[9] == LS_IP_P_ICMP)
		ls_icmp_input(nif, pkt + 12, pkt + hlen, total - hlen, now);
	else if (pkt[9] == LS_IP_P_TCP)
		ls_tcp_input(nif, pkt + 12, pkt + hlen, total - hlen, now);
	else if (pkt[9] == LS_IP_P_UDP &&
		 ls_udp_input(nif, pkt + 12, pkt + 16, pkt + hlen, total - hlen,
			      now) != 0)
		ls_icmp_port_unreachable(nif, pkt, total, now);
}

void ls_ip_input(struct ls_netif *nif, const unsigned char *pkt, size_t len,
		 ls_time_t now)
{
	struct ls_ip_reasm *r;
	size_t hlen, total;
	int fragment;

	if (len < LS_IP_HDR_LEN || (pkt[0] >> 4) != 4)
		return;
	hlen = (size_t)(pkt[0] & 0x0f) * 4;
	total = get16(pkt + 2);
	/* len may exceed total because of Ethernet padding. */
	if (hlen < LS_IP_HDR_LEN || total < hlen || total > len)
		return;
	if (ls_checksum(pkt, hlen) != 0)
		return;
	/* The more-fragments flag or a fragment offset. */
	fragment = (pkt[6] & 0x3f) || pkt[7];
	if (bad_source(nif, pkt + 12))
		return;
	/*
	 * Broadcasts, and everything while we have no address (a DHCP
	 * server may unicast to the one it offers): only UDP to the DHCP
	 * client port, and never an ICMP error.
	 */
	if (ip_unset(nif->ip) || ip_broadcast(pkt + 16)) {
		if (!fragment && pkt[9] == LS_IP_P_UDP &&
		    total - hlen >= LS_UDP_HDR_LEN &&
		    get16(pkt + hlen + 2) == DHCP_CLIENT_PORT)
			ls_udp_input(nif, pkt + 12, pkt + 16, pkt + hlen,
				     total - hlen, now);
		return;
	}
	if (memcmp(pkt + 16, nif->ip, 4) != 0)
		return;

	if (!fragment) {
		deliver(nif, pkt, hlen, total, now);
		return;
	}
	r = ls_ip_reasm_input(nif, pkt, hlen, total, now);
	if (r != NULL) {
		pkt = r->buf + LS_IP_MAX_HDR - r->hlen;
		deliver(nif, pkt, r->hlen, r->hlen + r->total, now);
		r->used = 0;
	}
}

/* The data carried by each fragment but the last: whole 8-byte blocks. */
#define FRAG_DATA (LS_ETH_MTU - LS_IP_HDR_LEN)

int ls_ip_output(struct ls_netif *nif, const unsigned char *dst,
		 unsigned int proto, const unsigned char *payload, size_t len,
		 ls_time_t now)
{
	static const unsigned char bcast[LS_ETH_ALEN] = { 0xff, 0xff, 0xff,
							  0xff, 0xff, 0xff };
	unsigned char pkt[LS_ETH_MTU];
	const unsigned char *mac, *hop = NULL;
	unsigned int sum, id, frag;
	size_t off = 0, n, total;
	int count, err;

	if (len > LS_IP_MAX_DATA)
		return -1;
	count = len > FRAG_DATA ? (int)((len + FRAG_DATA - 1) / FRAG_DATA) : 1;

	if (ip_broadcast(dst)) {
		/* We do not reassemble broadcasts, so send none in parts. */
		if (count > 1)
			return -1;
		mac = bcast;
	} else {
		/* Without an address we can only broadcast. */
		if (ip_unset(nif->ip))
			return -1;
		hop = ls_ip_next_hop(nif, dst);
		if (hop == NULL)
			return -1;
		mac = ls_arp_resolve(nif, hop, now);
		/* Hold all the fragments or none. */
		if (mac == NULL && count > 1 &&
		    ls_arp_room(nif, hop, count, now) != 0)
			return -1;
	}

	id = nif->ip_id++;
	do {
		n = len - off < FRAG_DATA ? len - off : FRAG_DATA;
		total = LS_IP_HDR_LEN + n;
		if (count == 1)
			frag = 0x4000; /* don't fragment */
		else
			frag = (unsigned int)(off / 8) |
			       (off + n < len ? 0x2000 : 0); /* more */

		memset(pkt, 0, LS_IP_HDR_LEN);
		pkt[0] = 0x45; /* version 4, five header words */
		put16(pkt + 2, (unsigned int)total);
		put16(pkt + 4, id);
		put16(pkt + 6, frag);
		pkt[8] = IP_TTL;
		pkt[9] = (unsigned char)proto;
		memcpy(pkt + 12, nif->ip, 4);
		memcpy(pkt + 16, dst, 4);
		sum = ls_checksum(pkt, LS_IP_HDR_LEN);
		put16(pkt + 10, sum);
		if (n)
			memcpy(pkt + LS_IP_HDR_LEN, payload + off, n);

		if (mac == NULL)
			err = ls_arp_hold(nif, hop, pkt, total, now);
		else
			err = ls_ether_output(nif, mac, LS_ETH_P_IP, pkt,
					      total);
		if (err != 0)
			return -1;
		off += n;
	} while (off < len);
	return 0;
}
