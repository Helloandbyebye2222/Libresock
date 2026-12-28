/*
 * libresock - Ethernet
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdint.h>
#include <string.h>

#include "libresock/ether.h"
#include "libresock/ip.h"
#include "bytes.h"

void ls_netif_init(struct ls_netif *nif, const unsigned char *mac,
		   const unsigned char *ip,
		   int (*xmit)(void *, const unsigned char *, size_t),
		   void *ctx)
{
	memset(nif, 0, sizeof(*nif));
	memcpy(nif->mac, mac, LS_ETH_ALEN);
	memcpy(nif->ip, ip, 4);
	nif->xmit = xmit;
	nif->ctx = ctx;
	nif->tcp_probe_wait = LS_TCP_PROBE_WAIT;
}

/* Is gw another host, not a broadcast address, on ip's subnet? */
static int usable_gateway(uint32_t gw, uint32_t ip, uint32_t mask)
{
	uint32_t host = ~mask;

	if (gw == 0 || ((gw ^ ip) & mask) != 0 || gw == ip)
		return 0;
	/* Not the network or broadcast address (except /31). */
	return host <= 1 || ((gw & host) != 0 && (gw & host) != host);
}

int ls_netif_set_route(struct ls_netif *nif, const unsigned char *netmask,
		       const unsigned char *gateway)
{
	uint32_t mask = get32(netmask), ip = get32(nif->ip);
	uint32_t gw = gateway != NULL ? get32(gateway) : 0;
	uint32_t host = ~mask;

	/* The one bits must be contiguous, from the top. */
	if (host & (host + 1))
		return -1;
	if (gw != 0 && !usable_gateway(gw, ip, mask))
		return -1;
	memcpy(nif->netmask, netmask, 4);
	memset(nif->gateway, 0, 4);
	if (gw != 0)
		memcpy(nif->gateway, gateway, 4);
	return 0;
}

static uint32_t prefix_mask(int len)
{
	return len == 0 ? 0 : 0xffffffffu << (32 - len);
}

static struct ls_route *find_route(struct ls_netif *nif,
				   const unsigned char *dst, int len)
{
	int i;

	for (i = 0; i < LS_ROUTES; i++)
		if (nif->route[i].len == len &&
		    memcmp(nif->route[i].dst, dst, 4) == 0)
			return &nif->route[i];
	return NULL;
}

int ls_netif_add_route(struct ls_netif *nif, const unsigned char *dst, int len,
		       const unsigned char *gateway)
{
	struct ls_route *r;
	int i;

	if (len < 1 || len > 32 || (get32(dst) & ~prefix_mask(len)) != 0 ||
	    !usable_gateway(get32(gateway), get32(nif->ip),
			    get32(nif->netmask)))
		return -1;
	r = find_route(nif, dst, len);
	for (i = 0; r == NULL && i < LS_ROUTES; i++)
		if (nif->route[i].len == 0)
			r = &nif->route[i];
	if (r == NULL)
		return -1;
	r->len = len;
	memcpy(r->dst, dst, 4);
	memcpy(r->gateway, gateway, 4);
	return 0;
}

int ls_netif_del_route(struct ls_netif *nif, const unsigned char *dst, int len)
{
	struct ls_route *r;

	if (len < 1 || len > 32)
		return -1;
	r = find_route(nif, dst, len);
	if (r == NULL)
		return -1;
	memset(r, 0, sizeof(*r));
	return 0;
}

const unsigned char *ls_ip_next_hop(const struct ls_netif *nif,
				    const unsigned char *dst)
{
	uint32_t to = get32(dst), ip = get32(nif->ip);
	uint32_t mask = get32(nif->netmask);
	const unsigned char *hop = NULL;
	int local = (to & mask) == (ip & mask);
	int best = 0, own = 0, i;

	/* The length of our own prefix. */
	while (own < 32 && (mask & (0x80000000u >> own)))
		own++;
	if (local)
		best = own;
	for (i = 0; i < LS_ROUTES; i++) {
		const struct ls_route *r = &nif->route[i];

		if (r->len <= best ||
		    ((to ^ get32(r->dst)) & prefix_mask(r->len)) != 0 ||
		    !usable_gateway(get32(r->gateway), ip, mask))
			continue;
		best = r->len;
		hop = r->gateway;
	}
	if (hop != NULL)
		return hop;
	/* With no netmask, every host is on-link. */
	if (local)
		return dst;
	return get32(nif->gateway) != 0 ? nif->gateway : NULL;
}

void ls_ether_input(struct ls_netif *nif, const unsigned char *frame,
		    size_t len, ls_time_t now)
{
	static const unsigned char bcast[LS_ETH_ALEN] = { 0xff, 0xff, 0xff,
							  0xff, 0xff, 0xff };
	unsigned int type;

	if (len < LS_ETH_HDR_LEN)
		return;
	if (memcmp(frame, nif->mac, LS_ETH_ALEN) != 0 &&
	    memcmp(frame, bcast, LS_ETH_ALEN) != 0)
		return;

	type = get16(frame + 12);
	if (type == LS_ETH_P_ARP)
		ls_arp_input(nif, frame + LS_ETH_HDR_LEN, len - LS_ETH_HDR_LEN,
			     now);
	else if (type == LS_ETH_P_IP)
		ls_ip_input(nif, frame + LS_ETH_HDR_LEN, len - LS_ETH_HDR_LEN,
			    now);
}

int ls_ether_output(struct ls_netif *nif, const unsigned char *dst,
		    unsigned int type, const unsigned char *payload, size_t len)
{
	unsigned char frame[LS_ETH_HDR_LEN + LS_ETH_MTU];
	size_t total;

	if (len > LS_ETH_MTU)
		return -1;

	memcpy(frame, dst, LS_ETH_ALEN);
	memcpy(frame + 6, nif->mac, LS_ETH_ALEN);
	put16(frame + 12, type);
	memcpy(frame + LS_ETH_HDR_LEN, payload, len);

	total = LS_ETH_HDR_LEN + len;
	if (total < LS_ETH_MIN_LEN) {
		/* Zero the padding so no stack memory leaks out. */
		memset(frame + total, 0, LS_ETH_MIN_LEN - total);
		total = LS_ETH_MIN_LEN;
	}
	return nif->xmit(nif->ctx, frame, total);
}
