/*
 * libresock - Ethernet
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/ether.h"
#include "libresock/ip.h"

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
}

void ls_ether_input(struct ls_netif *nif, const unsigned char *frame,
		    size_t len, ls_time_t now)
{
	static const unsigned char bcast[LS_ETH_ALEN] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	unsigned int type;

	if (len < LS_ETH_HDR_LEN)
		return;
	if (memcmp(frame, nif->mac, LS_ETH_ALEN) != 0 &&
	    memcmp(frame, bcast, LS_ETH_ALEN) != 0)
		return;

	type = ((unsigned int)frame[12] << 8) | frame[13];
	if (type == LS_ETH_P_ARP)
		ls_arp_input(nif, frame + LS_ETH_HDR_LEN,
			     len - LS_ETH_HDR_LEN, now);
	else if (type == LS_ETH_P_IP)
		ls_ip_input(nif, frame + LS_ETH_HDR_LEN,
			    len - LS_ETH_HDR_LEN, now);
}

int ls_ether_output(struct ls_netif *nif, const unsigned char *dst,
		    unsigned int type, const unsigned char *payload,
		    size_t len)
{
	unsigned char frame[LS_ETH_HDR_LEN + LS_ETH_MTU];
	size_t total;

	if (len > LS_ETH_MTU)
		return -1;

	memcpy(frame, dst, LS_ETH_ALEN);
	memcpy(frame + 6, nif->mac, LS_ETH_ALEN);
	frame[12] = (unsigned char)(type >> 8);
	frame[13] = (unsigned char)(type & 0xff);
	memcpy(frame + LS_ETH_HDR_LEN, payload, len);

	total = LS_ETH_HDR_LEN + len;
	if (total < LS_ETH_MIN_LEN) {
		/* Zero the padding so no stack memory leaks out. */
		memset(frame + total, 0, LS_ETH_MIN_LEN - total);
		total = LS_ETH_MIN_LEN;
	}
	return nif->xmit(nif->ctx, frame, total);
}
