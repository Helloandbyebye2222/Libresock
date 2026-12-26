/*
 * libresock - ARP (RFC 826)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_ARP_H
#define LIBRESOCK_ARP_H

#include <stddef.h>
#include "libresock/time.h"

#define LS_ARP_LEN         28
#define LS_ARP_CACHE_SIZE  32
#define LS_ARP_TTL         300000	/* milliseconds */

struct ls_arp_entry {
	int used;
	unsigned char ip[4];
	unsigned char mac[6];
	ls_time_t updated;
};

struct ls_arp_cache {
	struct ls_arp_entry entry[LS_ARP_CACHE_SIZE];
};

struct ls_netif;

/* Handle an ARP packet (the Ethernet payload). */
void ls_arp_input(struct ls_netif *nif, const unsigned char *pkt,
		  size_t len, ls_time_t now);

/* Broadcast a request for the MAC address of ip. */
void ls_arp_request(struct ls_netif *nif, const unsigned char *ip);

/* Return the MAC address cached for ip, or NULL if unknown or expired. */
const unsigned char *ls_arp_lookup(const struct ls_arp_cache *cache,
				   const unsigned char *ip, ls_time_t now);

#endif
