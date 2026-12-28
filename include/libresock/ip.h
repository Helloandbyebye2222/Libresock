/*
 * libresock - IPv4 (RFC 791)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_IP_H
#define LIBRESOCK_IP_H

#include <stddef.h>
#include "libresock/time.h"

#define LS_IP_HDR_LEN 20
#define LS_IP_P_ICMP  1

struct ls_netif;

/* Handle an IPv4 packet (the Ethernet payload). */
void ls_ip_input(struct ls_netif *nif, const unsigned char *pkt, size_t len,
		 ls_time_t now);

/* Drop fragments that have waited too long.  Call every second or so. */
void ls_ip_tick(struct ls_netif *nif, ls_time_t now);

/*
 * The address whose MAC a packet for dst is sent to: dst itself if it is
 * on our subnet, else a gateway: see ls_netif_add_route.  NULL if there
 * is no route.
 */
const unsigned char *ls_ip_next_hop(const struct ls_netif *nif,
				    const unsigned char *dst);

/*
 * Send payload to dst.  255.255.255.255 is broadcast without ARP, and is
 * the only destination while our address is 0.0.0.0.  Returns 0, or -1 on
 * error.  A payload too long for one packet is sent as fragments, except
 * to the broadcast address.  If there is no route, nothing is sent.  If the next hop's MAC
 * address is unknown, the packet is held until ARP answers (see
 * ls_arp_hold) and 0 is returned, or -1 if it could not be held.
 */
int ls_ip_output(struct ls_netif *nif, const unsigned char *dst,
		 unsigned int proto, const unsigned char *payload, size_t len,
		 ls_time_t now);

#endif
