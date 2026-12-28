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

#define LS_ARP_LEN	  28
#define LS_ARP_CACHE_SIZE 32
#define LS_ARP_TTL	  300000 /* milliseconds */
#define LS_ARP_REFRESH	  30000	 /* ask again this long before expiry */
#define LS_ARP_RETRY	  1000	 /* between requests for one address */
#define LS_ARP_HOLD	  3000	 /* how long a packet waits for a reply */
/* RFC 5227 */
#define LS_ARP_PROBES	    2
#define LS_ARP_PROBE_GAP    1000  /* between probes, and after the last */
#define LS_ARP_ANNOUNCE_GAP 2000  /* between the two announcements */
#define LS_ARP_DEFEND	    10000 /* a second claim this soon wins */
/* Enough for the 45 fragments of the largest datagram, and a few more. */
#define LS_ARP_PENDING	  48 /* packets held in all */
#define LS_ARP_PER_HOP	  45 /* and for one next hop */
#define LS_ARP_MAX_PACKET 1500

struct ls_arp_entry {
	int used;
	unsigned char ip[4];
	unsigned char mac[6];
	ls_time_t updated;
	int refreshing;	 /* asked again since the last update */
	ls_time_t asked; /* when, if refreshing */
};

/* An IPv4 packet waiting for its next hop's MAC address. */
struct ls_arp_pending {
	unsigned char hop[4];
	ls_time_t queued, asked;
	size_t len;
	unsigned char pkt[LS_ARP_MAX_PACKET];
};

struct ls_arp_cache {
	struct ls_arp_entry entry[LS_ARP_CACHE_SIZE];
	struct ls_arp_pending pending[LS_ARP_PENDING]; /* oldest first */
	int pending_count;
};

struct ls_netif;

/* Handle an ARP packet (the Ethernet payload). */
void ls_arp_input(struct ls_netif *nif, const unsigned char *pkt, size_t len,
		  ls_time_t now);

/* Broadcast a request for the MAC address of ip. */
void ls_arp_request(struct ls_netif *nif, const unsigned char *ip);

enum ls_arp_probe_state {
	LS_ARP_PROBING,
	LS_ARP_FREE, /* nobody answered */
	LS_ARP_TAKEN
};

/*
 * See whether another host has ip, before using it.  The interface must
 * have no address.  Call ls_arp_probe_tick every 100 ms or so until it
 * no longer returns LS_ARP_PROBING.  It sends the probes.
 */
void ls_arp_probe_start(struct ls_netif *nif, const unsigned char *ip,
			ls_time_t now);
enum ls_arp_probe_state ls_arp_probe_tick(struct ls_netif *nif, ls_time_t now);

/*
 * Announce our address, which has just been configured: once now and
 * again from ls_arp_tick.  If another host claims it we answer with one
 * announcement.  A second claim within LS_ARP_DEFEND makes us give it
 * up: connections are reset, the address is cleared and arp_lost set.
 */
void ls_arp_announce(struct ls_netif *nif, ls_time_t now);

/* Return the MAC address cached for ip, or NULL if unknown or expired. */
const unsigned char *ls_arp_lookup(const struct ls_arp_cache *cache,
				   const unsigned char *ip, ls_time_t now);

/*
 * The MAC address for sending to ip now, or NULL if unknown.  An entry
 * that is about to expire is asked for again.
 */
const unsigned char *ls_arp_resolve(struct ls_netif *nif,
				    const unsigned char *ip, ls_time_t now);

/*
 * Keep a copy of an IPv4 packet until ip's MAC address is known, and ask
 * for it.  Returns 0, or -1 if there is no room (a request is still sent).
 */
int ls_arp_hold(struct ls_netif *nif, const unsigned char *ip,
		const unsigned char *pkt, size_t len, ls_time_t now);

/*
 * Can count more packets be held for ip?  Returns 0, or -1, after asking
 * for ip if nothing is waiting for it yet.
 */
int ls_arp_room(struct ls_netif *nif, const unsigned char *ip, int count,
		ls_time_t now);

/* Repeat requests for held packets and drop those that waited too long. */
void ls_arp_tick(struct ls_netif *nif, ls_time_t now);

#endif
