/*
 * libresock - Ethernet
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_ETHER_H
#define LIBRESOCK_ETHER_H

#include <stddef.h>
#include "libresock/time.h"

#include "libresock/arp.h"
#include "libresock/ip_reasm.h"
#include "libresock/tcp.h"
#include "libresock/udp.h"

#define LS_ETH_ALEN    6
#define LS_ETH_HDR_LEN 14
#define LS_ETH_MIN_LEN 60 /* without the frame check sequence */
#define LS_ETH_MTU     1500

#define LS_ETH_P_IP  0x0800
#define LS_ETH_P_ARP 0x0806

#define LS_ROUTES 8

struct ls_route {
	int len; /* prefix length, 1 to 32; 0: the slot is free */
	unsigned char dst[4];
	unsigned char gateway[4];
};

/* One network interface.  Addresses are stored in network byte order. */
struct ls_netif {
	unsigned char mac[LS_ETH_ALEN];
	unsigned char ip[4];		  /* all zero: unconfigured */
	unsigned char netmask[4];	  /* all zero: every host is on-link */
	unsigned char gateway[4];	  /* all zero: no gateway */
	struct ls_route route[LS_ROUTES]; /* see ls_netif_add_route */
	/* Transmit a complete frame.  Returns 0, or -1 on error. */
	int (*xmit)(void *ctx, const unsigned char *frame, size_t len);
	void *ctx;
	struct ls_arp_cache arp;
	/* Set arp_conflict if anyone else claims arp_probe (if not zero). */
	unsigned char arp_probe[4];
	int arp_conflict;
	int arp_probes; /* sent so far */
	ls_time_t arp_probe_next;
	/* Our own address: see ls_arp_announce. */
	int arp_announce; /* a second announcement is due */
	ls_time_t arp_announce_at;
	int arp_defended; /* at arp_defended_at */
	ls_time_t arp_defended_at;
	int arp_lost; /* another host has it, and we gave it up */
	struct ls_udp_port udp[LS_UDP_PORTS];
	struct ls_tcp_listener tcp_listen[LS_TCP_LISTENERS];
	struct ls_tcp_conn tcp[LS_TCP_CONNS];
	struct ls_tcp_syn tcp_syn[LS_TCP_ALL_SYNS];
	ls_time_t tcp_cookie_until; /* cookies are accepted before this */
	struct ls_tcp_pmtu tcp_pmtu[LS_TCP_PMTUS];
	/* ms after a reduction before probing again; may be changed */
	ls_time_t tcp_probe_wait;
	unsigned char tcp_secret[LS_TCP_SECRET_LEN];
	int tcp_has_secret; /* see ls_tcp_set_secret */
	unsigned int tcp_port;
	uint32_t tcp_serial;
	/* connections made so far */ /* last ephemeral port; 0 before the first */
	ls_time_t icmp_sec;	      /* rate limit for ICMP errors */
	int icmp_count;
	unsigned int ip_id; /* next IPv4 identification */
	struct ls_ip_reasm reasm[LS_IP_REASM_SLOTS];
};

/* Set up an interface with an empty ARP cache. */
void ls_netif_init(struct ls_netif *nif, const unsigned char *mac,
		   const unsigned char *ip,
		   int (*xmit)(void *, const unsigned char *, size_t),
		   void *ctx);

/*
 * Set the netmask and default gateway.  gateway may be NULL for none;
 * otherwise it must be another host on our subnet.  Returns 0, or -1
 * (changing nothing) if the netmask or gateway is invalid.
 */
int ls_netif_set_route(struct ls_netif *nif, const unsigned char *netmask,
		       const unsigned char *gateway);

/*
 * Route dst/len, with len from 1 to 32, through gateway, which must be
 * another host on our subnet: set that first, with ls_netif_set_route.
 * The longest matching prefix wins, our own subnet over a route of the
 * same length, and the default gateway matches what nothing else does.
 * A route to a prefix already there replaces it.  Returns 0, or -1 if
 * an argument is invalid (dst has bits beyond len) or the table is full.
 * Routes outlast a change of address, but one whose gateway is then off
 * our subnet is not used.
 */
int ls_netif_add_route(struct ls_netif *nif, const unsigned char *dst, int len,
		       const unsigned char *gateway);

/* Remove the route to dst/len.  Returns 0, or -1 if there is none. */
int ls_netif_del_route(struct ls_netif *nif, const unsigned char *dst, int len);

/* Handle one received frame.  now is a monotonic time in milliseconds. */
void ls_ether_input(struct ls_netif *nif, const unsigned char *frame,
		    size_t len, ls_time_t now);

/* Send len bytes of payload.  Returns 0, or -1 on error. */
int ls_ether_output(struct ls_netif *nif, const unsigned char *dst,
		    unsigned int type, const unsigned char *payload,
		    size_t len);

#endif
