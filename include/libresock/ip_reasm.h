/*
 * libresock - IPv4 reassembly (RFC 791, RFC 1122 section 3.3.2)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_IP_REASM_H
#define LIBRESOCK_IP_REASM_H

#include <stddef.h>
#include "libresock/time.h"

#define LS_IP_REASM_SLOTS   4	  /* datagrams being put together */
#define LS_IP_REASM_TIMEOUT 30000 /* ms from the first fragment seen */
#define LS_IP_MAX_PACKET    65535
#define LS_IP_MAX_HDR	    60
#define LS_IP_MAX_DATA	    65515 /* after the shortest header */

struct ls_ip_reasm {
	int used;
	unsigned char src[4], dst[4];
	unsigned int id, proto;
	ls_time_t started;
	size_t total;	/* data length; 0 until the last fragment */
	size_t highest; /* end of the furthest data held */
	size_t blocks;	/* 8-byte blocks held */
	size_t hlen;	/* 0 until the first fragment */
	unsigned char map[(LS_IP_MAX_DATA / 8 + 8) / 8];
	/* The header ends where the data starts, at LS_IP_MAX_HDR. */
	unsigned char buf[LS_IP_MAX_HDR + LS_IP_MAX_DATA];
};

struct ls_netif;

/*
 * Take one fragment: pkt has a checked header of hlen bytes and total
 * bytes in all.  When it completes a datagram, returns the slot, whose
 * whole packet is at buf + LS_IP_MAX_HDR - hlen; the caller clears used
 * when done with it.  Otherwise returns NULL.
 */
struct ls_ip_reasm *ls_ip_reasm_input(struct ls_netif *nif,
				      const unsigned char *pkt, size_t hlen,
				      size_t total, ls_time_t now);

#endif
