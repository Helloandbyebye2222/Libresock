/*
 * libresock - ICMP echo (RFC 792)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_ICMP_H
#define LIBRESOCK_ICMP_H

#include <stddef.h>
#include "libresock/time.h"

struct ls_netif;

/*
 * Handle an ICMP message received from src: answer echo requests, and
 * pass errors about our packets to TCP and UDP.
 */
void ls_icmp_input(struct ls_netif *nif, const unsigned char *src,
		   const unsigned char *msg, size_t len, ls_time_t now);

/*
 * Report "port unreachable" for the IPv4 packet orig, whose total length
 * is len.  At most 10 a second are sent.
 */
void ls_icmp_port_unreachable(struct ls_netif *nif, const unsigned char *orig,
			      size_t len, ls_time_t now);

/*
 * Report that reassembly of a datagram timed out.  orig is the header of
 * its first fragment and what follows.  Shares the limit above.
 */
void ls_icmp_time_exceeded(struct ls_netif *nif, const unsigned char *orig,
			   size_t len, ls_time_t now);

#endif
