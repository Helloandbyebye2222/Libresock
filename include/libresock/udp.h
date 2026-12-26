/*
 * libresock - UDP (RFC 768)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_UDP_H
#define LIBRESOCK_UDP_H

#include <stddef.h>
#include "libresock/time.h"

#define LS_IP_P_UDP	17
#define LS_UDP_HDR_LEN	8
#define LS_UDP_MAX_DATA 65507 /* sent in fragments if need be */
#define LS_UDP_PORTS	16

struct ls_netif;

/* Who sent a datagram, and to which of our ports. */
struct ls_udp_peer {
	unsigned char ip[4];
	unsigned int port;
	unsigned int local_port;
};

/* data is only valid during the call. */
typedef void (*ls_udp_handler)(struct ls_netif *nif,
			       const struct ls_udp_peer *peer,
			       const unsigned char *data, size_t len,
			       ls_time_t now, void *ctx);

struct ls_udp_port {
	unsigned int port; /* 0 means the slot is free */
	ls_udp_handler handler;
	void *ctx;
};

/* Returns 0, or -1 if the port is invalid or taken, or the table full. */
int ls_udp_bind(struct ls_netif *nif, unsigned int port, ls_udp_handler handler,
		void *ctx);

void ls_udp_unbind(struct ls_netif *nif, unsigned int port);

/* Send one datagram.  Returns 0, or -1 (see ls_ip_output). */
int ls_udp_send(struct ls_netif *nif, const unsigned char *dst,
		unsigned int src_port, unsigned int dst_port,
		const unsigned char *data, size_t len, ls_time_t now);

/*
 * Handle a UDP datagram (the IPv4 payload) received from src and sent to
 * dst.  Returns -1 if it was valid but nothing is bound to its port, otherwise 0.
 */
int ls_udp_input(struct ls_netif *nif, const unsigned char *src,
		 const unsigned char *dst, const unsigned char *seg, size_t len,
		 ls_time_t now);

#endif
