/*
 * libresock - DHCP messages (RFC 2131, options in RFC 2132)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_DHCP_H
#define LIBRESOCK_DHCP_H

#include <stddef.h>
#include <stdint.h>

#define LS_DHCP_SERVER_PORT 67
#define LS_DHCP_CLIENT_PORT 68
#define LS_DHCP_MSG_LEN	    300 /* length of the messages we build */

enum ls_dhcp_type {
	LS_DHCP_DISCOVER = 1,
	LS_DHCP_OFFER = 2,
	LS_DHCP_REQUEST = 3,
	LS_DHCP_DECLINE = 4,
	LS_DHCP_ACK = 5,
	LS_DHCP_NAK = 6
};

struct ls_dhcp_reply {
	enum ls_dhcp_type type; /* OFFER, ACK or NAK */
	unsigned char ip[4];	/* the address for us; zero in a NAK */
	unsigned char server[4];
	unsigned char netmask[4]; /* zero if not given, as are these two */
	unsigned char router[4];  /* the first one listed */
	unsigned char dns[4];	  /* the first one listed */
	/* seconds, 0xffffffff is forever; all zero if no lease time */
	uint32_t lease, t1, t2;
};

/*
 * Build a DISCOVER, REQUEST or DECLINE into buf.  mac is our hardware address.
 * The other addresses are NULL except in a REQUEST, which has either
 * requested and server (answering an OFFER) or ciaddr, the address we
 * hold (renewing or rebinding).  A DECLINE has requested and server.
 * Returns the length, or -1 if the
 * arguments do not fit this or buf is too small.
 */
int ls_dhcp_build(unsigned char *buf, size_t size, enum ls_dhcp_type type,
		  uint32_t xid, const unsigned char *mac,
		  const unsigned char *ciaddr, const unsigned char *requested,
		  const unsigned char *server);

/*
 * Parse a reply (the UDP payload) to the message with this xid and mac.
 * Returns 0, or -1 if it is malformed or not for us.  reply is only
 * written on success.
 */
int ls_dhcp_parse(const unsigned char *msg, size_t len, uint32_t xid,
		  const unsigned char *mac, struct ls_dhcp_reply *reply);

#endif
