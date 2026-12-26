/*
 * libresock - DNS messages (RFC 1035)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_DNS_H
#define LIBRESOCK_DNS_H

#include <stddef.h>
#include <stdint.h>

#define LS_DNS_PORT      53
#define LS_DNS_MAX_NAME  253	/* text form, without a trailing dot */
#define LS_DNS_MAX_QUERY 271	/* header, longest name, type and class */

enum ls_dns_status {
	LS_DNS_OK,
	LS_DNS_BAD,		/* malformed, or not a reply to this query */
	LS_DNS_NO_NAME,		/* the name does not exist */
	LS_DNS_NO_ADDRESS,	/* the name has no A record */
	LS_DNS_SERVER_FAILURE,
	LS_DNS_TRUNCATED	/* too long for a UDP reply */
};

struct ls_dns_answer {
	unsigned char ip[4];
	uint32_t ttl;		/* seconds; the lowest along a CNAME chain */
};

/*
 * Build a query for the A record of name into buf.  Returns its length,
 * or -1 if the name is invalid or buf is too small.
 */
int ls_dns_build_query(unsigned char *buf, size_t size, unsigned int id,
		       const char *name);

/*
 * Parse the reply to a query for name sent with this id.  answer is only
 * written on LS_DNS_OK.
 */
enum ls_dns_status ls_dns_parse_reply(const unsigned char *msg, size_t len,
				      unsigned int id, const char *name,
				      struct ls_dns_answer *answer);

#endif
