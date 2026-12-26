/*
 * libresock - DHCP messages (RFC 2131, options in RFC 2132)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/dhcp.h"
#include "bytes.h"

#define SNAME	  44
#define SNAME_LEN 64
#define BOOTFILE  108
#define FILE_LEN  128
#define COOKIE	  236
#define OPTIONS	  240

#define OPT_PAD	      0
#define OPT_NETMASK   1
#define OPT_ROUTER    3
#define OPT_DNS	      6
#define OPT_REQUESTED 50
#define OPT_LEASE     51
#define OPT_OVERLOAD  52
#define OPT_TYPE      53
#define OPT_SERVER    54
#define OPT_PARAMS    55
#define OPT_T1	      58
#define OPT_T2	      59
#define OPT_END	      255

static const unsigned char cookie[4] = { 99, 130, 83, 99 };

static unsigned char *put_addr(unsigned char *p, unsigned int code,
			       const unsigned char *ip)
{
	*p++ = (unsigned char)code;
	*p++ = 4;
	memcpy(p, ip, 4);
	return p + 4;
}

int ls_dhcp_build(unsigned char *buf, size_t size, enum ls_dhcp_type type,
		  uint32_t xid, const unsigned char *mac,
		  const unsigned char *ciaddr, const unsigned char *requested,
		  const unsigned char *server)
{
	static const unsigned char params[] = { OPT_PARAMS,  6,
						OPT_NETMASK, OPT_ROUTER,
						OPT_DNS,     OPT_LEASE,
						OPT_T1,	     OPT_T2 };
	unsigned char *p;

	if (size < LS_DHCP_MSG_LEN)
		return -1;
	if (type == LS_DHCP_DISCOVER) {
		if (ciaddr != NULL || requested != NULL || server != NULL)
			return -1;
	} else if ((type != LS_DHCP_REQUEST && type != LS_DHCP_DECLINE) ||
		   (requested == NULL) != (server == NULL) ||
		   (ciaddr == NULL) == (requested == NULL) ||
		   (type == LS_DHCP_DECLINE && ciaddr != NULL)) {
		return -1;
	}

	memset(buf, 0, LS_DHCP_MSG_LEN);
	buf[0] = 1; /* BOOTREQUEST */
	buf[1] = 1; /* Ethernet */
	buf[2] = 6;
	put32(buf + 4, xid);
	if (ciaddr != NULL)
		memcpy(buf + 12, ciaddr, 4);
	memcpy(buf + 28, mac, 6);
	memcpy(buf + COOKIE, cookie, 4);

	p = buf + OPTIONS;
	*p++ = OPT_TYPE;
	*p++ = 1;
	*p++ = (unsigned char)type;
	if (requested != NULL) {
		p = put_addr(p, OPT_REQUESTED, requested);
		p = put_addr(p, OPT_SERVER, server);
	}
	if (type != LS_DHCP_DECLINE) {
		memcpy(p, params, sizeof(params));
		p += sizeof(params);
	}
	*p = OPT_END;
	return LS_DHCP_MSG_LEN;
}

/* The options we read; NULL means absent. */
struct options {
	const unsigned char *type, *server, *netmask, *router, *dns;
	const unsigned char *lease, *t1, *t2, *overload;
};

/*
 * Read one area of options, which must finish with an end marker.
 * Returns -1 if an option overruns it, has the wrong length or appears
 * twice.
 */
static int walk(const unsigned char *p, size_t len, struct options *o)
{
	size_t i = 0, n;

	while (i < len) {
		const unsigned char **slot = NULL;
		unsigned int code = p[i++];
		size_t want = 4;
		int list = 0;

		if (code == OPT_PAD)
			continue;
		if (code == OPT_END)
			return 0;
		if (i == len)
			return -1;
		n = p[i++];
		if (n > len - i)
			return -1;

		if (code == OPT_TYPE) {
			slot = &o->type;
			want = 1;
		} else if (code == OPT_OVERLOAD) {
			slot = &o->overload;
			want = 1;
		} else if (code == OPT_SERVER) {
			slot = &o->server;
		} else if (code == OPT_NETMASK) {
			slot = &o->netmask;
		} else if (code == OPT_ROUTER) {
			slot = &o->router;
			list = 1;
		} else if (code == OPT_DNS) {
			slot = &o->dns;
			list = 1;
		} else if (code == OPT_LEASE) {
			slot = &o->lease;
		} else if (code == OPT_T1) {
			slot = &o->t1;
		} else if (code == OPT_T2) {
			slot = &o->t2;
		}
		if (slot != NULL) {
			if (*slot != NULL ||
			    (list ? n == 0 || n % 4 != 0 : n != want))
				return -1;
			*slot = p + i;
		}
		i += n;
	}
	return -1;
}

/* An address a host can have. */
static int usable(const unsigned char *ip)
{
	return ip[0] != 0 && ip[0] != 127 && ip[0] < 224;
}

int ls_dhcp_parse(const unsigned char *msg, size_t len, uint32_t xid,
		  const unsigned char *mac, struct ls_dhcp_reply *reply)
{
	struct ls_dhcp_reply r;
	struct options o;

	if (len < OPTIONS || msg[0] != 2 || msg[1] != 1 || msg[2] != 6 ||
	    get32(msg + 4) != xid || memcmp(msg + 28, mac, 6) != 0 ||
	    memcmp(msg + COOKIE, cookie, 4) != 0)
		return -1;

	memset(&o, 0, sizeof(o));
	if (walk(msg + OPTIONS, len - OPTIONS, &o) != 0)
		return -1;
	/* Option overload: more options in file, then sname (RFC 2131). */
	if (o.overload != NULL) {
		const unsigned char *first = o.overload;
		unsigned int areas = *first;

		if (areas < 1 || areas > 3)
			return -1;
		if ((areas & 1) && walk(msg + BOOTFILE, FILE_LEN, &o) != 0)
			return -1;
		if ((areas & 2) && walk(msg + SNAME, SNAME_LEN, &o) != 0)
			return -1;
	}

	if (o.type == NULL || o.server == NULL || !usable(o.server))
		return -1;
	memset(&r, 0, sizeof(r));
	memcpy(r.server, o.server, 4);
	if (*o.type == LS_DHCP_NAK) {
		r.type = LS_DHCP_NAK;
		*reply = r;
		return 0;
	}
	if (*o.type != LS_DHCP_OFFER && *o.type != LS_DHCP_ACK)
		return -1;
	r.type = (enum ls_dhcp_type) * o.type;

	if (!usable(msg + 16))
		return -1;
	memcpy(r.ip, msg + 16, 4);
	if (o.netmask != NULL) {
		uint32_t host = ~get32(o.netmask);

		/* The one bits must be contiguous, from the top. */
		if (host & (host + 1))
			return -1;
		memcpy(r.netmask, o.netmask, 4);
	}
	if (o.router != NULL)
		memcpy(r.router, o.router, 4);
	if (o.dns != NULL)
		memcpy(r.dns, o.dns, 4);

	if (o.lease != NULL)
		r.lease = get32(o.lease);
	if (r.lease == 0 && (r.type == LS_DHCP_ACK || o.lease != NULL))
		return -1;
	if (r.lease != 0) {
		r.t1 = o.t1 != NULL ? get32(o.t1) : r.lease / 2;
		r.t2 = o.t2 != NULL ? get32(o.t2) : r.lease - r.lease / 8;
		/* Times out of order: use the defaults for both. */
		if (r.t1 > r.t2 || r.t2 > r.lease) {
			r.t1 = r.lease / 2;
			r.t2 = r.lease - r.lease / 8;
		}
	}
	*reply = r;
	return 0;
}
