/*
 * libresock - DNS messages (RFC 1035)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/dns.h"
#include "bytes.h"

#define HDR_LEN	   12
#define TYPE_A	   1
#define TYPE_CNAME 5
#define TYPE_SOA   6
#define CLASS_IN   1

static int lower(int c)
{
	return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
}

/* Is the wire name (already lower case) the same as the caller's? */
static int name_is(const char *wire, const char *name)
{
	while (*wire && *wire == lower((unsigned char)*name)) {
		wire++;
		name++;
	}
	if (*wire)
		return 0;
	return name[0] == '\0' || (name[0] == '.' && name[1] == '\0');
}

int ls_dns_build_query(unsigned char *buf, size_t size, unsigned int id,
		       const char *name)
{
	size_t len = strlen(name), pos = HDR_LEN, i, label = 0;

	if (len && name[len - 1] == '.')
		len--;
	if (len == 0 || len > LS_DNS_MAX_NAME || id > 0xffff ||
	    size < HDR_LEN + len + 2 + 4)
		return -1;

	memset(buf, 0, HDR_LEN);
	put16(buf, id);
	buf[2] = 0x01; /* recursion desired */
	buf[5] = 1;    /* one question */

	for (i = 0; i <= len; i++) {
		if (i < len && name[i] != '.')
			continue;
		if (i == label || i - label > 63)
			return -1;
		buf[pos++] = (unsigned char)(i - label);
		memcpy(buf + pos, name + label, i - label);
		pos += i - label;
		label = i + 1;
	}
	buf[pos++] = 0;
	buf[pos++] = 0;
	buf[pos++] = TYPE_A;
	buf[pos++] = 0;
	buf[pos++] = CLASS_IN;
	return (int)pos;
}

/*
 * Expand the name at *pos into out as lower-case dotted text, and move
 * *pos past it.  A compression pointer must point before the place where
 * the current run of labels began, so every jump goes further back and a
 * loop is impossible.  Returns 0 or -1.
 */
static int read_name(const unsigned char *msg, size_t len, size_t *pos,
		     char *out)
{
	size_t p = *pos, start = *pos, used = 0, end = 0, n, i;

	for (;;) {
		if (p >= len)
			return -1;
		n = msg[p];
		if (n == 0)
			break;
		if ((n & 0xc0) == 0xc0) {
			size_t target;

			if (p + 1 >= len)
				return -1;
			target = ((n & 0x3f) << 8) | msg[p + 1];
			if (target < HDR_LEN || target >= start)
				return -1;
			if (end == 0)
				end = p + 2;
			p = start = target;
			continue;
		}
		if ((n & 0xc0) || n >= len - p)
			return -1;
		if (used + (used != 0) + n > LS_DNS_MAX_NAME)
			return -1;
		if (used)
			out[used++] = '.';
		for (i = 1; i <= n; i++) {
			/* These would make the text form ambiguous. */
			if (msg[p + i] == '.' || msg[p + i] == '\0')
				return -1;
			out[used++] = (char)lower(msg[p + i]);
		}
		p += n + 1;
	}
	out[used] = '\0';
	*pos = end ? end : p + 1;
	return 0;
}

/* Is name equal to zone or below it?  The root zone is "". */
static int within(const char *name, const char *zone)
{
	size_t n = strlen(name), z = strlen(zone);

	if (z == 0)
		return 1;
	return n >= z && strcmp(name + n - z, zone) == 0 &&
	       (n == z || name[n - z - 1] == '.');
}

/*
 * How long "no such name" or "no address" for name may be cached: the
 * lower of the TTL and the MINIMUM of the SOA record in the authority
 * section (RFC 2308), but no more than max.  0 if there is none.
 */
static uint32_t negative_ttl(const unsigned char *msg, size_t len, size_t pos,
			     unsigned int count, const char *name, uint32_t max)
{
	char owner[LS_DNS_MAX_NAME + 1], skip[LS_DNS_MAX_NAME + 1];

	for (; count > 0; count--) {
		unsigned int type, class;
		uint32_t ttl, minimum;
		size_t rdlen, at, end;

		if (read_name(msg, len, &pos, owner) != 0 || len - pos < 10)
			return 0;
		type = get16(msg + pos);
		class = get16(msg + pos + 2);
		ttl = get32(msg + pos + 4);
		rdlen = get16(msg + pos + 8);
		pos += 10;
		if (rdlen > len - pos)
			return 0;
		at = pos;
		end = pos += rdlen;
		if (type != TYPE_SOA || class != CLASS_IN ||
		    !within(name, owner))
			continue;
		/* MNAME, RNAME, then five numbers ending in MINIMUM. */
		if (read_name(msg, len, &at, skip) != 0 ||
		    read_name(msg, len, &at, skip) != 0 || end < at ||
		    end - at != 20)
			return 0;
		minimum = get32(msg + at + 16);
		if (ttl > 0x7fffffffu || minimum > 0x7fffffffu)
			return 0;
		if (minimum < ttl)
			ttl = minimum;
		return ttl < max ? ttl : max;
	}
	return 0;
}

enum ls_dns_status ls_dns_parse_reply(const unsigned char *msg, size_t len,
				      unsigned int id, const char *name,
				      struct ls_dns_answer *answer)
{
	char owner[LS_DNS_MAX_NAME + 1], current[LS_DNS_MAX_NAME + 1];
	size_t pos = HDR_LEN, rdlen, rdata;
	unsigned int count, type, class;
	uint32_t ttl, lowest = 0xffffffffu;
	enum ls_dns_status status;
	int missing; /* the name does not exist */

	/* A response to a standard query, repeating our one question. */
	if (len < HDR_LEN || get16(msg) != id || (msg[2] & 0xf8) != 0x80 ||
	    get16(msg + 4) != 1)
		return LS_DNS_BAD;
	if (read_name(msg, len, &pos, current) != 0 || len - pos < 4 ||
	    !name_is(current, name) || get16(msg + pos) != TYPE_A ||
	    get16(msg + pos + 2) != CLASS_IN)
		return LS_DNS_BAD;
	pos += 4;

	if (msg[2] & 0x02)
		return LS_DNS_TRUNCATED;
	missing = (msg[3] & 0x0f) == 3;
	if (!missing && (msg[3] & 0x0f))
		return LS_DNS_SERVER_FAILURE;
	status = missing ? LS_DNS_NO_NAME : LS_DNS_NO_ADDRESS;

	/*
	 * Follow CNAME records, in the order sent, to the A record.  A
	 * damaged record spoils an answer, but not "no such name", which
	 * is then just not cached.
	 */
	for (count = get16(msg + 6); count > 0; count--) {
		if (read_name(msg, len, &pos, owner) != 0 || len - pos < 10)
			goto damaged;
		type = get16(msg + pos);
		class = get16(msg + pos + 2);
		ttl = get32(msg + pos + 4);
		rdlen = get16(msg + pos + 8);
		pos += 10;
		if (rdlen > len - pos)
			goto damaged;
		rdata = pos;
		pos += rdlen;
		if (class != CLASS_IN || strcmp(owner, current) != 0 ||
		    (type != TYPE_A && type != TYPE_CNAME))
			continue;
		if (ttl > 0x7fffffffu)
			ttl = 0; /* RFC 2181 section 8 */
		if (ttl < lowest)
			lowest = ttl;
		if (type == TYPE_A) {
			if (missing)
				continue;
			if (rdlen != 4)
				return LS_DNS_BAD;
			memcpy(answer->ip, msg + rdata, 4);
			answer->ttl = lowest;
			return LS_DNS_OK;
		}
		if (read_name(msg, len, &rdata, current) != 0 || rdata != pos)
			goto damaged;
	}
	answer->ttl =
		negative_ttl(msg, len, pos, get16(msg + 8), current, lowest);
	return status;

damaged:
	if (!missing)
		return LS_DNS_BAD;
	answer->ttl = 0;
	return status;
}
