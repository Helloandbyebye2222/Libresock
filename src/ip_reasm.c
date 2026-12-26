/*
 * libresock - IPv4 reassembly (RFC 791, RFC 1122 section 3.3.2)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/icmp.h"
#include "libresock/ip.h"
#include "bytes.h"

/* Drop what has waited too long, and say so if we can (RFC 792). */
static void expire(struct ls_netif *nif, ls_time_t now)
{
	int i;

	for (i = 0; i < LS_IP_REASM_SLOTS; i++) {
		struct ls_ip_reasm *r = &nif->reasm[i];
		size_t hlen = r->hlen;

		if (!r->used || now - r->started < LS_IP_REASM_TIMEOUT)
			continue;
		/* Only if it was sent to the address we still have. */
		if (hlen != 0 && memcmp(r->dst, nif->ip, 4) == 0)
			ls_icmp_time_exceeded(nif,
					      r->buf + LS_IP_MAX_HDR - hlen,
					      hlen + 8, now);
		r->used = 0;
	}
}

void ls_ip_tick(struct ls_netif *nif, ls_time_t now)
{
	expire(nif, now);
}

/* The slot for this datagram, a free one, or else the oldest. */
static struct ls_ip_reasm *slot(struct ls_netif *nif, const unsigned char *pkt,
				ls_time_t now)
{
	struct ls_ip_reasm *r, *spare = &nif->reasm[0];
	int i;

	for (i = 0; i < LS_IP_REASM_SLOTS; i++) {
		r = &nif->reasm[i];
		if (r->used && r->id == get16(pkt + 4) && r->proto == pkt[9] &&
		    memcmp(r->src, pkt + 12, 4) == 0 &&
		    memcmp(r->dst, pkt + 16, 4) == 0)
			return r;
		if (spare->used && (!r->used || r->started < spare->started))
			spare = r;
	}

	/* Not the buffer: only what the map marks is ever read. */
	r = spare;
	r->used = 1;
	memcpy(r->src, pkt + 12, 4);
	memcpy(r->dst, pkt + 16, 4);
	r->id = get16(pkt + 4);
	r->proto = pkt[9];
	r->started = now;
	r->total = r->highest = r->blocks = r->hlen = 0;
	memset(r->map, 0, sizeof(r->map));
	return r;
}

struct ls_ip_reasm *ls_ip_reasm_input(struct ls_netif *nif,
				      const unsigned char *pkt, size_t hlen,
				      size_t total, ls_time_t now)
{
	size_t off = (size_t)(get16(pkt + 6) & 0x1fff) * 8;
	int more = pkt[6] & 0x20;
	size_t len = total - hlen, end = off + len;
	size_t first = off / 8, last = (end + 7) / 8, held = 0, i;
	struct ls_ip_reasm *r;
	unsigned char *head;

	expire(nif, now);
	/* All but the last fragment carry whole 8-byte blocks. */
	if (len == 0 || (more && len % 8 != 0) || end > LS_IP_MAX_DATA)
		return NULL;
	r = slot(nif, pkt, now);

	/* It must agree with what we know about where the data ends. */
	if (more ? r->total != 0 && end >= r->total
		 : (r->total != 0 ? end != r->total : r->highest >= end))
		goto drop;

	for (i = first; i < last; i++)
		held += r->map[i / 8] >> (i % 8) & 1;
	if (held != 0) {
		/* Ignore a repeat; any other overlap is not trusted. */
		if (held == last - first &&
		    memcmp(r->buf + LS_IP_MAX_HDR + off, pkt + hlen, len) == 0)
			return NULL;
		goto drop;
	}

	for (i = first; i < last; i++)
		r->map[i / 8] |= (unsigned char)(1 << (i % 8));
	r->blocks += last - first;
	memcpy(r->buf + LS_IP_MAX_HDR + off, pkt + hlen, len);
	if (end > r->highest)
		r->highest = end;
	if (!more)
		r->total = end;
	if (off == 0) {
		r->hlen = hlen;
		memcpy(r->buf + LS_IP_MAX_HDR - hlen, pkt, hlen);
	}

	if (r->total == 0 || r->hlen == 0 || r->blocks != (r->total + 7) / 8)
		return NULL;
	if (r->hlen + r->total > LS_IP_MAX_PACKET)
		goto drop;

	/* Make the first header describe the whole datagram. */
	head = r->buf + LS_IP_MAX_HDR - r->hlen;
	put16(head + 2, (unsigned int)(r->hlen + r->total));
	put16(head + 6, 0);
	put16(head + 10, 0);
	put16(head + 10, ls_checksum(head, r->hlen));
	return r;

drop:
	r->used = 0;
	return NULL;
}
