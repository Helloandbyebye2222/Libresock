/*
 * libresock - TCP: remembered path MTUs (RFC 1191)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "tcp_internal.h"

unsigned int ls_tcp_pmtu_mss(const struct ls_netif *nif,
			     const unsigned char *ip, unsigned int peer_mss)
{
	int i;

	for (i = 0; i < LS_TCP_PMTUS; i++) {
		const struct ls_tcp_pmtu *p = &nif->tcp_pmtu[i];

		if (p->used && memcmp(p->ip, ip, 4) == 0)
			return p->mss < peer_mss ? p->mss : peer_mss;
	}
	return peer_mss;
}

void ls_tcp_pmtu_lower(struct ls_netif *nif, const unsigned char *ip,
		       unsigned int mss, ls_time_t now)
{
	struct ls_tcp_pmtu *slot = &nif->tcp_pmtu[0];
	int i;

	for (i = 0; i < LS_TCP_PMTUS; i++) {
		struct ls_tcp_pmtu *p = &nif->tcp_pmtu[i];

		if (p->used && memcmp(p->ip, ip, 4) == 0) {
			if (mss < p->mss)
				p->mss = mss;
			p->updated = now;
			return;
		}
		/* Otherwise a free slot, or else the oldest. */
		if (slot->used && (!p->used || p->updated < slot->updated))
			slot = p;
	}
	slot->used = 1;
	memcpy(slot->ip, ip, 4);
	slot->mss = mss;
	slot->updated = now;
}
