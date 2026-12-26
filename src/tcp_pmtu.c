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

static struct ls_tcp_pmtu *entry(struct ls_netif *nif, const unsigned char *ip)
{
	int i;

	for (i = 0; i < LS_TCP_PMTUS; i++)
		if (nif->tcp_pmtu[i].used &&
		    memcmp(nif->tcp_pmtu[i].ip, ip, 4) == 0)
			return &nif->tcp_pmtu[i];
	return NULL;
}

/* A probe was answered: new connections need not try again yet. */
static void touch(struct ls_netif *nif, const struct ls_tcp_conn *c,
		  ls_time_t now)
{
	struct ls_tcp_pmtu *p = entry(nif, c->ip);

	if (p != NULL) {
		if (c->mss > p->mss)
			p->mss = c->mss;
		p->updated = now;
	}
}

static void wait_for(struct ls_tcp_conn *c, ls_time_t now, ls_time_t wait)
{
	c->probe_from = now;
	c->probe_wait = wait;
}

/* After an answer: go on searching, or stop for a long while. */
static void settle(const struct ls_netif *nif, struct ls_tcp_conn *c,
		   ls_time_t now, ls_time_t wait)
{
	if (c->probe_bad != 0 && c->probe_bad < c->mss + LS_TCP_PROBE_STEP) {
		c->probe_bad = 0;
		c->probe_hint = 0;
		wait = nif->tcp_probe_wait;
	}
	wait_for(c, now, wait);
}

void ls_tcp_pmtu_start(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now)
{
	const struct ls_tcp_pmtu *p = entry(nif, c->ip);

	c->mss = ls_tcp_pmtu_mss(nif, c->ip, c->peer_mss);
	wait_for(c, p != NULL ? p->updated : now, nif->tcp_probe_wait);
}

void ls_tcp_probe_reset(const struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now)
{
	c->probe_size = 0;
	c->probe_bad = 0;
	c->probe_hint = 0;
	c->bh_mss = 0;
	wait_for(c, now, nif->tcp_probe_wait);
}

unsigned int ls_tcp_probe_next(const struct ls_tcp_conn *c, ls_time_t now)
{
	if ((c->state != LS_TCP_ESTABLISHED && c->state != LS_TCP_CLOSE_WAIT) ||
	    c->recovery != LS_TCP_REC_NONE || c->probe_size != 0 ||
	    c->mss >= c->peer_mss || now - c->probe_from < c->probe_wait)
		return 0;
	if (c->probe_hint > c->mss)
		return c->probe_hint;
	if (c->probe_bad != 0)
		return (c->mss + c->probe_bad) / 2;
	return c->peer_mss;
}

void ls_tcp_probe_ok(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	c->mss = c->probe_size;
	c->probe_size = 0;
	c->probe_hint = 0;
	if (c->probe_bad <= c->mss)
		c->probe_bad = 0;
	touch(nif, c, now);
	settle(nif, c, now, 0);
}

void ls_tcp_probe_cancel(struct ls_tcp_conn *c, ls_time_t now)
{
	if (c->probe_size == 0)
		return;
	c->probe_size = 0;
	wait_for(c, now, LS_TCP_PROBE_GAP);
}

void ls_tcp_probe_lost(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now)
{
	/* A router may already have set a tighter limit. */
	if (c->probe_bad == 0 || c->probe_size < c->probe_bad) {
		c->probe_bad = c->probe_size;
		c->probe_hint = 0;
	}
	/* Partial ACKs bring out the rest of the probe's data. */
	c->recovery = LS_TCP_REC_TIMEOUT;
	c->recover = c->probe_seq + c->probe_size - ls_tcp_overhead(c);
	c->dupacks = 0;
	c->limited = 0;
	c->probe_size = 0;
	touch(nif, c, now);
	settle(nif, c, now, LS_TCP_PROBE_GAP);
	ls_tcp_retransmit(nif, c, now);
}

void ls_tcp_bh_timeout(struct ls_tcp_conn *c)
{
	size_t flight = c->snd_nxt - c->snd_una - (c->fin_sent ? 1u : 0u);

	if (c->bh_mss != 0) {
		/* Small segments vanish too: size is not the problem. */
		if (c->retries >= LS_TCP_BH_GIVE_UP) {
			c->mss = c->bh_mss;
			c->bh_mss = 0;
		}
		return;
	}
	if (c->retries != LS_TCP_BH_TRY || c->snd_wnd == 0 ||
	    c->mss <= MIN_PMTU_MSS ||
	    flight <= MIN_PMTU_MSS - ls_tcp_overhead(c))
		return;
	c->bh_mss = c->mss;
	c->mss = MIN_PMTU_MSS;
}

void ls_tcp_bh_ack(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	if (c->bh_mss == 0)
		return;
	/*
	 * The small segment got through.  An outage that just ended looks
	 * the same, so probe the old size once, as soon as recovery ends.
	 */
	c->probe_bad = 0;
	c->probe_hint = c->bh_mss;
	c->bh_mss = 0;
	ls_tcp_pmtu_lower(nif, c->ip, c->mss, now);
	wait_for(c, now, 0);
}
