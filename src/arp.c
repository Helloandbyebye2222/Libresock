/*
 * libresock - ARP (RFC 826)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/arp.h"
#include "libresock/ether.h"
#include "bytes.h"

/*
 * Packet layout: htype(2) ptype(2) hlen(1) plen(1) oper(2)
 *                sha(6) spa(4) tha(6) tpa(4)
 */
#define ARP_REQUEST 1
#define ARP_REPLY   2

static int expired(const struct ls_arp_entry *e, ls_time_t now)
{
	return now - e->updated >= LS_ARP_TTL;
}

static struct ls_arp_entry *find(struct ls_arp_cache *c,
				 const unsigned char *ip)
{
	int i;

	for (i = 0; i < LS_ARP_CACHE_SIZE; i++)
		if (c->entry[i].used && memcmp(c->entry[i].ip, ip, 4) == 0)
			return &c->entry[i];
	return NULL;
}

/* A free or expired slot, otherwise the least recently updated one. */
static struct ls_arp_entry *victim(struct ls_arp_cache *c, ls_time_t now)
{
	struct ls_arp_entry *old = &c->entry[0];
	int i;

	for (i = 0; i < LS_ARP_CACHE_SIZE; i++) {
		if (!c->entry[i].used || expired(&c->entry[i], now))
			return &c->entry[i];
		if (c->entry[i].updated < old->updated)
			old = &c->entry[i];
	}
	return old;
}

const unsigned char *ls_arp_lookup(const struct ls_arp_cache *cache,
				   const unsigned char *ip, ls_time_t now)
{
	int i;

	for (i = 0; i < LS_ARP_CACHE_SIZE; i++) {
		const struct ls_arp_entry *e = &cache->entry[i];

		if (e->used && memcmp(e->ip, ip, 4) == 0 && !expired(e, now))
			return e->mac;
	}
	return NULL;
}

void ls_arp_request(struct ls_netif *nif, const unsigned char *ip)
{
	static const unsigned char bcast[6] = { 0xff, 0xff, 0xff,
						0xff, 0xff, 0xff };
	unsigned char req[LS_ARP_LEN] = { 0, 1, 8, 0, 6, 4, 0, ARP_REQUEST };

	memcpy(req + 8, nif->mac, 6);
	memcpy(req + 14, nif->ip, 4);
	memcpy(req + 24, ip, 4);
	ls_ether_output(nif, bcast, LS_ETH_P_ARP, req, sizeof(req));
}

void ls_arp_probe_start(struct ls_netif *nif, const unsigned char *ip,
			ls_time_t now)
{
	memcpy(nif->arp_probe, ip, 4);
	nif->arp_conflict = 0;
	nif->arp_probes = 0;
	nif->arp_probe_next = now;
}

enum ls_arp_probe_state ls_arp_probe_tick(struct ls_netif *nif, ls_time_t now)
{
	if (nif->arp_conflict) {
		memset(nif->arp_probe, 0, 4);
		return LS_ARP_TAKEN;
	}
	if (now < nif->arp_probe_next)
		return LS_ARP_PROBING;
	if (nif->arp_probes < LS_ARP_PROBES) {
		/* Our address is still 0.0.0.0, so this is a probe. */
		ls_arp_request(nif, nif->arp_probe);
		nif->arp_probe_next = now + LS_ARP_PROBE_GAP;
		nif->arp_probes++;
		return LS_ARP_PROBING;
	}
	memset(nif->arp_probe, 0, 4);
	return LS_ARP_FREE;
}

void ls_arp_announce(struct ls_netif *nif, ls_time_t now)
{
	nif->arp_announce = 1;
	nif->arp_announce_at = now + LS_ARP_ANNOUNCE_GAP;
	nif->arp_defended = 0;
	nif->arp_lost = 0;
	/* A request from our address for our address. */
	ls_arp_request(nif, nif->ip);
}

static void give_up(struct ls_netif *nif, ls_time_t now)
{
	/* While we can still send from the address (RFC 5227 2.4). */
	ls_tcp_reset_all(nif, now);
	memset(nif->ip, 0, 4);
	memset(nif->netmask, 0, 4);
	memset(nif->gateway, 0, 4);
	nif->arp_announce = 0;
	nif->arp_lost = 1;
	ls_tcp_abort_all(nif, now);
}

/* Another host says our address is its own. */
static void conflict(struct ls_netif *nif, ls_time_t now)
{
	if (nif->arp_defended && now - nif->arp_defended_at < LS_ARP_DEFEND) {
		give_up(nif, now);
		return;
	}
	nif->arp_defended = 1;
	nif->arp_defended_at = now;
	ls_arp_request(nif, nif->ip);
}

const unsigned char *ls_arp_resolve(struct ls_netif *nif,
				    const unsigned char *ip, ls_time_t now)
{
	struct ls_arp_entry *e = find(&nif->arp, ip);

	if (e == NULL || expired(e, now))
		return NULL;
	if (now - e->updated >= LS_ARP_TTL - LS_ARP_REFRESH &&
	    (!e->refreshing || now - e->asked >= LS_ARP_RETRY)) {
		e->refreshing = 1;
		e->asked = now;
		ls_arp_request(nif, ip);
	}
	return e->mac;
}

static void unhold(struct ls_arp_cache *c, int i)
{
	c->pending_count--;
	memmove(&c->pending[i], &c->pending[i + 1],
		(size_t)(c->pending_count - i) * sizeof(c->pending[0]));
}

static void drop_stale(struct ls_arp_cache *c, ls_time_t now)
{
	int i = 0;

	while (i < c->pending_count)
		if (now - c->pending[i].queued >= LS_ARP_HOLD)
			unhold(c, i);
		else
			i++;
}

static int held_for(const struct ls_arp_cache *c, const unsigned char *ip)
{
	int i, n = 0;

	for (i = 0; i < c->pending_count; i++)
		n += memcmp(c->pending[i].hop, ip, 4) == 0;
	return n;
}

int ls_arp_room(struct ls_netif *nif, const unsigned char *ip, int count,
		ls_time_t now)
{
	struct ls_arp_cache *c = &nif->arp;
	int same;

	drop_stale(c, now);
	same = held_for(c, ip);
	if (same + count <= LS_ARP_PER_HOP &&
	    c->pending_count + count <= LS_ARP_PENDING)
		return 0;
	if (same == 0)
		ls_arp_request(nif, ip);
	return -1;
}

int ls_arp_hold(struct ls_netif *nif, const unsigned char *ip,
		const unsigned char *pkt, size_t len, ls_time_t now)
{
	struct ls_arp_cache *c = &nif->arp;
	struct ls_arp_pending *p;
	ls_time_t asked = 0;
	int i, same = 0;

	drop_stale(c, now);
	for (i = 0; i < c->pending_count; i++)
		if (memcmp(c->pending[i].hop, ip, 4) == 0) {
			asked = c->pending[i].asked;
			same++;
		}
	if (len > LS_ARP_MAX_PACKET || same >= LS_ARP_PER_HOP ||
	    c->pending_count >= LS_ARP_PENDING) {
		if (same == 0)
			ls_arp_request(nif, ip);
		return -1;
	}

	p = &c->pending[c->pending_count++];
	memcpy(p->hop, ip, 4);
	memcpy(p->pkt, pkt, len);
	p->len = len;
	p->queued = now;
	p->asked = asked;
	if (same == 0 || now - asked >= LS_ARP_RETRY) {
		for (i = 0; i < c->pending_count; i++)
			if (memcmp(c->pending[i].hop, ip, 4) == 0)
				c->pending[i].asked = now;
		ls_arp_request(nif, ip);
	}
	return 0;
}

void ls_arp_tick(struct ls_netif *nif, ls_time_t now)
{
	struct ls_arp_cache *c = &nif->arp;
	int i, j;

	drop_stale(c, now);
	if (nif->arp_announce && now >= nif->arp_announce_at) {
		nif->arp_announce = 0;
		if (!ip_unset(nif->ip))
			ls_arp_request(nif, nif->ip);
	}
	for (i = 0; i < c->pending_count; i++) {
		if (now - c->pending[i].asked < LS_ARP_RETRY)
			continue;
		for (j = i; j < c->pending_count; j++)
			if (memcmp(c->pending[j].hop, c->pending[i].hop, 4) ==
			    0)
				c->pending[j].asked = now;
		ls_arp_request(nif, c->pending[i].hop);
	}
}

/* Send the packets that waited for ip, oldest first. */
static void release(struct ls_netif *nif, const unsigned char *ip,
		    const unsigned char *mac, ls_time_t now)
{
	struct ls_arp_cache *c = &nif->arp;
	int i = 0;

	drop_stale(c, now);
	while (i < c->pending_count) {
		const struct ls_arp_pending *p = &c->pending[i];

		if (memcmp(p->hop, ip, 4) != 0) {
			i++;
			continue;
		}
		/* Not if our address changed while it waited. */
		if (memcmp(p->pkt + 12, nif->ip, 4) == 0)
			ls_ether_output(nif, mac, LS_ETH_P_IP, p->pkt, p->len);
		unhold(c, i);
	}
}

void ls_arp_input(struct ls_netif *nif, const unsigned char *pkt, size_t len,
		  ls_time_t now)
{
	/* Ethernet, IPv4, address lengths 6 and 4 */
	static const unsigned char fixed[6] = { 0, 1, 8, 0, 6, 4 };
	static const unsigned char zero[6] = { 0 };
	const unsigned char *sha, *spa, *tpa;
	unsigned char reply[LS_ARP_LEN];
	struct ls_arp_entry *e;
	unsigned int oper;
	int for_us;

	/* len may be larger than needed because of Ethernet padding. */
	if (len < LS_ARP_LEN || memcmp(pkt, fixed, sizeof(fixed)) != 0)
		return;
	oper = get16(pkt + 6);
	if (oper != ARP_REQUEST && oper != ARP_REPLY)
		return;

	sha = pkt + 8;
	spa = pkt + 14;
	tpa = pkt + 24;

	/* A claim on the address we are probing, or a rival probe. */
	if (!ip_unset(nif->arp_probe) && memcmp(sha, nif->mac, 6) != 0 &&
	    (memcmp(spa, nif->arp_probe, 4) == 0 ||
	     (oper == ARP_REQUEST && ip_unset(spa) &&
	      memcmp(tpa, nif->arp_probe, 4) == 0)))
		nif->arp_conflict = 1;
	/* With no address there is nothing to answer or remember. */
	if (ip_unset(nif->ip))
		return;

	/* Drop group or empty senders, and our own frames. */
	if ((sha[0] & 1) || memcmp(sha, zero, 6) == 0 ||
	    memcmp(sha, nif->mac, 6) == 0)
		return;
	/* Never cached or answered as a normal packet. */
	if (memcmp(spa, nif->ip, 4) == 0) {
		conflict(nif, now);
		return;
	}

	for_us = memcmp(tpa, nif->ip, 4) == 0;

	/* 0.0.0.0 is an address probe: answer it, but do not cache it. */
	if (memcmp(spa, zero, 4) != 0) {
		e = find(&nif->arp, spa);
		if (e == NULL && for_us)
			e = victim(&nif->arp, now);
		if (e != NULL) {
			e->used = 1;
			memcpy(e->ip, spa, 4);
			memcpy(e->mac, sha, 6);
			e->updated = now;
			e->refreshing = 0;
			release(nif, spa, sha, now);
		}
	}

	if (!for_us || oper != ARP_REQUEST)
		return;

	memcpy(reply, fixed, sizeof(fixed));
	put16(reply + 6, ARP_REPLY);
	memcpy(reply + 8, nif->mac, 6);
	memcpy(reply + 14, nif->ip, 4);
	memcpy(reply + 18, sha, 6);
	memcpy(reply + 24, spa, 4);
	ls_ether_output(nif, sha, LS_ETH_P_ARP, reply, sizeof(reply));
}
