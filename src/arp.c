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

	/* Drop group or empty senders, and claims on our own addresses. */
	if ((sha[0] & 1) || memcmp(sha, zero, 6) == 0 ||
	    memcmp(sha, nif->mac, 6) == 0 || memcmp(spa, nif->ip, 4) == 0)
		return;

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
