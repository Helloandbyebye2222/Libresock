/*
 * libresock - DNS stub resolver
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/dns.h"
#include "libresock/ether.h"
#include "libresock/ip.h"
#include "siphash.h"

#define MAX_SENDS   3		/* at 0, 1 and 3 seconds */
#define FIRST_WAIT  1000
#define SEND_RETRY  200		/* after a failed send, as during ARP */
#define PORT_BASE   49152
#define PORT_RANGE  16384

int ls_dns_init(struct ls_dns *dns, struct ls_netif *nif,
		const unsigned char *server, const unsigned char *secret)
{
	if (server[0] == 0 || server[0] == 127 || server[0] >= 224 ||
	    memcmp(server, nif->ip, 4) == 0 ||
	    ls_ip_next_hop(nif, server) == NULL)
		return -1;
	memset(dns, 0, sizeof(*dns));
	dns->nif = nif;
	memcpy(dns->server, server, 4);
	memcpy(dns->secret, secret, sizeof(dns->secret));
	return 0;
}

/* Free the slot before the callback, so that it can start a new lookup. */
static void finish(struct ls_dns_query *q, enum ls_dns_status status,
		   const unsigned char *ip, ls_time_t now)
{
	struct ls_netif *nif = q->dns->nif;
	ls_dns_handler done = q->done;
	void *ctx = q->ctx;
	char name[LS_DNS_MAX_NAME + 1];
	unsigned char addr[4];

	strcpy(name, q->name);
	if (ip != NULL)
		memcpy(addr, ip, 4);
	ls_udp_unbind(nif, q->port);	/* does nothing for port 0 */
	q->done = NULL;
	done(nif, name, status, ip != NULL ? addr : NULL, now, ctx);
}

static struct ls_dns_entry *cache_find(struct ls_dns *dns, const char *name,
				       ls_time_t now)
{
	int i;

	for (i = 0; i < LS_DNS_CACHE; i++)
		if (strcmp(dns->cache[i].name, name) == 0 &&
		    now < dns->cache[i].expires)
			return &dns->cache[i];
	return NULL;
}

/* Reuse the name's slot, else the one closest to expiring (or unused). */
static void cache_store(struct ls_dns *dns, const char *name,
			const struct ls_dns_answer *answer, ls_time_t now)
{
	struct ls_dns_entry *e = &dns->cache[0];
	uint32_t ttl = answer->ttl;
	int i;

	if (ttl == 0)
		return;
	if (ttl > LS_DNS_MAX_TTL)
		ttl = LS_DNS_MAX_TTL;
	for (i = 0; i < LS_DNS_CACHE; i++) {
		if (strcmp(dns->cache[i].name, name) == 0) {
			e = &dns->cache[i];
			break;
		}
		if (dns->cache[i].expires < e->expires)
			e = &dns->cache[i];
	}
	strcpy(e->name, name);
	memcpy(e->ip, answer->ip, 4);
	e->expires = now + (ls_time_t)ttl * 1000;
}

static void reply(struct ls_netif *nif, const struct ls_udp_peer *peer,
		  const unsigned char *data, size_t len, ls_time_t now,
		  void *ctx)
{
	struct ls_dns_query *q = ctx;
	struct ls_dns_answer answer;
	enum ls_dns_status status;

	(void)nif;
	if (peer->port != LS_DNS_PORT ||
	    memcmp(peer->ip, q->dns->server, 4) != 0)
		return;
	status = ls_dns_parse_reply(data, len, q->id, q->name, &answer);
	if (status == LS_DNS_BAD)
		return;		/* keep waiting for the real reply */
	if (status == LS_DNS_OK)
		cache_store(q->dns, q->name, &answer, now);
	finish(q, status, status == LS_DNS_OK ? answer.ip : NULL, now);
}

static void transmit(struct ls_dns_query *q, ls_time_t now)
{
	struct ls_dns *dns = q->dns;
	unsigned char msg[LS_DNS_MAX_QUERY];
	int len = ls_dns_build_query(msg, sizeof(msg), q->id, q->name);

	if (ls_udp_send(dns->nif, dns->server, q->port, LS_DNS_PORT, msg,
			(size_t)len, now) != 0) {
		q->next_send = now + SEND_RETRY;
		return;
	}
	q->next_send = now + ((ls_time_t)FIRST_WAIT << q->sends);
	q->sends++;
}

/* Pick an unpredictable source port and query ID.  Returns 0 or -1. */
static int open_port(struct ls_dns_query *q)
{
	struct ls_dns *dns = q->dns;
	int tries;

	for (tries = 0; tries < 8; tries++) {
		unsigned char in[8];
		uint64_t h;

		memcpy(in, &dns->counter, sizeof(in));
		dns->counter++;
		h = ls_siphash(dns->secret, in, sizeof(in));
		q->id = (unsigned int)(h & 0xffff);
		q->port = PORT_BASE + (unsigned int)((h >> 16) % PORT_RANGE);
		if (ls_udp_bind(dns->nif, q->port, reply, q) == 0)
			return 0;
	}
	return -1;
}

int ls_dns_resolve(struct ls_dns *dns, const char *name,
		   ls_dns_handler done, void *ctx, ls_time_t now)
{
	unsigned char msg[LS_DNS_MAX_QUERY];
	struct ls_dns_query *q = NULL;
	struct ls_dns_entry *e;
	size_t len, i;

	if (done == NULL ||
	    ls_dns_build_query(msg, sizeof(msg), 0, name) < 0)
		return -1;
	for (i = 0; i < LS_DNS_QUERIES && q == NULL; i++)
		if (dns->query[i].done == NULL)
			q = &dns->query[i];
	if (q == NULL)
		return -1;

	len = strlen(name);
	if (name[len - 1] == '.')
		len--;
	for (i = 0; i < len; i++)
		q->name[i] = name[i] >= 'A' && name[i] <= 'Z' ?
			     (char)(name[i] - 'A' + 'a') : name[i];
	q->name[len] = '\0';
	q->dns = dns;
	q->ctx = ctx;
	q->sends = 0;
	q->started = now;

	e = cache_find(dns, q->name, now);
	if (e != NULL) {
		memcpy(q->ip, e->ip, 4);
		q->port = 0;
		q->done = done;
		return 0;
	}
	if (open_port(q) != 0)
		return -1;
	q->done = done;
	transmit(q, now);
	return 0;
}

void ls_dns_tick(struct ls_dns *dns, ls_time_t now)
{
	int i;

	/*
	 * A lookup started by a callback takes the first free slot, never a
	 * later one, so it waits for the next tick.
	 */
	for (i = 0; i < LS_DNS_QUERIES; i++) {
		struct ls_dns_query *q = &dns->query[i];

		if (q->done == NULL)
			continue;
		if (q->port == 0)
			finish(q, LS_DNS_OK, q->ip, now);
		else if (now - q->started >= LS_DNS_TIMEOUT_MS)
			finish(q, LS_DNS_TIMEOUT, NULL, now);
		else if (q->sends < MAX_SENDS && now >= q->next_send)
			transmit(q, now);
	}
}
