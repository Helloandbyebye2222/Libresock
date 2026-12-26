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
#include "bytes.h"
#include "siphash.h"

#define MAX_SENDS  3 /* at 0, 1 and 3 seconds */
#define FIRST_WAIT 1000
#define SEND_RETRY 200 /* after a failed send, as during ARP */
#define PORT_BASE  49152
#define PORT_RANGE 16384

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

/*
 * Let go of the TCP connection.  It may live on while it closes, so it
 * must not point at the query slot, which will be reused.
 */
static void detach(struct ls_dns_query *q, ls_time_t now)
{
	struct ls_tcp_conn *c = q->conn;

	if (c == NULL)
		return;
	q->conn = NULL;
	c->ctx = NULL;
	ls_tcp_close(q->dns->nif, c, now);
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
	ls_udp_unbind(nif, q->port); /* does nothing for port 0 */
	detach(q, now);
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

/* A complete reply to q, from either transport. */
static void deliver(struct ls_dns_query *q, enum ls_dns_status status,
		    const struct ls_dns_answer *answer, ls_time_t now)
{
	if (status == LS_DNS_OK)
		cache_store(q->dns, q->name, answer, now);
	finish(q, status, status == LS_DNS_OK ? answer->ip : NULL, now);
}

static void send_tcp_query(struct ls_dns_query *q, ls_time_t now)
{
	unsigned char msg[2 + LS_DNS_MAX_QUERY];
	int len = ls_dns_build_query(msg + 2, LS_DNS_MAX_QUERY, q->id, q->name);

	put16(msg, (unsigned int)len);
	/* The send buffer is empty and holds at least a full segment. */
	ls_tcp_send(q->dns->nif, q->conn, msg, (size_t)len + 2, now);
}

/* Collect the reply, which may arrive in any number of pieces. */
static void read_tcp_reply(struct ls_dns_query *q, ls_time_t now)
{
	struct ls_dns_answer answer;
	enum ls_dns_status status;
	size_t n, want;

	do {
		n = ls_tcp_recv(q->dns->nif, q->conn, q->buf + q->got,
				sizeof(q->buf) - q->got, now);
		q->got += n;
	} while (n > 0 && q->got < sizeof(q->buf));

	if (q->got < 2)
		return;
	want = get16(q->buf);
	if (want > LS_DNS_TCP_MAX) {
		finish(q, LS_DNS_TRUNCATED, NULL, now);
		return;
	}
	if (q->got - 2 < want)
		return;
	status = ls_dns_parse_reply(q->buf + 2, want, q->id, q->name, &answer);
	/* Nothing better will come on this stream. */
	if (status == LS_DNS_BAD)
		status = LS_DNS_SERVER_FAILURE;
	deliver(q, status, &answer, now);
}

static void tcp_event(struct ls_netif *nif, struct ls_tcp_conn *c,
		      enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	struct ls_dns_query *q = ctx;

	if (q == NULL) {
		/* Detached: throw away whatever still arrives. */
		unsigned char junk[256];

		if (event == LS_TCP_DATA)
			while (ls_tcp_recv(nif, c, junk, sizeof(junk), now) > 0)
				;
		return;
	}
	switch (event) {
	case LS_TCP_CONNECTED:
		send_tcp_query(q, now);
		break;
	case LS_TCP_DATA:
		read_tcp_reply(q, now);
		break;
	case LS_TCP_CLOSED:
		q->conn = NULL;
		finish(q, LS_DNS_TRUNCATED, NULL, now);
		break;
	case LS_TCP_PEER_CLOSED: /* before the whole reply */
		finish(q, LS_DNS_TRUNCATED, NULL, now);
		break;
	default:
		break;
	}
}

/* Ask again over TCP.  The lookup keeps its start time. */
static void retry_tcp(struct ls_dns_query *q, ls_time_t now)
{
	struct ls_netif *nif = q->dns->nif;

	ls_udp_unbind(nif, q->port);
	q->tcp = 1;
	q->got = 0;
	q->conn = ls_tcp_connect(nif, q->dns->server, LS_DNS_PORT, tcp_event, q,
				 now);
	if (q->conn == NULL)
		finish(q, LS_DNS_TRUNCATED, NULL, now);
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
		return; /* keep waiting for the real reply */
	if (status == LS_DNS_TRUNCATED)
		retry_tcp(q, now);
	else
		deliver(q, status, &answer, now);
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

int ls_dns_resolve(struct ls_dns *dns, const char *name, ls_dns_handler done,
		   void *ctx, ls_time_t now)
{
	unsigned char msg[LS_DNS_MAX_QUERY];
	struct ls_dns_query *q = NULL;
	struct ls_dns_entry *e;
	size_t len, i;

	if (done == NULL || ls_dns_build_query(msg, sizeof(msg), 0, name) < 0)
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
		q->name[i] = name[i] >= 'A' && name[i] <= 'Z'
				     ? (char)(name[i] - 'A' + 'a')
				     : name[i];
	q->name[len] = '\0';
	q->dns = dns;
	q->ctx = ctx;
	q->sends = 0;
	q->tcp = 0;
	q->conn = NULL;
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
		else if (!q->tcp && q->sends < MAX_SENDS && now >= q->next_send)
			transmit(q, now);
	}
}
