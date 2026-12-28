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

static int reachable(struct ls_netif *nif, const unsigned char *server)
{
	return server[0] != 0 && server[0] != 127 && server[0] < 224 &&
	       memcmp(server, nif->ip, 4) != 0 &&
	       ls_ip_next_hop(nif, server) != NULL;
}

int ls_dns_init(struct ls_dns *dns, struct ls_netif *nif,
		const unsigned char *server, const unsigned char *secret)
{
	if (!reachable(nif, server))
		return -1;
	memset(dns, 0, sizeof(*dns));
	dns->nif = nif;
	memcpy(dns->server[0], server, 4);
	dns->servers = 1;
	memcpy(dns->secret, secret, sizeof(dns->secret));
	return 0;
}

int ls_dns_add_server(struct ls_dns *dns, const unsigned char *server)
{
	int i;

	for (i = 0; i < dns->servers; i++)
		if (memcmp(dns->server[i], server, 4) == 0)
			return 0;
	if (dns->servers == LS_DNS_SERVERS || !reachable(dns->nif, server))
		return -1;
	memcpy(dns->server[dns->servers++], server, 4);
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

/* Give up the port and the connection, and free the slot. */
static void release(struct ls_dns_query *q, ls_time_t now)
{
	/* Over TCP the port is gone already, and may be another's now. */
	if (!q->tcp)
		ls_udp_unbind(q->dns->nif, q->port); /* nothing for 0 */
	detach(q, now);
	q->done = NULL;
}

int ls_dns_cancel(struct ls_dns *dns, ls_dns_handler done, const void *ctx)
{
	int i, n = 0;

	for (i = 0; i < LS_DNS_QUERIES; i++) {
		struct ls_dns_query *q = &dns->query[i];

		if (q->done == NULL || q->done != done || q->ctx != ctx)
			continue;
		/* No time is needed to close: use the start. */
		release(q, q->started);
		n++;
	}
	return n;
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
	release(q, now);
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
			enum ls_dns_status status,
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
	e->status = status;
	if (status == LS_DNS_OK)
		memcpy(e->ip, answer->ip, 4);
	e->expires = now + (ls_time_t)ttl * 1000;
}

/* A complete reply to q, from either transport. */
static void deliver(struct ls_dns_query *q, enum ls_dns_status status,
		    const struct ls_dns_answer *answer, ls_time_t now)
{
	if (status == LS_DNS_OK || status == LS_DNS_NO_NAME ||
	    status == LS_DNS_NO_ADDRESS)
		cache_store(q->dns, q->name, status, answer, now);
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
	q->conn = ls_tcp_connect(nif, q->dns->server[q->tcp_server],
				 LS_DNS_PORT, tcp_event, q, now);
	if (q->conn == NULL)
		finish(q, LS_DNS_TRUNCATED, NULL, now);
}

static void transmit(struct ls_dns_query *q, ls_time_t now)
{
	struct ls_dns *dns = q->dns;
	unsigned char msg[LS_DNS_MAX_QUERY];
	int len = ls_dns_build_query(msg, sizeof(msg), q->id, q->name);
	int at = q->next, i;

	/* Skip servers that have failed; one has not, or we are done. */
	for (i = 0; i < dns->servers && (q->failed & (1u << at)); i++)
		at = (at + 1) % dns->servers;
	q->next = (at + 1) % dns->servers;
	if (ls_udp_send(dns->nif, dns->server[at], q->port, LS_DNS_PORT, msg,
			(size_t)len, now) != 0) {
		q->next_send = now + SEND_RETRY;
		return;
	}
	q->last = at;
	q->asked |= 1u << at;
	q->next_send = now + ((ls_time_t)FIRST_WAIT << q->sends);
	q->sends++;
}

/*
 * Server number at could not answer.  Returns 1 if there is another to
 * wait for or to ask, which is done now if it was the last one asked.
 */
static int try_another(struct ls_dns_query *q, int at, ls_time_t now)
{
	q->failed |= 1u << at;
	if (q->failed == (1u << q->dns->servers) - 1)
		return 0;
	if (at == q->last && q->sends < MAX_SENDS)
		transmit(q, now);
	/* Out of sends, with nobody left who might still answer. */
	return q->sends < MAX_SENDS || (q->asked & ~q->failed) != 0;
}

static void reply(struct ls_netif *nif, const struct ls_udp_peer *peer,
		  const unsigned char *data, size_t len, ls_time_t now,
		  void *ctx)
{
	struct ls_dns_query *q = ctx;
	struct ls_dns_answer answer;
	enum ls_dns_status status;
	int at;

	(void)nif;
	if (peer->port != LS_DNS_PORT)
		return;
	for (at = 0; at < q->dns->servers; at++)
		if ((q->asked & (1u << at)) &&
		    memcmp(peer->ip, q->dns->server[at], 4) == 0)
			break;
	if (at == q->dns->servers)
		return;
	status = ls_dns_parse_reply(data, len, q->id, q->name, &answer);
	if (status == LS_DNS_BAD)
		return; /* keep waiting for the real reply */
	if (status == LS_DNS_TRUNCATED) {
		q->tcp_server = at;
		retry_tcp(q, now);
	} else if (status != LS_DNS_SERVER_FAILURE ||
		   !try_another(q, at, now)) {
		deliver(q, status, &answer, now);
	}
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
	q->next = q->last = q->tcp_server = 0;
	q->asked = q->failed = 0;
	q->started = now;

	e = cache_find(dns, q->name, now);
	if (e != NULL) {
		memcpy(q->ip, e->ip, 4);
		q->cached = e->status;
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
			finish(q, q->cached,
			       q->cached == LS_DNS_OK ? q->ip : NULL, now);
		else if (now - q->started >= LS_DNS_TIMEOUT_MS)
			finish(q, LS_DNS_TIMEOUT, NULL, now);
		else if (!q->tcp && q->sends < MAX_SENDS && now >= q->next_send)
			transmit(q, now);
	}
}
