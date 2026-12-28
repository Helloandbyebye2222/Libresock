/*
 * libresock - DNS messages (RFC 1035) and a stub resolver
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_DNS_H
#define LIBRESOCK_DNS_H

#include <stddef.h>
#include <stdint.h>

#include "libresock/tcp.h"
#include "libresock/time.h"

#define LS_DNS_PORT	 53
#define LS_DNS_MAX_NAME	 253 /* text form, without a trailing dot */
#define LS_DNS_MAX_QUERY 271 /* header, longest name, type and class */

enum ls_dns_status {
	LS_DNS_OK,
	LS_DNS_BAD,	   /* malformed, or not a reply to this query */
	LS_DNS_NO_NAME,	   /* the name does not exist */
	LS_DNS_NO_ADDRESS, /* the name has no A record */
	LS_DNS_SERVER_FAILURE,
	LS_DNS_TRUNCATED, /* too long for UDP, and TCP did not help */
	LS_DNS_TIMEOUT	  /* the server did not answer */
};

struct ls_dns_answer {
	unsigned char ip[4];
	uint32_t ttl; /* seconds; the lowest along a CNAME chain */
};

/*
 * Build a query for the A record of name into buf.  Returns its length,
 * or -1 if the name is invalid or buf is too small.
 */
int ls_dns_build_query(unsigned char *buf, size_t size, unsigned int id,
		       const char *name);

/*
 * Parse the reply to a query for name sent with this id.  All of answer
 * is written on LS_DNS_OK.  On LS_DNS_NO_NAME and LS_DNS_NO_ADDRESS only
 * ttl is: how long that may be cached (RFC 2308), 0 for not at all.
 */
enum ls_dns_status ls_dns_parse_reply(const unsigned char *msg, size_t len,
				      unsigned int id, const char *name,
				      struct ls_dns_answer *answer);

#define LS_DNS_QUERIES	   4 /* lookups that can be pending at once */
#define LS_DNS_CACHE	   8
#define LS_DNS_SERVERS	   3
#define LS_DNS_MAX_NEG_TTL 10800 /* seconds a failed lookup is cached */
#define LS_DNS_TIMEOUT_MS  7000
#define LS_DNS_MAX_TTL	   86400 /* seconds a cached answer is kept */
#ifndef LS_DNS_TCP_MAX
#define LS_DNS_TCP_MAX 4096 /* longest reply accepted over TCP */
#endif

struct ls_netif;
struct ls_dns;

/*
 * The result of a lookup.  name is in lower case without a trailing dot.
 * ip is NULL unless status is LS_DNS_OK.  Both are only valid during the
 * call, which may start another lookup.
 */
typedef void (*ls_dns_handler)(struct ls_netif *nif, const char *name,
			       enum ls_dns_status status,
			       const unsigned char *ip, ls_time_t now,
			       void *ctx);

struct ls_dns_query {
	struct ls_dns *dns;
	ls_dns_handler done; /* NULL means the slot is free */
	void *ctx;
	char name[LS_DNS_MAX_NAME + 1];
	unsigned int port; /* 0: answered from the cache */
	unsigned int id;
	int sends;
	ls_time_t started, next_send;
	unsigned char ip[4];	   /* the cached answer */
	enum ls_dns_status cached; /* and its status */
	/* Servers, by number. */
	int next;	     /* the one to ask next */
	int last;	     /* the one asked last */
	unsigned int asked;  /* bits: replies are accepted from these */
	unsigned int failed; /* bits: these answered with a failure */
	int tcp_server;
	/* Retrying over TCP, after a truncated UDP reply. */
	int tcp;
	struct ls_tcp_conn *conn;	       /* NULL once it is gone */
	size_t got;			       /* bytes in buf */
	unsigned char buf[LS_DNS_TCP_MAX + 2]; /* length, then reply */
};

struct ls_dns_entry {
	char name[LS_DNS_MAX_NAME + 1]; /* empty means unused */
	unsigned char ip[4];
	enum ls_dns_status status; /* OK, NO_NAME or NO_ADDRESS */
	ls_time_t expires;
};

struct ls_dns {
	struct ls_netif *nif;
	unsigned char server[LS_DNS_SERVERS][4];
	int servers;
	unsigned char secret[16];
	uint64_t counter;
	struct ls_dns_query query[LS_DNS_QUERIES];
	struct ls_dns_entry cache[LS_DNS_CACHE];
};

/*
 * Use the DNS server at server, reached through nif.  secret is 16 random
 * bytes.  Set up the route first, and call ls_tcp_set_secret, without
 * which truncated replies cannot be fetched over TCP.  dns must stay alive as long as nif is
 * in use.  Returns 0, or -1 if the server cannot be reached.
 */
int ls_dns_init(struct ls_dns *dns, struct ls_netif *nif,
		const unsigned char *server, const unsigned char *secret);

/*
 * Add a server.  A query goes to the next one when a server does not
 * answer or reports a failure.  Returns 0 (also if it is there already),
 * or -1 if it cannot be reached or there are LS_DNS_SERVERS.
 */
int ls_dns_add_server(struct ls_dns *dns, const unsigned char *server);

/*
 * Forget every pending lookup that was started with this handler and ctx:
 * the handler is not called for them.  Returns how many there were.
 */
int ls_dns_cancel(struct ls_dns *dns, ls_dns_handler done, const void *ctx);

/*
 * Look up the address of name.  Returns 0, and done is then called once,
 * from ls_dns_tick or while input is handled, never from here.  Returns
 * -1 if the name is invalid or no query slot or port is free.
 */
int ls_dns_resolve(struct ls_dns *dns, const char *name, ls_dns_handler done,
		   void *ctx, ls_time_t now);

/* Send and retry queries and deliver results.  Call every 100 ms or so. */
void ls_dns_tick(struct ls_dns *dns, ls_time_t now);

#endif
