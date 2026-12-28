/*
 * libresock - TCP: incoming handshakes, the SYN queue and SYN cookies
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "bytes.h"
#include "siphash.h"
#include "tcp_internal.h"

/* secret_hash() in tcp.c uses 0 to 2. */
#define HASH_COOKIE 3

/*
 * A cookie is our initial sequence number, which the peer's ACK returns.
 * From the top: the parity of the time slot (1 bit), the peer's MSS as an
 * index (3), its window scale or 15 for none (4), SACK permitted (1) and
 * a keyed hash of all this and the connection (23).  Timestamps need no
 * bit: a peer that agreed to them sends one with its ACK.
 */
#define MAC_BITS  23
#define MAC_MASK  0x7fffffUL
#define NO_WSCALE 15

static const unsigned int cookie_mss[8] = { 64,	  536,	1024, 1220,
					    1360, 1440, 1452, 1460 };

static uint32_t cookie(const struct ls_netif *nif, const struct ls_tcp_syn *s,
		       uint32_t slot, uint32_t data)
{
	unsigned char in[25];
	uint32_t mac;

	in[0] = HASH_COOKIE;
	memcpy(in + 1, nif->ip, 4);
	put16(in + 5, s->local_port);
	memcpy(in + 7, s->ip, 4);
	put16(in + 11, s->port);
	put32(in + 13, s->irs);
	put32(in + 17, slot);
	put32(in + 21, data);
	mac = (uint32_t)ls_siphash(nif->tcp_secret, in, sizeof(in));
	return (slot & 1) << 31 | data << MAC_BITS | (mac & MAC_MASK);
}

/*
 * Make our sequence number a cookie, so that the ACK is good even once
 * the handshake is forgotten.  Returns 0 if it cannot be one.
 */
static int make_cookie(struct ls_netif *nif, struct ls_tcp_syn *s,
		       ls_time_t now)
{
	unsigned int i = 7;
	uint32_t data;

	/* An MSS below the table's cannot be written down. */
	if (s->peer_mss < cookie_mss[0])
		return 0;
	while (cookie_mss[i] > s->peer_mss)
		i--;
	data = (uint32_t)i << 5 |
	       (uint32_t)(s->wscale_ok ? s->snd_shift : NO_WSCALE) << 1 |
	       (uint32_t)s->sack_ok;
	s->iss = cookie(nif, s, (uint32_t)(now / LS_TCP_COOKIE_SLOT), data);
	nif->tcp_cookie_until = now + 2 * (ls_time_t)LS_TCP_COOKIE_SLOT;
	return 1;
}

/*
 * Does this ACK return a cookie of ours?  If so, fill in s from it.  Only
 * while cookies have been sent lately, so that at other times there is
 * nothing to guess.
 */
static int check_cookie(const struct ls_netif *nif, struct ls_tcp_syn *s,
			const unsigned char *seg, size_t hlen, ls_time_t now)
{
	uint32_t iss = get32(seg + 8) - 1;
	uint32_t slot = (uint32_t)(now / LS_TCP_COOKIE_SLOT);
	uint32_t data = (iss >> MAC_BITS) & 0xff;
	const unsigned char *o;
	unsigned int shift;

	if (now >= nif->tcp_cookie_until)
		return 0;
	if ((iss >> 31) != (slot & 1))
		slot--; /* from the slot before */
	s->irs = get32(seg + 4) - 1;
	if (cookie(nif, s, slot, data) != iss)
		return 0;
	s->iss = iss;
	s->peer_mss = cookie_mss[data >> 5];
	shift = (data >> 1) & 0x0f;
	s->wscale_ok = shift != NO_WSCALE;
	s->snd_shift = s->wscale_ok ? shift : 0;
	s->sack_ok = data & 1;
	o = ls_tcp_option(seg, hlen, 8);
	s->ts_ok = o != NULL && o[1] == 10 && s->peer_mss > 2 * TS_LEN;
	s->ts_recent = s->ts_ok ? get32(o + 2) : 0;
	s->ts_recent_at = now;
	s->sent = 1;
	return 1;
}

/* Make the connection of a completed handshake, or NULL if none is free. */
static struct ls_tcp_conn *promote(struct ls_netif *nif,
				   const struct ls_tcp_syn *s,
				   const struct ls_tcp_listener *l,
				   int from_queue, ls_time_t now)
{
	struct ls_tcp_conn *c = ls_tcp_new_conn(nif);

	if (c == NULL)
		return NULL;
	memset(c, 0, sizeof(*c));
	c->state = LS_TCP_SYN_RCVD;
	c->serial = ++nif->tcp_serial;
	memcpy(c->ip, s->ip, 4);
	c->port = s->port;
	c->local_port = s->local_port;
	c->rcv_nxt = s->irs + 1;
	c->ack_sent = c->rcv_nxt;
	c->snd_una = s->iss;
	c->snd_nxt = s->iss + 1;
	c->ts_offset = ls_tcp_ts_offset(nif, c->local_port, c->ip, c->port);
	ls_tcp_take_syn(c, s);
	ls_tcp_pmtu_start(nif, c, now);
	c->rto = LS_TCP_INIT_RTO;
	c->syn_tx = (unsigned int)s->sent;
	/* A round trip time, if it is clear which SYN-ACK was answered. */
	if (from_queue && s->sent == 1)
		ls_tcp_rtt_begin(c, c->snd_nxt, s->timer);
	c->handler = l->handler;
	c->ctx = l->ctx;
	return c;
}

static struct ls_tcp_syn *find(struct ls_netif *nif, const unsigned char *ip,
			       unsigned int port, unsigned int local_port)
{
	int i;

	for (i = 0; i < LS_TCP_ALL_SYNS; i++) {
		struct ls_tcp_syn *s = &nif->tcp_syn[i];

		if (s->used && s->port == port && s->local_port == local_port &&
		    memcmp(s->ip, ip, 4) == 0)
			return s;
	}
	return NULL;
}

static void send_queued(struct ls_netif *nif, struct ls_tcp_syn *s,
			ls_time_t now)
{
	s->timer = now;
	s->sent++;
	ls_tcp_send_half_synack(nif, s, now);
}

/* A SYN to a listening port; s is its queue entry, if it has one. */
static void syn_input(struct ls_netif *nif, const struct ls_tcp_syn *key,
		      struct ls_tcp_syn *s, const unsigned char *seg,
		      size_t hlen, ls_time_t now)
{
	struct ls_tcp_syn syn = *key;
	int i, rolling;

	syn.irs = get32(seg + 4);
	if (s != NULL && s->irs == syn.irs) {
		send_queued(nif, s, now); /* our SYN-ACK was lost */
		return;
	}
	/* No room for the connection either: the peer will try again. */
	if (ls_tcp_new_conn(nif) == NULL)
		return;
	ls_tcp_parse_syn(&syn, seg, hlen, now);
	/* The first free place; the rolling queue comes last. */
	for (i = 0; s == NULL && i < LS_TCP_ALL_SYNS; i++)
		if (!nif->tcp_syn[i].used)
			s = &nif->tcp_syn[i];
	rolling = s == NULL || s - nif->tcp_syn >= LS_TCP_SYNS;
	syn.used = 1;
	if (!rolling)
		syn.iss =
			ls_tcp_isn(nif, syn.local_port, syn.ip, syn.port, now);
	else if (!make_cookie(nif, &syn, now))
		return;
	/*
	 * Full: replace one of the rolling queue.  The cookie is a keyed
	 * hash, so a peer cannot tell which.
	 */
	if (s == NULL)
		s = &nif->tcp_syn[LS_TCP_SYNS + syn.iss % LS_TCP_ROLLING_SYNS];
	*s = syn;
	send_queued(nif, s, now);
}

/* The ACK for a queued SYN-ACK. */
static struct ls_tcp_conn *queued_ack(struct ls_netif *nif,
				      struct ls_tcp_syn *s,
				      const struct ls_tcp_listener *l,
				      const unsigned char *seg, size_t hlen,
				      ls_time_t now)
{
	const unsigned char *o;
	struct ls_tcp_conn *c;

	if (get32(seg + 8) != s->iss + 1) {
		ls_tcp_send_rst(nif, s->ip, s->local_port, s->port,
				get32(seg + 8), 0, RST, now);
		return NULL;
	}
	/* Outside the window. */
	if ((uint32_t)(get32(seg + 4) - (s->irs + 1)) >= LS_TCP_WINDOW)
		return NULL;
	if (s->ts_ok) {
		o = ls_tcp_option(seg, hlen, 8);
		if (o == NULL || o[1] != 10 ||
		    SEQ_LT(get32(o + 2), s->ts_recent))
			return NULL;
	}
	/* With the table full the entry stays, for a later try. */
	c = promote(nif, s, l, 1, now);
	if (c != NULL)
		s->used = 0;
	return c;
}

struct ls_tcp_conn *ls_tcp_passive(struct ls_netif *nif,
				   const unsigned char *src,
				   const unsigned char *seg, size_t hlen,
				   size_t dlen, ls_time_t now)
{
	struct ls_tcp_syn key, *s;
	struct ls_tcp_listener *l;
	unsigned int flags = seg[13];
	uint32_t seq = get32(seg + 4);

	memset(&key, 0, sizeof(key));
	memcpy(key.ip, src, 4);
	key.port = get16(seg);
	key.local_port = get16(seg + 2);
	s = find(nif, src, key.port, key.local_port);
	l = ls_tcp_listener(nif, key.local_port);

	if (flags & RST) {
		if (s != NULL && seq == s->irs + 1)
			s->used = 0;
		return NULL;
	}
	if (flags & ACK) {
		if (s != NULL && l != NULL && !(flags & SYN))
			return queued_ack(nif, s, l, seg, hlen, now);
		if (l != NULL && !(flags & SYN) &&
		    check_cookie(nif, &key, seg, hlen, now))
			return promote(nif, &key, l, 0, now);
		/*
		 * A cookie only matches where the peer's data starts.  If
		 * its ACK and first segment were lost, what follows must
		 * not be reset: the first segment will come again.
		 */
		if (l != NULL && !(flags & SYN) &&
		    (dlen > 0 || (flags & FIN)) && now < nif->tcp_cookie_until)
			return NULL;
		ls_tcp_send_rst(nif, src, key.local_port, key.port,
				get32(seg + 8), 0, RST, now);
		return NULL;
	}
	if (l == NULL) {
		seq += (uint32_t)dlen + !!(flags & SYN) + !!(flags & FIN);
		ls_tcp_send_rst(nif, src, key.local_port, key.port, 0, seq,
				RST | ACK, now);
		return NULL;
	}
	if ((flags & SYN) && !(flags & FIN))
		syn_input(nif, &key, s, seg, hlen, now);
	return NULL;
}

void ls_tcp_syn_tick(struct ls_netif *nif, ls_time_t now)
{
	int i;

	for (i = 0; i < LS_TCP_ALL_SYNS; i++) {
		struct ls_tcp_syn *s = &nif->tcp_syn[i];
		ls_time_t wait;

		if (!s->used)
			continue;
		wait = (ls_time_t)LS_TCP_INIT_RTO << s->retries;
		if (wait > LS_TCP_MAX_RTO)
			wait = LS_TCP_MAX_RTO;
		if (now - s->timer < wait)
			continue;
		if (s->retries >= LS_TCP_SYN_RETRIES) {
			s->used = 0;
			continue;
		}
		s->retries++;
		send_queued(nif, s, now);
	}
}

void ls_tcp_syn_unlisten(struct ls_netif *nif, unsigned int port, ls_time_t now)
{
	int i;

	for (i = 0; i < LS_TCP_ALL_SYNS; i++) {
		struct ls_tcp_syn *s = &nif->tcp_syn[i];

		if (!s->used || s->local_port != port)
			continue;
		s->used = 0;
		ls_tcp_send_rst(nif, s->ip, port, s->port, s->iss + 1,
				s->irs + 1, RST | ACK, now);
	}
}
