/*
 * libresock - TCP (RFC 9293): connections, API and timers
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "bytes.h"
#include "siphash.h"
#include "tcp_internal.h"

/* Report CLOSED, once.  The handler is only set after ACCEPT is due. */
static void report_closed(struct ls_netif *nif, struct ls_tcp_conn *c,
			  ls_time_t now)
{
	ls_tcp_handler handler = c->handler;

	c->handler = NULL;
	if (handler != NULL)
		handler(nif, c, LS_TCP_CLOSED, now, c->ctx);
}

void ls_tcp_destroy(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	report_closed(nif, c, now);
	c->state = LS_TCP_FREE;
}

void ls_tcp_enter_time_wait(struct ls_netif *nif, struct ls_tcp_conn *c,
			    ls_time_t now)
{
	c->state = LS_TCP_TIME_WAIT;
	c->timer = now;
	report_closed(nif, c, now);
}

struct ls_tcp_listener *ls_tcp_listener(struct ls_netif *nif, unsigned int port)
{
	int i;

	for (i = 0; i < LS_TCP_LISTENERS; i++)
		if (nif->tcp_listen[i].port == port)
			return &nif->tcp_listen[i];
	return NULL;
}

void ls_tcp_set_secret(struct ls_netif *nif, const unsigned char *secret)
{
	memcpy(nif->tcp_secret, secret, LS_TCP_SECRET_LEN);
	nif->tcp_has_secret = 1;
}

/* What a hash is for, so that one use reveals nothing about another. */
#define HASH_ISN  0
#define HASH_PORT 1
#define HASH_TS	  2

static uint64_t secret_hash(const struct ls_netif *nif, unsigned int use,
			    unsigned int lport, const unsigned char *ip,
			    unsigned int rport)
{
	/* use, local address and port, remote address and port */
	unsigned char in[13];

	in[0] = (unsigned char)use;
	memcpy(in + 1, nif->ip, 4);
	put16(in + 5, lport);
	memcpy(in + 7, ip, 4);
	put16(in + 11, rport);
	return ls_siphash(nif->tcp_secret, in, sizeof(in));
}

/* RFC 6528: a 4 microsecond clock plus a keyed hash of the connection. */
uint32_t ls_tcp_isn(const struct ls_netif *nif, unsigned int lport,
		    const unsigned char *ip, unsigned int rport, ls_time_t now)
{
	uint32_t clock = (uint32_t)(now * 250);

	return clock + (uint32_t)secret_hash(nif, HASH_ISN, lport, ip, rport);
}

int ls_tcp_listen(struct ls_netif *nif, unsigned int port,
		  ls_tcp_handler handler, void *ctx)
{
	struct ls_tcp_listener *l;

	if (!nif->tcp_has_secret || port == 0 || port > 0xffff ||
	    handler == NULL || ls_tcp_listener(nif, port))
		return -1;
	l = ls_tcp_listener(nif, 0);
	if (l == NULL)
		return -1;
	l->port = port;
	l->handler = handler;
	l->ctx = ctx;
	return 0;
}

/* RFC 9293 section 3.10.5: which states owe the peer a reset. */
static void reset_peer(struct ls_netif *nif, const struct ls_tcp_conn *c,
		       ls_time_t now)
{
	if (c->state == LS_TCP_SYN_RCVD || c->state == LS_TCP_ESTABLISHED ||
	    c->state == LS_TCP_FIN_WAIT_1 || c->state == LS_TCP_FIN_WAIT_2 ||
	    c->state == LS_TCP_CLOSE_WAIT)
		ls_tcp_send_rst(nif, c->ip, c->local_port, c->port, c->snd_nxt,
				c->rcv_nxt, RST | ACK, now);
}

void ls_tcp_abort(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	/* No handler outside TIME-WAIT: CLOSED is being reported now. */
	if (c->state == LS_TCP_FREE ||
	    (c->handler == NULL && c->state != LS_TCP_TIME_WAIT))
		return;
	reset_peer(nif, c, now);
	c->error = LS_TCP_OK;
	ls_tcp_destroy(nif, c, now);
}

int ls_tcp_unlisten(struct ls_netif *nif, unsigned int port, ls_time_t now)
{
	struct ls_tcp_listener *l;

	l = port != 0 ? ls_tcp_listener(nif, port) : NULL;
	if (l == NULL)
		return -1;
	l->port = 0;
	ls_tcp_syn_unlisten(nif, port, now);
	return 0;
}

void ls_tcp_ring_put(unsigned char *ring, size_t size, size_t head, size_t off,
		     const unsigned char *src, size_t n)
{
	size_t at = (head + off) % size;
	size_t first = n < size - at ? n : size - at;

	memcpy(ring + at, src, first);
	memcpy(ring, src + first, n - first);
}

void ls_tcp_ring_get(const unsigned char *ring, size_t size, size_t head,
		     size_t off, unsigned char *dst, size_t n)
{
	size_t at = (head + off) % size;
	size_t first = n < size - at ? n : size - at;

	memcpy(dst, ring + at, first);
	memcpy(dst + first, ring, n - first);
}

void ls_tcp_close(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	/* Also after a simultaneous open, before it completes. */
	if (c->state == LS_TCP_SYN_SENT ||
	    (c->state == LS_TCP_SYN_RCVD && c->active)) {
		ls_tcp_destroy(nif, c, now);
		return;
	}
	if (c->state == LS_TCP_ESTABLISHED)
		c->state = LS_TCP_FIN_WAIT_1;
	else if (c->state == LS_TCP_CLOSE_WAIT)
		c->state = LS_TCP_LAST_ACK;
	else
		return;
	c->ooo_count = 0; /* nobody will read it */
	c->fin_pending = 1;
	ls_tcp_output(nif, c, now);
}

void ls_tcp_set_nodelay(struct ls_netif *nif, struct ls_tcp_conn *c,
			int nodelay, ls_time_t now)
{
	if (c->state == LS_TCP_FREE)
		return;
	c->nodelay = nodelay != 0;
	if (c->nodelay)
		ls_tcp_output(nif, c, now);
}

void ls_tcp_set_keepalive(struct ls_tcp_conn *c, ls_time_t idle, ls_time_t now)
{
	if (c->state == LS_TCP_FREE)
		return;
	c->ka_idle = idle;
	c->ka_timer = now;
	c->ka_probes = 0;
}

size_t ls_tcp_send_space(const struct ls_tcp_conn *c)
{
	if (c->state != LS_TCP_ESTABLISHED && c->state != LS_TCP_CLOSE_WAIT)
		return 0;
	return LS_TCP_SNDBUF - c->snd_len;
}

size_t ls_tcp_send(struct ls_netif *nif, struct ls_tcp_conn *c,
		   const unsigned char *data, size_t len, ls_time_t now)
{
	size_t space = ls_tcp_send_space(c);

	if (len > space)
		len = space;
	if (len == 0)
		return 0;
	if (c->snd_len == 0 && c->snd_una == c->snd_nxt) {
		c->timer = now; /* for a window probe */
		c->retries = 0;
	}
	ls_tcp_ring_put(c->sndbuf, LS_TCP_SNDBUF, c->snd_head, c->snd_len, data,
			len);
	c->snd_len += len;
	ls_tcp_output(nif, c, now);
	return len;
}

size_t ls_tcp_recv(struct ls_netif *nif, struct ls_tcp_conn *c,
		   unsigned char *buf, size_t len, ls_time_t now)
{
	size_t before = LS_TCP_WINDOW - c->rcv_len;

	if (c->state == LS_TCP_FREE)
		return 0;
	if (len > c->rcv_len)
		len = c->rcv_len;
	if (len == 0)
		return 0;
	ls_tcp_ring_get(c->rcvbuf, LS_TCP_WINDOW, c->rcv_head, 0, buf, len);
	c->rcv_head = (c->rcv_head + len) % LS_TCP_WINDOW;
	c->rcv_len -= len;
	/* Tell the peer when a nearly shut window opens again. */
	if (before < LS_TCP_MSS && before + len >= LS_TCP_MSS &&
	    c->state != LS_TCP_CLOSE_WAIT)
		ls_tcp_send_ack(nif, c, now);
	return len;
}

/* A free slot, else the oldest TIME-WAIT one, else NULL. */
struct ls_tcp_conn *ls_tcp_new_conn(struct ls_netif *nif)
{
	struct ls_tcp_conn *old = NULL;
	int i;

	for (i = 0; i < LS_TCP_CONNS; i++) {
		struct ls_tcp_conn *c = &nif->tcp[i];

		if (c->state == LS_TCP_FREE)
			return c;
		if (c->state == LS_TCP_TIME_WAIT &&
		    (old == NULL || c->timer < old->timer))
			old = c;
	}
	return old;
}

static int port_in_use(struct ls_netif *nif, unsigned int port)
{
	int i;

	if (ls_tcp_listener(nif, port))
		return 1;
	for (i = 0; i < LS_TCP_CONNS; i++)
		if (nif->tcp[i].state != LS_TCP_FREE &&
		    nif->tcp[i].local_port == port)
			return 1;
	return 0;
}

/* Go round the ephemeral range, starting at a secret point. */
static unsigned int ephemeral_port(struct ls_netif *nif)
{
	unsigned int range = 0x10000 - LS_TCP_EPHEMERAL;

	if (nif->tcp_port == 0) {
		static const unsigned char any[4] = { 0, 0, 0, 0 };
		uint64_t h = secret_hash(nif, HASH_PORT, 0, any, 0);

		nif->tcp_port = LS_TCP_EPHEMERAL + (unsigned int)(h % range);
	}
	do {
		if (++nif->tcp_port > 0xffff)
			nif->tcp_port = LS_TCP_EPHEMERAL;
	} while (port_in_use(nif, nif->tcp_port));
	return nif->tcp_port;
}

uint32_t ls_tcp_ts_offset(const struct ls_netif *nif, unsigned int lport,
			  const unsigned char *ip, unsigned int rport)
{
	return (uint32_t)secret_hash(nif, HASH_TS, lport, ip, rport);
}

struct ls_tcp_conn *ls_tcp_connect(struct ls_netif *nif,
				   const unsigned char *ip, unsigned int port,
				   ls_tcp_handler handler, void *ctx,
				   ls_time_t now)
{
	struct ls_tcp_conn *c;
	unsigned int lport;

	if (!nif->tcp_has_secret || port == 0 || port > 0xffff ||
	    handler == NULL || ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 ||
	    ip_unset(nif->ip) || memcmp(ip, nif->ip, 4) == 0)
		return NULL;
	c = ls_tcp_new_conn(nif);
	if (c == NULL)
		return NULL;
	/* Chosen first, so a reused TIME-WAIT slot keeps its port busy. */
	lport = ephemeral_port(nif);

	memset(c, 0, sizeof(*c));
	c->state = LS_TCP_SYN_SENT;
	c->serial = ++nif->tcp_serial;
	c->active = 1;
	memcpy(c->ip, ip, 4);
	c->port = port;
	c->local_port = lport;
	c->snd_una = ls_tcp_isn(nif, lport, ip, port, now);
	c->snd_nxt = c->snd_una + 1;
	c->mss = DEFAULT_MSS;
	c->ts_offset = ls_tcp_ts_offset(nif, lport, ip, port);
	c->rto = LS_TCP_INIT_RTO;
	c->handler = handler;
	c->ctx = ctx;
	ls_tcp_rtt_begin(c, c->snd_nxt, now);
	ls_tcp_send_syn(nif, c, now);
	return c;
}

void ls_tcp_reset_all(struct ls_netif *nif, ls_time_t now)
{
	int i;

	for (i = 0; i < LS_TCP_CONNS; i++)
		reset_peer(nif, &nif->tcp[i], now);
}

void ls_tcp_abort_all(struct ls_netif *nif, ls_time_t now)
{
	int i;

	memset(nif->tcp_syn, 0, sizeof(nif->tcp_syn));
	nif->tcp_cookie_until = 0;
	for (i = 0; i < LS_TCP_CONNS; i++) {
		struct ls_tcp_conn *c = &nif->tcp[i];

		if (c->state == LS_TCP_FREE)
			continue;
		c->error = LS_TCP_ADDR_LOST;
		ls_tcp_destroy(nif, c, now);
	}
}

/*
 * Probe a silent peer, or give up on it.  Only with nothing to send:
 * otherwise the retransmission timer finds out.
 */
static void keepalive(struct ls_netif *nif, struct ls_tcp_conn *c,
		      ls_time_t now)
{
	ls_time_t wait = c->ka_probes ? LS_TCP_KA_INTERVAL : c->ka_idle;

	if (c->ka_idle == 0 || c->snd_una != c->snd_nxt || c->snd_len != 0 ||
	    (c->state != LS_TCP_ESTABLISHED && c->state != LS_TCP_CLOSE_WAIT) ||
	    now - c->ka_timer < wait)
		return;
	if (c->ka_probes >= LS_TCP_KA_PROBES) {
		reset_peer(nif, c, now);
		c->error = LS_TCP_TIMED_OUT;
		ls_tcp_destroy(nif, c, now);
		return;
	}
	c->ka_probes++;
	c->ka_timer = now;
	ls_tcp_send_probe(nif, c, now);
}

void ls_tcp_tick(struct ls_netif *nif, ls_time_t now)
{
	int i;

	ls_tcp_syn_tick(nif, now);
	for (i = 0; i < LS_TCP_CONNS; i++) {
		struct ls_tcp_conn *c = &nif->tcp[i];

		if (c->state == LS_TCP_FREE)
			continue;
		if (c->ack_pending && now >= c->ack_due)
			ls_tcp_send_ack(nif, c, now);
		keepalive(nif, c, now);
		if (c->state == LS_TCP_FREE)
			continue; /* the handler may have reused it */
		if (c->state == LS_TCP_TIME_WAIT ||
		    c->state == LS_TCP_FIN_WAIT_2) {
			if (now - c->timer >= LS_TCP_LINGER)
				ls_tcp_destroy(nif, c, now);
			continue;
		}
		if (c->snd_una == c->snd_nxt && c->snd_len == 0)
			continue;
		if (now - c->timer < c->rto)
			continue;
		if (c->retries >= LS_TCP_RETRIES) {
			c->error = c->soft_error ? LS_TCP_UNREACHABLE
						 : LS_TCP_TIMED_OUT;
			ls_tcp_destroy(nif, c, now);
			continue;
		}
		if (c->probe_size != 0 && c->snd_una == c->probe_seq &&
		    c->snd_wnd != 0) {
			ls_tcp_probe_lost(nif, c, now);
			continue;
		}
		ls_tcp_probe_cancel(c, now);
		c->retries++;
		c->rto = c->rto * 2 < LS_TCP_MAX_RTO ? c->rto * 2
						     : LS_TCP_MAX_RTO;
		/* First, so that the window below uses the new size. */
		ls_tcp_bh_timeout(c);
		/* An unanswered window probe is not a sign of congestion. */
		if (c->state != LS_TCP_SYN_SENT &&
		    c->state != LS_TCP_SYN_RCVD && c->snd_wnd != 0 &&
		    c->snd_una != c->snd_nxt)
			ls_tcp_cc_timeout(c);
		ls_tcp_retransmit(nif, c, now);
	}
}

/*
 * RFC 1191.  Anyone can forge ICMP, so the quoted segment must be one of
 * ours that is still unacknowledged (RFC 5927).
 */
void ls_tcp_frag_needed(struct ls_netif *nif, const unsigned char *quote,
			size_t len, unsigned int mtu, ls_time_t now)
{
	const unsigned char *t;
	unsigned int lport, rport, mss;
	size_t hlen;
	uint32_t seq;
	int i;

	/* Its IPv4 header and at least 8 bytes of TCP (RFC 792). */
	if (len < LS_IP_HDR_LEN || (quote[0] >> 4) != 4)
		return;
	hlen = (size_t)(quote[0] & 0x0f) * 4;
	if (hlen < LS_IP_HDR_LEN || len < hlen + 8 || quote[9] != LS_IP_P_TCP ||
	    memcmp(quote + 12, nif->ip, 4) != 0)
		return;
	t = quote + hlen;
	lport = get16(t);
	rport = get16(t + 2);
	seq = get32(t + 4);

	mss = mtu > LS_IP_HDR_LEN + LS_TCP_HDR_LEN + MIN_PMTU_MSS
		      ? mtu - LS_IP_HDR_LEN - LS_TCP_HDR_LEN
		      : MIN_PMTU_MSS;

	for (i = 0; i < LS_TCP_CONNS; i++) {
		struct ls_tcp_conn *c = &nif->tcp[i];

		if (c->state == LS_TCP_FREE || c->state == LS_TCP_TIME_WAIT ||
		    c->state == LS_TCP_SYN_SENT ||
		    c->state == LS_TCP_SYN_RCVD || c->local_port != lport ||
		    c->port != rport || memcmp(c->ip, quote + 16, 4) != 0)
			continue;
		if (SEQ_LT(seq, c->snd_una) || !SEQ_LT(seq, c->snd_nxt))
			return;
		/*
		 * About the probe: note what the router says.  It is
		 * resent once the data before it has arrived.
		 */
		if (c->probe_size != 0 && !SEQ_LT(seq, c->probe_seq) &&
		    SEQ_LT(seq,
			   c->probe_seq + c->probe_size - ls_tcp_overhead(c)) &&
		    (mtu == 0 || (mss >= c->mss && mss < c->probe_size))) {
			if (mtu != 0) {
				c->probe_bad = mss + 1;
				c->probe_hint = mss > c->mss ? mss : 0;
			}
			if (c->snd_una == c->probe_seq)
				ls_tcp_probe_lost(nif, c, now);
			return;
		}
		/* Only ever down.  Repeats of the message end here. */
		if (mss >= c->mss)
			return;
		c->mss = mss;
		ls_tcp_probe_reset(nif, c, now);
		ls_tcp_pmtu_lower(nif, c->ip, mss, now);
		if (c->snd_nxt - c->snd_una == (c->fin_sent ? 1u : 0u))
			return; /* only a FIN is outstanding */
		/*
		 * Everything in flight was too big.  Recover as after a
		 * timeout, one segment per partial ACK, but this is not
		 * congestion: keep the window.
		 */
		if (c->recovery == LS_TCP_REC_FAST)
			c->cwnd = c->ssthresh; /* undo the inflation */
		c->recovery = LS_TCP_REC_TIMEOUT;
		c->recover = c->snd_nxt;
		c->dupacks = 0;
		c->limited = 0;
		ls_tcp_retransmit(nif, c, now);
		return;
	}
}

/*
 * RFC 5927: as above, the quoted segment must be unacknowledged, and an
 * open connection is never closed on the word of ICMP.
 */
void ls_tcp_unreachable(struct ls_netif *nif, const unsigned char *dst,
			const unsigned char *seg, int refused,
			enum ls_tcp_error error, ls_time_t now)
{
	unsigned int lport = get16(seg), rport = get16(seg + 2);
	uint32_t seq = get32(seg + 4);
	int i;

	for (i = 0; i < LS_TCP_CONNS; i++) {
		struct ls_tcp_conn *c = &nif->tcp[i];

		if (c->state == LS_TCP_FREE || c->state == LS_TCP_TIME_WAIT ||
		    c->local_port != lport || c->port != rport ||
		    memcmp(c->ip, dst, 4) != 0)
			continue;
		if (SEQ_LT(seq, c->snd_una) || !SEQ_LT(seq, c->snd_nxt))
			return;
		if (refused && (c->state == LS_TCP_SYN_SENT ||
				(c->state == LS_TCP_SYN_RCVD && c->active))) {
			c->error = error;
			ls_tcp_destroy(nif, c, now);
		} else {
			c->soft_error = 1;
		}
		return;
	}
}
