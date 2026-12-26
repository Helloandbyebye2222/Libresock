/*
 * libresock - TCP (RFC 9293)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/ip.h"
#include "libresock/tcp.h"

#define FIN 0x01
#define SYN 0x02
#define RST 0x04
#define PSH 0x08
#define ACK 0x10

#define SEQ_LT(a, b)  ((int32_t)((a) - (b)) < 0)
#define SEQ_GT(a, b)  SEQ_LT(b, a)

#define PSEUDO_LEN 12
#define MAX_SEG    (LS_ETH_MTU - LS_IP_HDR_LEN)

static uint32_t get32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void put32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);
	p[3] = (unsigned char)v;
}

static unsigned int tcp_checksum(const unsigned char *src,
				 const unsigned char *dst,
				 const unsigned char *seg, size_t len)
{
	unsigned char buf[PSEUDO_LEN + MAX_SEG];

	memcpy(buf, src, 4);
	memcpy(buf + 4, dst, 4);
	buf[8] = 0;
	buf[9] = LS_IP_P_TCP;
	buf[10] = (unsigned char)(len >> 8);
	buf[11] = (unsigned char)(len & 0xff);
	memcpy(buf + PSEUDO_LEN, seg, len);
	return ls_checksum(buf, PSEUDO_LEN + len);
}

/* Send one segment.  A SYN carries our MSS option. */
static int emit_data(struct ls_netif *nif, const unsigned char *dst,
		      unsigned int sport, unsigned int dport,
		      uint32_t seq, uint32_t ack, unsigned int flags,
		      size_t window, const unsigned char *data, size_t dlen,
		      ls_time_t now)
{
	unsigned char seg[LS_TCP_HDR_LEN + LS_TCP_MSS];
	size_t len = LS_TCP_HDR_LEN;
	unsigned int sum;

	memset(seg, 0, LS_TCP_HDR_LEN + 4);
	seg[0] = (unsigned char)(sport >> 8);
	seg[1] = (unsigned char)(sport & 0xff);
	seg[2] = (unsigned char)(dport >> 8);
	seg[3] = (unsigned char)(dport & 0xff);
	put32(seg + 4, seq);
	put32(seg + 8, ack);
	seg[13] = (unsigned char)flags;
	seg[14] = (unsigned char)(window >> 8);
	seg[15] = (unsigned char)(window & 0xff);
	if (flags & SYN) {
		seg[20] = 2;		/* MSS option, 4 bytes */
		seg[21] = 4;
		seg[22] = LS_TCP_MSS >> 8;
		seg[23] = LS_TCP_MSS & 0xff;
		len += 4;
	}
	seg[12] = (unsigned char)((len / 4) << 4);
	if (dlen) {
		memcpy(seg + len, data, dlen);
		len += dlen;
	}
	sum = tcp_checksum(nif->ip, dst, seg, len);
	seg[16] = (unsigned char)(sum >> 8);
	seg[17] = (unsigned char)(sum & 0xff);
	return ls_ip_output(nif, dst, LS_IP_P_TCP, seg, len, now);
}

static void send_rst(struct ls_netif *nif, const unsigned char *dst,
		     unsigned int sport, unsigned int dport,
		     uint32_t seq, uint32_t ack, unsigned int flags,
		     ls_time_t now)
{
	emit_data(nif, dst, sport, dport, seq, ack, flags, 0, NULL, 0, now);
}

static void segment(struct ls_netif *nif, const struct ls_tcp_conn *c,
		    uint32_t seq, unsigned int flags,
		    const unsigned char *data, size_t dlen, ls_time_t now)
{
	emit_data(nif, c->ip, c->local_port, c->port, seq, c->rcv_nxt, flags,
		  LS_TCP_WINDOW - c->rcv_len, data, dlen, now);
}

static void send_ack(struct ls_netif *nif, const struct ls_tcp_conn *c,
		     ls_time_t now)
{
	segment(nif, c, c->snd_nxt, ACK, NULL, 0, now);
}

static void send_synack(struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now)
{
	c->timer = now;
	segment(nif, c, c->snd_una, SYN | ACK, NULL, 0, now);
}

static void send_syn(struct ls_netif *nif, struct ls_tcp_conn *c,
		     ls_time_t now)
{
	c->timer = now;
	/*
	 * If the peer's MAC address is still unknown, only an ARP request
	 * went out: try again soon, and time the SYN that does leave.
	 */
	if (emit_data(nif, c->ip, c->local_port, c->port, c->snd_una, 0, SYN,
		      LS_TCP_WINDOW, NULL, 0, now) != 0) {
		c->rto = LS_TCP_MIN_RTO;
		c->rtt_timing = 0;
	}
}

/* Data bytes sent but not yet acknowledged. */
static size_t in_flight(const struct ls_tcp_conn *c)
{
	return (size_t)(c->snd_nxt - c->snd_una) - (c->fin_sent ? 1 : 0);
}

/* Time one segment at a time, from its first transmission only. */
static void rtt_begin(struct ls_tcp_conn *c, uint32_t end, ls_time_t now)
{
	if (c->rtt_timing)
		return;
	c->rtt_timing = 1;
	c->rtt_seq = end;
	c->rtt_start = now;
}

/* snd_una advanced: finish a measurement and update the timeout. */
static void rtt_end(struct ls_tcp_conn *c, ls_time_t now)
{
	unsigned int r, delta, rto;

	if (!c->rtt_timing || SEQ_LT(c->snd_una, c->rtt_seq))
		return;
	c->rtt_timing = 0;
	/* At least 1 ms, so that srtt == 0 can mean "no sample". */
	r = now > c->rtt_start ? (unsigned int)(now - c->rtt_start) : 1;
	if (c->srtt == 0) {
		c->srtt = r;
		c->rttvar = r / 2;
	} else {
		delta = c->srtt > r ? c->srtt - r : r - c->srtt;
		c->rttvar = (3 * c->rttvar + delta) / 4;
		c->srtt = (7 * c->srtt + r) / 8;
	}
	rto = c->srtt + (c->rttvar ? 4 * c->rttvar : 1);
	if (rto < LS_TCP_MIN_RTO)
		rto = LS_TCP_MIN_RTO;
	if (rto > LS_TCP_MAX_RTO)
		rto = LS_TCP_MAX_RTO;
	c->rto = rto;
}

/* Send as much new data, and then the FIN, as the peer allows. */
static void output(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	size_t off, n;
	int idle;

	if (c->state == LS_TCP_SYN_SENT || c->state == LS_TCP_SYN_RCVD ||
	    c->fin_sent)
		return;
	idle = c->snd_una == c->snd_nxt;
	for (;;) {
		off = in_flight(c);
		if (off >= c->snd_len || off >= c->snd_wnd)
			break;
		n = c->snd_len - off;
		if (n > c->snd_wnd - off)
			n = c->snd_wnd - off;
		if (n > c->mss)
			n = c->mss;
		segment(nif, c, c->snd_nxt, ACK | PSH, c->sndbuf + off, n, now);
		c->snd_nxt += (uint32_t)n;
		rtt_begin(c, c->snd_nxt, now);
	}
	if (c->fin_pending && in_flight(c) == c->snd_len) {
		segment(nif, c, c->snd_nxt, FIN | ACK, NULL, 0, now);
		c->snd_nxt++;
		c->fin_sent = 1;
	}
	/* Start the clock only for newly sent data, never on a mere ACK. */
	if (idle && c->snd_nxt != c->snd_una) {
		c->timer = now;
		c->retries = 0;
	}
}

/* Send unacknowledged data again: all of it, or just the first segment. */
static void retransmit(struct ls_netif *nif, struct ls_tcp_conn *c,
		       int all, ls_time_t now)
{
	size_t off, n, flight;

	c->timer = now;
	c->rtt_timing = 0;	/* Karn: an answer would be ambiguous */
	if (c->state == LS_TCP_SYN_SENT) {
		send_syn(nif, c, now);
		return;
	}
	if (c->state == LS_TCP_SYN_RCVD) {
		send_synack(nif, c, now);
		return;
	}
	flight = in_flight(c);
	for (off = 0; off < flight; off += n) {
		n = flight - off < c->mss ? flight - off : c->mss;
		segment(nif, c, c->snd_una + (uint32_t)off, ACK | PSH,
			c->sndbuf + off, n, now);
		if (!all)
			return;
	}
	if (c->fin_sent) {
		segment(nif, c, c->snd_una + (uint32_t)flight, FIN | ACK,
			NULL, 0, now);
	} else if (flight == 0 && c->snd_len > 0) {
		/* The peer's window is shut: probe it with one byte. */
		segment(nif, c, c->snd_nxt, ACK | PSH, c->sndbuf, 1, now);
		c->snd_nxt++;
	}
}

/* Report CLOSED, once.  The handler is only set after ACCEPT is due. */
static void report_closed(struct ls_netif *nif, struct ls_tcp_conn *c,
			  ls_time_t now)
{
	ls_tcp_handler handler = c->handler;

	c->handler = NULL;
	if (handler != NULL)
		handler(nif, c, LS_TCP_CLOSED, now, c->ctx);
}

static void destroy(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	if (c->state == LS_TCP_SYN_RCVD)
		c->handler = NULL;	/* the application never saw it */
	report_closed(nif, c, now);
	c->state = LS_TCP_FREE;
}

static void enter_time_wait(struct ls_netif *nif, struct ls_tcp_conn *c,
			    ls_time_t now)
{
	c->state = LS_TCP_TIME_WAIT;
	c->timer = now;
	report_closed(nif, c, now);
}

static struct ls_tcp_listener *listener(struct ls_netif *nif,
					unsigned int port)
{
	int i;

	for (i = 0; i < LS_TCP_LISTENERS; i++)
		if (nif->tcp_listen[i].port == port)
			return &nif->tcp_listen[i];
	return NULL;
}

int ls_tcp_listen(struct ls_netif *nif, unsigned int port,
		  ls_tcp_handler handler, void *ctx)
{
	struct ls_tcp_listener *l;

	if (port == 0 || port > 0xffff || handler == NULL ||
	    listener(nif, port))
		return -1;
	l = listener(nif, 0);
	if (l == NULL)
		return -1;
	l->port = port;
	l->handler = handler;
	l->ctx = ctx;
	return 0;
}

void ls_tcp_close(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	if (c->state == LS_TCP_SYN_SENT) {
		destroy(nif, c, now);
		return;
	}
	if (c->state == LS_TCP_ESTABLISHED)
		c->state = LS_TCP_FIN_WAIT_1;
	else if (c->state == LS_TCP_CLOSE_WAIT)
		c->state = LS_TCP_LAST_ACK;
	else
		return;
	c->ooo_count = 0;	/* nobody will read it */
	c->fin_pending = 1;
	output(nif, c, now);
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
		c->timer = now;		/* for a window probe */
		c->retries = 0;
	}
	memcpy(c->sndbuf + c->snd_len, data, len);
	c->snd_len += len;
	output(nif, c, now);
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
	memcpy(buf, c->rcvbuf, len);
	c->rcv_len -= len;
	/* The whole buffer: out-of-order data lies beyond rcv_len. */
	memmove(c->rcvbuf, c->rcvbuf + len, LS_TCP_WINDOW - len);
	/* Tell the peer when a nearly shut window opens again. */
	if (before < LS_TCP_MSS && before + len >= LS_TCP_MSS &&
	    c->state != LS_TCP_CLOSE_WAIT)
		send_ack(nif, c, now);
	return len;
}

/*
 * Note that [start, end) is held beyond a gap, joining ranges that touch.
 * If the table is full the data is forgotten, and will be sent again.
 */
static void ooo_add(struct ls_tcp_conn *c, uint32_t start, uint32_t end)
{
	int i = 0;

	while (i < c->ooo_count) {
		struct ls_tcp_range *r = &c->ooo[i];

		if (SEQ_GT(start, r->end) || SEQ_LT(end, r->start)) {
			i++;
			continue;
		}
		if (SEQ_LT(r->start, start))
			start = r->start;
		if (SEQ_GT(r->end, end))
			end = r->end;
		*r = c->ooo[--c->ooo_count];
		i = 0;		/* the range grew: look again */
	}
	if (c->ooo_count < LS_TCP_OOO) {
		c->ooo[c->ooo_count].start = start;
		c->ooo[c->ooo_count].end = end;
		c->ooo_count++;
	}
}

/* rcv_nxt advanced: take in the held data it now reaches. */
static void ooo_merge(struct ls_tcp_conn *c)
{
	int i = 0;

	while (i < c->ooo_count) {
		struct ls_tcp_range *r = &c->ooo[i];

		if (SEQ_GT(r->start, c->rcv_nxt)) {
			i++;
			continue;
		}
		if (SEQ_GT(r->end, c->rcv_nxt)) {
			/* The bytes are already in place in rcvbuf. */
			c->rcv_len += (size_t)(r->end - c->rcv_nxt);
			c->rcv_nxt = r->end;
		}
		*r = c->ooo[--c->ooo_count];
		i = 0;
	}
}

/* A free slot, else the oldest TIME-WAIT one, else NULL. */
static struct ls_tcp_conn *new_conn(struct ls_netif *nif)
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

static unsigned int parse_mss(const unsigned char *seg, size_t hlen)
{
	size_t i = LS_TCP_HDR_LEN;

	while (i < hlen && seg[i] != 0) {
		if (seg[i] == 1) {	/* padding */
			i++;
			continue;
		}
		if (i + 1 >= hlen || seg[i + 1] < 2 || i + seg[i + 1] > hlen)
			break;
		if (seg[i] == 2 && seg[i + 1] == 4) {
			unsigned int mss = ((unsigned int)seg[i + 2] << 8) |
					   seg[i + 3];

			if (mss == 0)
				break;
			return mss < LS_TCP_MSS ? mss : LS_TCP_MSS;
		}
		i += seg[i + 1];
	}
	return 536;		/* the default when no option is given */
}

static int port_in_use(struct ls_netif *nif, unsigned int port)
{
	int i;

	if (listener(nif, port))
		return 1;
	for (i = 0; i < LS_TCP_CONNS; i++)
		if (nif->tcp[i].state != LS_TCP_FREE &&
		    nif->tcp[i].local_port == port)
			return 1;
	return 0;
}

/* Go round the ephemeral range, starting at a random point. */
static unsigned int ephemeral_port(struct ls_netif *nif)
{
	unsigned int range = 0x10000 - LS_TCP_EPHEMERAL;

	if (nif->tcp_port == 0)
		nif->tcp_port = LS_TCP_EPHEMERAL + nif->tcp_isn % range;
	do {
		if (++nif->tcp_port > 0xffff)
			nif->tcp_port = LS_TCP_EPHEMERAL;
	} while (port_in_use(nif, nif->tcp_port));
	return nif->tcp_port;
}

struct ls_tcp_conn *ls_tcp_connect(struct ls_netif *nif,
				   const unsigned char *ip, unsigned int port,
				   ls_tcp_handler handler, void *ctx,
				   ls_time_t now)
{
	struct ls_tcp_conn *c;
	unsigned int lport;

	if (port == 0 || port > 0xffff || handler == NULL || ip[0] == 0 ||
	    ip[0] == 127 || ip[0] >= 224 || memcmp(ip, nif->ip, 4) == 0)
		return NULL;
	c = new_conn(nif);
	if (c == NULL)
		return NULL;
	/* Chosen first, so a reused TIME-WAIT slot keeps its port busy. */
	lport = ephemeral_port(nif);

	memset(c, 0, sizeof(*c));
	c->state = LS_TCP_SYN_SENT;
	memcpy(c->ip, ip, 4);
	c->port = port;
	c->local_port = lport;
	nif->tcp_isn += 64000 + (uint32_t)now;
	c->snd_una = nif->tcp_isn;
	c->snd_nxt = c->snd_una + 1;
	c->mss = 536;
	c->rto = LS_TCP_INIT_RTO;
	c->handler = handler;
	c->ctx = ctx;
	rtt_begin(c, c->snd_nxt, now);
	send_syn(nif, c, now);
	return c;
}

/* The answer to our SYN. */
static void syn_sent_input(struct ls_netif *nif, struct ls_tcp_conn *c,
			   const unsigned char *seg, size_t hlen,
			   ls_time_t now)
{
	unsigned int flags = seg[13];
	uint32_t seq = get32(seg + 4);
	uint32_t ack = get32(seg + 8);

	if ((flags & ACK) && ack != c->snd_nxt) {
		if (!(flags & RST))
			send_rst(nif, c->ip, c->local_port, c->port, ack, 0,
				 RST, now);
		return;
	}
	if (flags & RST) {
		if (flags & ACK) {
			c->error = LS_TCP_REFUSED;
			destroy(nif, c, now);
		}
		return;
	}
	/* Simultaneous open (a SYN without ACK) is not supported. */
	if ((flags & (SYN | ACK)) != (SYN | ACK))
		return;

	c->state = LS_TCP_ESTABLISHED;
	c->rcv_nxt = seq + 1;	/* data on a SYN is sent again */
	c->mss = parse_mss(seg, hlen);
	c->snd_una = ack;
	c->snd_wnd = ((unsigned int)seg[14] << 8) | seg[15];
	c->snd_wl1 = seq;
	c->snd_wl2 = ack;
	c->retries = 0;
	rtt_end(c, now);
	send_ack(nif, c, now);
	c->handler(nif, c, LS_TCP_CONNECTED, now, c->ctx);
	output(nif, c, now);
}

/* A segment that belongs to no connection. */
static void unknown(struct ls_netif *nif, const unsigned char *src,
		    const unsigned char *seg, size_t hlen, size_t dlen,
		    ls_time_t now)
{
	unsigned int sport = ((unsigned int)seg[0] << 8) | seg[1];
	unsigned int dport = ((unsigned int)seg[2] << 8) | seg[3];
	unsigned int flags = seg[13];
	uint32_t seq = get32(seg + 4);
	struct ls_tcp_listener *l = listener(nif, dport);
	struct ls_tcp_conn *c;

	if (flags & RST)
		return;
	if (flags & ACK) {
		send_rst(nif, src, dport, sport, get32(seg + 8), 0, RST, now);
		return;
	}
	if (l == NULL) {
		seq += (uint32_t)dlen + !!(flags & SYN) + !!(flags & FIN);
		send_rst(nif, src, dport, sport, 0, seq, RST | ACK, now);
		return;
	}
	if (!(flags & SYN) || (flags & FIN))
		return;
	c = new_conn(nif);
	if (c == NULL)
		return;		/* full: the peer will try again */

	memset(c, 0, sizeof(*c));
	c->state = LS_TCP_SYN_RCVD;
	memcpy(c->ip, src, 4);
	c->port = sport;
	c->local_port = dport;
	c->rcv_nxt = seq + 1;
	nif->tcp_isn += 64000 + (uint32_t)now;
	c->snd_una = nif->tcp_isn;
	c->snd_nxt = c->snd_una + 1;
	c->mss = parse_mss(seg, hlen);
	c->rto = LS_TCP_INIT_RTO;
	rtt_begin(c, c->snd_nxt, now);
	c->handler = l->handler;
	c->ctx = l->ctx;
	send_synack(nif, c, now);
}

void ls_tcp_input(struct ls_netif *nif, const unsigned char *src,
		  const unsigned char *seg, size_t len, ls_time_t now)
{
	struct ls_tcp_conn *c = NULL;
	unsigned int sport, dport, flags;
	uint32_t seq, ack, end, edge;
	size_t hlen, dlen;
	int i, fin, need_ack = 0, peer_closed = 0, got_data = 0;
	size_t window, space, freed = 0;

	if (len < LS_TCP_HDR_LEN || len > MAX_SEG)
		return;
	hlen = (size_t)(seg[12] >> 4) * 4;
	if (hlen < LS_TCP_HDR_LEN || hlen > len)
		return;
	if (tcp_checksum(src, nif->ip, seg, len) != 0)
		return;
	sport = ((unsigned int)seg[0] << 8) | seg[1];
	dport = ((unsigned int)seg[2] << 8) | seg[3];
	if (sport == 0 || dport == 0)
		return;
	flags = seg[13];
	seq = get32(seg + 4);
	ack = get32(seg + 8);
	dlen = len - hlen;
	fin = (flags & FIN) != 0;

	for (i = 0; i < LS_TCP_CONNS; i++) {
		struct ls_tcp_conn *t = &nif->tcp[i];

		if (t->state != LS_TCP_FREE && t->port == sport &&
		    t->local_port == dport && memcmp(t->ip, src, 4) == 0)
			c = t;
	}
	if (c == NULL) {
		unknown(nif, src, seg, hlen, dlen, now);
		return;
	}

	if (c->state == LS_TCP_SYN_SENT) {
		syn_sent_input(nif, c, seg, hlen, now);
		return;
	}

	/* Our SYN-ACK was lost and the peer repeated its SYN. */
	if (c->state == LS_TCP_SYN_RCVD && (flags & (SYN | ACK | RST)) == SYN &&
	    seq + 1 == c->rcv_nxt) {
		c->rtt_timing = 0;
		send_synack(nif, c, now);
		return;
	}

	/* Does any part of the segment fall in our receive window? */
	space = LS_TCP_WINDOW - c->rcv_len;
	edge = c->rcv_nxt + (uint32_t)space;
	end = seq + (uint32_t)dlen + !!(flags & SYN) + fin;
	/* With the window shut, ACK and RST must still get through. */
	if (!(space == 0 && seq == c->rcv_nxt) &&
	    (end == seq ? (SEQ_LT(seq, c->rcv_nxt) || !SEQ_LT(seq, edge))
			: (!SEQ_GT(end, c->rcv_nxt) || !SEQ_LT(seq, edge)))) {
		if (!(flags & RST)) {
			if (c->state == LS_TCP_TIME_WAIT && fin)
				c->timer = now;	/* our last ACK was lost */
			send_ack(nif, c, now);
		}
		return;
	}

	/* RFC 5961: only an exact RST or a fresh ACK is trusted. */
	if (flags & RST) {
		if (seq == c->rcv_nxt) {
			c->error = LS_TCP_RESET;
			destroy(nif, c, now);
		} else {
			send_ack(nif, c, now);
		}
		return;
	}
	if (flags & SYN) {
		send_ack(nif, c, now);
		return;
	}
	if (!(flags & ACK))
		return;

	window = ((size_t)seg[14] << 8) | seg[15];
	if (c->state == LS_TCP_SYN_RCVD) {
		if (ack != c->snd_nxt) {
			send_rst(nif, src, dport, sport, ack, 0, RST, now);
			return;
		}
		c->state = LS_TCP_ESTABLISHED;
		c->snd_una = ack;
		c->snd_wnd = (unsigned int)window;
		c->snd_wl1 = seq;
		c->snd_wl2 = ack;
		c->retries = 0;
		rtt_end(c, now);
		c->handler(nif, c, LS_TCP_ACCEPT, now, c->ctx);
	} else {
		if (SEQ_GT(ack, c->snd_nxt)) {
			send_ack(nif, c, now);
			return;
		}
		if (SEQ_GT(ack, c->snd_una)) {
			freed = (size_t)(ack - c->snd_una);
			if (freed > c->snd_len)
				freed = c->snd_len;	/* the FIN */
			c->snd_len -= freed;
			memmove(c->sndbuf, c->sndbuf + freed, c->snd_len);
			c->snd_una = ack;
			c->timer = now;
			c->retries = 0;
			c->dupacks = 0;
			rtt_end(c, now);
		} else if (ack == c->snd_una && dlen == 0 && !fin &&
			   window == c->snd_wnd && c->snd_una != c->snd_nxt) {
			/* Three duplicates: a segment was probably lost. */
			if (++c->dupacks == 3 && window != 0)
				retransmit(nif, c, 0, now);
		}
		if (!SEQ_LT(ack, c->snd_una) &&
		    (SEQ_LT(c->snd_wl1, seq) ||
		     (c->snd_wl1 == seq && !SEQ_LT(ack, c->snd_wl2)))) {
			c->snd_wnd = (unsigned int)window;
			c->snd_wl1 = seq;
			c->snd_wl2 = ack;
		}
		if (window == 0)
			c->retries = 0;	/* alive, just not reading */
	}

	if (c->fin_sent && c->snd_una == c->snd_nxt) {
		if (c->state == LS_TCP_FIN_WAIT_1) {
			c->state = LS_TCP_FIN_WAIT_2;
			c->timer = now;
		} else if (c->state == LS_TCP_CLOSING) {
			enter_time_wait(nif, c, now);
			return;
		} else if (c->state == LS_TCP_LAST_ACK) {
			destroy(nif, c, now);
			return;
		}
	}

	if ((dlen > 0 || fin) && SEQ_GT(seq, c->rcv_nxt)) {
		/* A gap.  Hold the data; a FIN here is sent again. */
		size_t off = (size_t)(seq - c->rcv_nxt);

		if (c->state == LS_TCP_ESTABLISHED && off < space) {
			size_t n = dlen < space - off ? dlen : space - off;

			if (n > 0) {
				memcpy(c->rcvbuf + c->rcv_len + off,
				       seg + hlen, n);
				ooo_add(c, seq, seq + (uint32_t)n);
			}
		}
		send_ack(nif, c, now);		/* ask for what is missing */
	} else if ((dlen > 0 || fin) &&
		   (c->state == LS_TCP_ESTABLISHED ||
		    c->state == LS_TCP_FIN_WAIT_1 ||
		    c->state == LS_TCP_FIN_WAIT_2)) {
		/* Skip what we have and cut what does not fit. */
		size_t skip = (size_t)(c->rcv_nxt - seq);

		dlen -= skip;
		if (dlen > space) {
			dlen = space;
			fin = 0;
		}
		/* After ls_tcp_close nobody reads, so data is dropped. */
		if (dlen > 0 && c->state == LS_TCP_ESTABLISHED) {
			memcpy(c->rcvbuf + c->rcv_len, seg + hlen + skip, dlen);
			c->rcv_len += dlen;
			got_data = 1;
		}
		c->rcv_nxt += (uint32_t)dlen;
		ooo_merge(c);
		need_ack = 1;

		if (fin) {
			c->rcv_nxt++;
			if (c->state == LS_TCP_ESTABLISHED) {
				c->state = LS_TCP_CLOSE_WAIT;
				peer_closed = 1;
			} else if (c->state == LS_TCP_FIN_WAIT_1) {
				c->state = LS_TCP_CLOSING;
			} else {
				send_ack(nif, c, now);
				enter_time_wait(nif, c, now);
				return;
			}
		}
	}
	if (need_ack)
		send_ack(nif, c, now);

	/* Callbacks last: they may send or close. */
	if (freed && c->handler != NULL)
		c->handler(nif, c, LS_TCP_SENT, now, c->ctx);
	if (got_data && c->handler != NULL)
		c->handler(nif, c, LS_TCP_DATA, now, c->ctx);
	if (peer_closed && c->handler != NULL)
		c->handler(nif, c, LS_TCP_PEER_CLOSED, now, c->ctx);
	output(nif, c, now);
}

void ls_tcp_tick(struct ls_netif *nif, ls_time_t now)
{
	int i;

	for (i = 0; i < LS_TCP_CONNS; i++) {
		struct ls_tcp_conn *c = &nif->tcp[i];

		if (c->state == LS_TCP_FREE)
			continue;
		if (c->state == LS_TCP_TIME_WAIT ||
		    c->state == LS_TCP_FIN_WAIT_2) {
			if (now - c->timer >= LS_TCP_LINGER)
				destroy(nif, c, now);
			continue;
		}
		if (c->snd_una == c->snd_nxt && c->snd_len == 0)
			continue;
		if (now - c->timer < c->rto)
			continue;
		if (c->retries >= LS_TCP_RETRIES) {
			c->error = LS_TCP_TIMED_OUT;
			destroy(nif, c, now);
			continue;
		}
		c->retries++;
		c->rto = c->rto * 2 < LS_TCP_MAX_RTO ? c->rto * 2 : LS_TCP_MAX_RTO;
		retransmit(nif, c, 1, now);
	}
}
