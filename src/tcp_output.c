/*
 * libresock - TCP: segments out, retransmission and timing
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/checksum.h"
#include "tcp_internal.h"

static void put32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);
	p[3] = (unsigned char)v;
}

unsigned int ls_tcp_checksum(const unsigned char *src, const unsigned char *dst,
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
		     unsigned int sport, unsigned int dport, uint32_t seq,
		     uint32_t ack, unsigned int flags, size_t window,
		     const unsigned char *data, size_t dlen, ls_time_t now)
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
		seg[20] = 2; /* MSS option, 4 bytes */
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
	sum = ls_tcp_checksum(nif->ip, dst, seg, len);
	seg[16] = (unsigned char)(sum >> 8);
	seg[17] = (unsigned char)(sum & 0xff);
	return ls_ip_output(nif, dst, LS_IP_P_TCP, seg, len, now);
}

void ls_tcp_send_rst(struct ls_netif *nif, const unsigned char *dst,
		     unsigned int sport, unsigned int dport, uint32_t seq,
		     uint32_t ack, unsigned int flags, ls_time_t now)
{
	emit_data(nif, dst, sport, dport, seq, ack, flags, 0, NULL, 0, now);
}

static void segment(struct ls_netif *nif, const struct ls_tcp_conn *c,
		    uint32_t seq, unsigned int flags, const unsigned char *data,
		    size_t dlen, ls_time_t now)
{
	emit_data(nif, c->ip, c->local_port, c->port, seq, c->rcv_nxt, flags,
		  LS_TCP_WINDOW - c->rcv_len, data, dlen, now);
}

void ls_tcp_send_ack(struct ls_netif *nif, const struct ls_tcp_conn *c,
		     ls_time_t now)
{
	segment(nif, c, c->snd_nxt, ACK, NULL, 0, now);
}

void ls_tcp_send_synack(struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now)
{
	c->timer = now;
	c->syn_tx++;
	segment(nif, c, c->snd_una, SYN | ACK, NULL, 0, now);
}

void ls_tcp_send_syn(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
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
	} else {
		c->syn_tx++;
	}
}

/* Data bytes sent but not yet acknowledged. */
static size_t in_flight(const struct ls_tcp_conn *c)
{
	return (size_t)(c->snd_nxt - c->snd_una) - (c->fin_sent ? 1 : 0);
}

/* Time one segment at a time, from its first transmission only. */
void ls_tcp_rtt_begin(struct ls_tcp_conn *c, uint32_t end, ls_time_t now)
{
	if (c->rtt_timing)
		return;
	c->rtt_timing = 1;
	c->rtt_seq = end;
	c->rtt_start = now;
}

/* snd_una advanced: finish a measurement and update the timeout. */
void ls_tcp_rtt_end(struct ls_tcp_conn *c, ls_time_t now)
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
void ls_tcp_output(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	size_t off, n, wnd, want;
	size_t need;
	unsigned int probe;
	int idle;

	if (c->state == LS_TCP_SYN_SENT || c->state == LS_TCP_SYN_RCVD ||
	    c->fin_sent)
		return;
	idle = c->snd_una == c->snd_nxt;
	if (idle && c->snd_len > 0)
		ls_tcp_cc_idle(c, now);
	for (;;) {
		off = in_flight(c);
		wnd = c->cwnd < c->snd_wnd ? c->cwnd : c->snd_wnd;
		/* Limited transmit: one new segment per early duplicate. */
		if (c->recovery == LS_TCP_REC_NONE && c->dupacks > 0 &&
		    c->dupacks < 3 && c->cwnd < c->snd_wnd) {
			wnd = c->cwnd + (size_t)c->dupacks * c->mss;
			if (wnd > c->snd_wnd)
				wnd = c->snd_wnd;
		}
		if (off >= c->snd_len || off >= wnd)
			break;
		want = c->snd_len - off;
		if (want > c->mss)
			want = c->mss;
		n = wnd - off < want ? wnd - off : want;
		probe = ls_tcp_probe_next(c, now);
		/* A probe goes with 3 segments behind it, to show a loss. */
		need = probe + 3 * (size_t)c->mss;
		if (probe != 0 && c->dupacks == 0 && c->snd_len >= need &&
		    wnd >= need) {
			/*
			 * Hold back until the window has room and the
			 * application has refilled the buffer.
			 */
			if (off + need > wnd || c->snd_len - off < need)
				break;
			c->probe_size = probe;
			c->probe_seq = c->snd_nxt;
			n = probe;
		} else if (n < want && off > 0 && c->cwnd < c->snd_wnd) {
			/* Do not cut a segment short just to fill cwnd. */
			break;
		}
		c->last_send = now;
		if (off + n > c->cwnd)
			c->limited += (unsigned int)n;
		segment(nif, c, c->snd_nxt, ACK | PSH, c->sndbuf + off, n, now);
		c->snd_nxt += (uint32_t)n;
		ls_tcp_rtt_begin(c, c->snd_nxt, now);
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

/* Send the oldest unacknowledged segment again, or probe a shut window. */
void ls_tcp_retransmit(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now)
{
	size_t n, flight;

	c->timer = now;
	c->rtt_timing = 0; /* Karn: an answer would be ambiguous */
	if (c->state == LS_TCP_SYN_SENT) {
		ls_tcp_send_syn(nif, c, now);
		return;
	}
	if (c->state == LS_TCP_SYN_RCVD) {
		ls_tcp_send_synack(nif, c, now);
		return;
	}
	flight = in_flight(c);
	if (flight > 0) {
		n = flight < c->mss ? flight : c->mss;
		c->last_send = now;
		segment(nif, c, c->snd_una, ACK | PSH, c->sndbuf, n, now);
	} else if (c->fin_sent) {
		segment(nif, c, c->snd_una, FIN | ACK, NULL, 0, now);
	} else if (c->snd_len > 0) {
		/* The peer's window is shut: probe it with one byte. */
		segment(nif, c, c->snd_nxt, ACK | PSH, c->sndbuf, 1, now);
		c->snd_nxt++;
	}
}
