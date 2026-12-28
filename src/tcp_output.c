/*
 * libresock - TCP: segments out, retransmission and timing
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "bytes.h"
#include "libresock/checksum.h"
#include "tcp_internal.h"

#define MAX_ECHO_AGE 120000 /* ms */

unsigned int ls_tcp_overhead(const struct ls_tcp_conn *c)
{
	return c->ts_ok ? TS_LEN : 0;
}

unsigned int ls_tcp_payload(const struct ls_tcp_conn *c)
{
	return c->mss - ls_tcp_overhead(c);
}

/* Send one segment, with olen bytes of options (a multiple of 4). */
static int emit_data(struct ls_netif *nif, const unsigned char *dst,
		     unsigned int sport, unsigned int dport, uint32_t seq,
		     uint32_t ack, unsigned int flags, size_t window,
		     const unsigned char *opts, size_t olen,
		     const unsigned char *data, size_t dlen, ls_time_t now)
{
	unsigned char seg[LS_TCP_HDR_LEN + LS_TCP_MSS];
	size_t len = LS_TCP_HDR_LEN;
	unsigned int sum;

	memset(seg, 0, LS_TCP_HDR_LEN);
	put16(seg, sport);
	put16(seg + 2, dport);
	put32(seg + 4, seq);
	put32(seg + 8, ack);
	seg[13] = (unsigned char)flags;
	put16(seg + 14, (unsigned int)window);
	if (olen) {
		memcpy(seg + len, opts, olen);
		len += olen;
	}
	seg[12] = (unsigned char)((len / 4) << 4);
	if (dlen) {
		memcpy(seg + len, data, dlen);
		len += dlen;
	}
	sum = ls_checksum_pseudo(nif->ip, dst, LS_IP_P_TCP, seg, len);
	put16(seg + 16, sum);
	return ls_ip_output(nif, dst, LS_IP_P_TCP, seg, len, now);
}

void ls_tcp_send_rst(struct ls_netif *nif, const unsigned char *dst,
		     unsigned int sport, unsigned int dport, uint32_t seq,
		     uint32_t ack, unsigned int flags, ls_time_t now)
{
	emit_data(nif, dst, sport, dport, seq, ack, flags, 0, NULL, 0, NULL, 0,
		  now);
}

/* The MSS, then SACK-permitted and window scale if asked for. */
static size_t syn_options(unsigned char *p, int sack, int wscale)
{
	size_t n = 4;

	p[0] = 2; /* MSS, 4 bytes */
	p[1] = 4;
	put16(p + 2, LS_TCP_MSS);
	if (sack) {
		p[n++] = 1; /* padding */
		p[n++] = 1;
		p[n++] = 4; /* SACK-permitted */
		p[n++] = 2;
	}
	if (wscale) {
		p[n++] = 1; /* padding */
		p[n++] = 3; /* window scale */
		p[n++] = 3;
		p[n++] = LS_TCP_WSCALE;
	}
	return n;
}

/* Our clock, and the peer's latest value (0 on a first SYN). */
static size_t ts_option(unsigned char *p, uint32_t offset, uint32_t recent,
			ls_time_t now)
{
	p[0] = 1; /* padding */
	p[1] = 1;
	p[2] = 8;
	p[3] = 10;
	put32(p + 4, (uint32_t)now + offset);
	put32(p + 8, recent);
	return TS_LEN;
}

/* The window field: scaled and rounded down, except on a SYN. */
static size_t window_field(const struct ls_tcp_conn *c, unsigned int flags)
{
	size_t space = LS_TCP_WINDOW - c->rcv_len;

	if (!(flags & SYN) && c->wscale_ok)
		return space >> LS_TCP_WSCALE;
	return space < 0xffff ? space : 0xffff;
}

/* Report what is held beyond a gap, the latest first (RFC 2018). */
static size_t sack_option(unsigned char *p, const struct ls_tcp_conn *c)
{
	/* A timestamp leaves room for one block less. */
	int i, n = c->ts_ok ? 3 : 4;

	if (c->ooo_count < n)
		n = c->ooo_count;

	if (!c->sack_ok || n == 0)
		return 0;
	p[0] = 1;
	p[1] = 1;
	p[2] = 5;
	p[3] = (unsigned char)(2 + 8 * n);
	for (i = 0; i < n; i++) {
		put32(p + 4 + 8 * i, c->ooo[i].start);
		put32(p + 8 + 8 * i, c->ooo[i].end);
	}
	return 4 + 8 * (size_t)n;
}

static void segment(struct ls_netif *nif, struct ls_tcp_conn *c, uint32_t seq,
		    unsigned int flags, const unsigned char *data, size_t dlen,
		    ls_time_t now)
{
	unsigned char opts[40];
	size_t olen = 0;

	if (flags & SYN)
		olen = syn_options(opts, c->sack_ok, c->wscale_ok);
	if (c->ts_ok)
		olen += ts_option(opts + olen, c->ts_offset, c->ts_recent, now);
	/* Blocks only on empty segments, so data need not shrink. */
	if (!(flags & SYN) && dlen == 0)
		olen += sack_option(opts + olen, c);
	/* Every segment here acknowledges all we have. */
	c->ack_sent = c->rcv_nxt;
	c->ack_pending = 0;
	emit_data(nif, c->ip, c->local_port, c->port, seq, c->rcv_nxt, flags,
		  window_field(c, flags), opts, olen, data, dlen, now);
}

/* Send n bytes from the send buffer, which holds them from snd_una on. */
static void buffered(struct ls_netif *nif, struct ls_tcp_conn *c, uint32_t seq,
		     size_t off, size_t n, ls_time_t now)
{
	unsigned char data[LS_TCP_MSS];

	ls_tcp_ring_get(c->sndbuf, LS_TCP_SNDBUF, c->snd_head, off, data, n);
	segment(nif, c, seq, ACK | PSH, data, n, now);
}

void ls_tcp_send_ack(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	segment(nif, c, c->snd_nxt, ACK, NULL, 0, now);
}

void ls_tcp_send_probe(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now)
{
	segment(nif, c, c->snd_nxt - 1, ACK, NULL, 0, now);
}

void ls_tcp_send_synack(struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now)
{
	c->timer = now;
	c->syn_tx++;
	segment(nif, c, c->snd_una, SYN | ACK, NULL, 0, now);
}

void ls_tcp_send_half_synack(struct ls_netif *nif, const struct ls_tcp_syn *s,
			     ls_time_t now)
{
	unsigned char opts[12 + TS_LEN];
	size_t olen = syn_options(opts, s->sack_ok, s->wscale_ok);

	if (s->ts_ok)
		olen += ts_option(
			opts + olen,
			ls_tcp_ts_offset(nif, s->local_port, s->ip, s->port),
			s->ts_recent, now);
	emit_data(nif, s->ip, s->local_port, s->port, s->iss, s->irs + 1,
		  SYN | ACK, LS_TCP_WINDOW < 0xffff ? LS_TCP_WINDOW : 0xffff,
		  opts, olen, NULL, 0, now);
}

void ls_tcp_send_syn(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	unsigned char opts[12 + TS_LEN];
	size_t olen = syn_options(opts, 1, 1);

	olen += ts_option(opts + olen, c->ts_offset, c->ts_recent, now);

	c->timer = now;
	/*
	 * If the SYN could not be sent or held for ARP: try again soon, and time the SYN that does leave.
	 */
	if (emit_data(nif, c->ip, c->local_port, c->port, c->snd_una, 0, SYN,
		      window_field(c, SYN), opts, olen, NULL, 0, now) != 0) {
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

/* Take a round trip of r ms into the estimate and the timeout. */
static void rtt_sample(struct ls_tcp_conn *c, unsigned int r)
{
	unsigned int delta, rto;

	/* At least 1 ms, so that srtt == 0 can mean "no sample". */
	if (r == 0)
		r = 1;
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

/*
 * A timestamp says which transmission was answered, so this works after
 * a retransmission too.  Still one sample per round trip.
 */
void ls_tcp_rtt_echo(struct ls_tcp_conn *c, uint32_t tsecr, ls_time_t now)
{
	uint32_t r = (uint32_t)now + c->ts_offset - tsecr;

	/* An echo from the future or the distant past is not ours. */
	if (SEQ_LT(c->snd_una, c->rtt_seq) || r > MAX_ECHO_AGE)
		return;
	c->rtt_timing = 0;
	c->rtt_seq = c->snd_nxt;
	rtt_sample(c, r);
}

/* snd_una advanced: finish a measurement and update the timeout. */
void ls_tcp_rtt_end(struct ls_tcp_conn *c, ls_time_t now)
{
	if (!c->rtt_timing || SEQ_LT(c->snd_una, c->rtt_seq))
		return;
	c->rtt_timing = 0;
	rtt_sample(c,
		   now > c->rtt_start ? (unsigned int)(now - c->rtt_start) : 1);
}

/* Send n unacknowledged bytes again, starting at seq. */
static void resend(struct ls_netif *nif, struct ls_tcp_conn *c, uint32_t seq,
		   size_t n, ls_time_t now)
{
	c->rtt_timing = 0; /* Karn */
	c->last_send = now;
	buffered(nif, c, seq, seq - c->snd_una, n, now);
}

/* RFC 6675: fill the holes, then send new data, while cwnd allows. */
static void sack_output(struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now)
{
	struct ls_tcp_range h;
	uint32_t from;
	size_t n, off;
	int hole, lost;

	while (ls_tcp_sack_pipe(c) + ls_tcp_payload(c) <= c->cwnd) {
		from = SEQ_GT(c->high_rxt, c->snd_una) ? c->high_rxt
						       : c->snd_una;
		hole = ls_tcp_sack_hole(c, from, &h);
		lost = hole && ls_tcp_sack_lost(c, h.start);
		off = in_flight(c);
		if (!lost && !c->fin_sent && off < c->snd_len &&
		    off < c->snd_wnd) {
			n = c->snd_len - off;
			if (n > c->snd_wnd - off)
				n = c->snd_wnd - off;
			if (n > ls_tcp_payload(c))
				n = ls_tcp_payload(c);
			c->last_send = now;
			buffered(nif, c, c->snd_nxt, off, n, now);
			c->snd_nxt += (uint32_t)n;
		} else if (hole) {
			n = h.end - h.start;
			if (n > ls_tcp_payload(c))
				n = ls_tcp_payload(c);
			resend(nif, c, h.start, n, now);
			c->high_rxt = h.start + (uint32_t)n;
		} else {
			break;
		}
	}
}

void ls_tcp_sack_start(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now)
{
	size_t n = in_flight(c);

	if (n > ls_tcp_payload(c))
		n = ls_tcp_payload(c);
	if (c->sacked_count > 0 && n > c->sacked[0].start - c->snd_una)
		n = c->sacked[0].start - c->snd_una;
	ls_tcp_cc_sack_enter(c);
	c->high_rxt = c->snd_una + (uint32_t)n;
	if (n > 0) {
		c->timer = now;
		resend(nif, c, c->snd_una, n, now);
	}
}

/*
 * Nagle's algorithm, in Minshall's form: hold a small segment while an
 * earlier small one is unacknowledged.  Full segments do not count, so
 * the end of a large write does not wait for a delayed ACK.
 */
static int nagle_holds(const struct ls_tcp_conn *c)
{
	return !c->nodelay && !c->fin_pending &&
	       SEQ_GT(c->snd_sml, c->snd_una) &&
	       !SEQ_GT(c->snd_sml, c->snd_nxt);
}

/* Send as much new data, and then the FIN, as the peer allows. */
void ls_tcp_output(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now)
{
	size_t off, n, wnd, want;
	size_t need;
	unsigned int probe;
	int idle;

	if (c->state == LS_TCP_SYN_SENT || c->state == LS_TCP_SYN_RCVD)
		return;
	if (c->recovery == LS_TCP_REC_SACK) {
		sack_output(nif, c, now);
		return;
	}
	if (c->fin_sent)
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
			wnd = c->cwnd + (size_t)c->dupacks * ls_tcp_payload(c);
			if (wnd > c->snd_wnd)
				wnd = c->snd_wnd;
		}
		if (off >= c->snd_len || off >= wnd)
			break;
		want = c->snd_len - off;
		if (want > ls_tcp_payload(c))
			want = ls_tcp_payload(c);
		n = wnd - off < want ? wnd - off : want;
		probe = ls_tcp_probe_next(c, now);
		/* A probe goes with 3 segments behind it, to show a loss. */
		need = probe - ls_tcp_overhead(c) +
		       3 * (size_t)ls_tcp_payload(c);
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
			n = probe - ls_tcp_overhead(c);
		} else if (n < want && off > 0 && c->cwnd < c->snd_wnd) {
			/* Do not cut a segment short just to fill cwnd. */
			break;
		} else if (n < ls_tcp_payload(c) && nagle_holds(c)) {
			break;
		}
		c->last_send = now;
		if (off + n > c->cwnd)
			c->limited += (unsigned int)n;
		buffered(nif, c, c->snd_nxt, off, n, now);
		c->snd_nxt += (uint32_t)n;
		if (n < ls_tcp_payload(c))
			c->snd_sml = c->snd_nxt;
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
		n = flight < ls_tcp_payload(c) ? flight : ls_tcp_payload(c);
		/* Stop where the peer's reported data begins. */
		if (c->sacked_count > 0 && n > c->sacked[0].start - c->snd_una)
			n = c->sacked[0].start - c->snd_una;
		c->last_send = now;
		buffered(nif, c, c->snd_una, 0, n, now);
	} else if (c->fin_sent) {
		segment(nif, c, c->snd_una, FIN | ACK, NULL, 0, now);
	} else if (c->snd_len > 0) {
		/* The peer's window is shut: probe it with one byte. */
		buffered(nif, c, c->snd_nxt, 0, 1, now);
		c->snd_nxt++;
	}
}
