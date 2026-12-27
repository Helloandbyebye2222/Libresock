/*
 * libresock - TCP: incoming segments and reassembly
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "bytes.h"
#include "libresock/checksum.h"
#include "tcp_internal.h"

static void ooo_remove(struct ls_tcp_conn *c, int i)
{
	c->ooo_count--;
	memmove(&c->ooo[i], &c->ooo[i + 1],
		(size_t)(c->ooo_count - i) * sizeof(c->ooo[0]));
}

/*
 * Note that [start, end) is held beyond a gap, joining ranges that touch.
 * The newest goes first, for SACK.  If the table is full the data is
 * forgotten, and will be sent again.
 */
static void ooo_add(struct ls_tcp_conn *c, uint32_t start, uint32_t end)
{
	int i = 0;

	while (i < c->ooo_count) {
		const struct ls_tcp_range *r = &c->ooo[i];

		if (SEQ_GT(start, r->end) || SEQ_LT(end, r->start)) {
			i++;
			continue;
		}
		if (SEQ_LT(r->start, start))
			start = r->start;
		if (SEQ_GT(r->end, end))
			end = r->end;
		ooo_remove(c, i);
		i = 0; /* the range grew: look again */
	}
	if (c->ooo_count < LS_TCP_OOO) {
		memmove(&c->ooo[1], &c->ooo[0],
			(size_t)c->ooo_count * sizeof(c->ooo[0]));
		c->ooo[0].start = start;
		c->ooo[0].end = end;
		c->ooo_count++;
	}
}

/* rcv_nxt advanced: take in the held data it now reaches. */
static void ooo_merge(struct ls_tcp_conn *c)
{
	int i = 0;

	while (i < c->ooo_count) {
		const struct ls_tcp_range *r = &c->ooo[i];

		if (SEQ_GT(r->start, c->rcv_nxt)) {
			i++;
			continue;
		}
		if (SEQ_GT(r->end, c->rcv_nxt)) {
			/* The bytes are already in place in rcvbuf. */
			c->rcv_len += (size_t)(r->end - c->rcv_nxt);
			c->rcv_nxt = r->end;
		}
		ooo_remove(c, i);
		i = 0;
	}
}

/*
 * The option of this kind, or NULL.  Its length byte is checked against
 * the header.
 */
static const unsigned char *find_option(const unsigned char *seg, size_t hlen,
					unsigned int kind)
{
	size_t i = LS_TCP_HDR_LEN;

	while (i < hlen && seg[i] != 0) {
		if (seg[i] == 1) { /* padding */
			i++;
			continue;
		}
		if (i + 1 >= hlen || seg[i + 1] < 2 || i + seg[i + 1] > hlen)
			break;
		if (seg[i] == kind)
			return seg + i;
		i += seg[i + 1];
	}
	return NULL;
}

/* Take the options of a SYN. */
static void syn_options(struct ls_tcp_conn *c, const unsigned char *seg,
			size_t hlen, ls_time_t now)
{
	const unsigned char *o = find_option(seg, hlen, 2);
	unsigned int mss = o != NULL && o[1] == 4 ? get16(o + 2) : 0;

	if (mss == 0)
		mss = DEFAULT_MSS;
	c->peer_mss = mss < LS_TCP_MSS ? mss : LS_TCP_MSS;
	o = find_option(seg, hlen, 4);
	c->sack_ok = o != NULL && o[1] == 2;
	o = find_option(seg, hlen, 3);
	c->wscale_ok = o != NULL && o[1] == 3;
	/* RFC 7323: a larger shift than 14 is taken as 14. */
	c->snd_shift = c->wscale_ok ? (o[2] < 14 ? o[2] : 14) : 0;
	/* Not with a tiny MSS, which the option would use up. */
	o = find_option(seg, hlen, 8);
	c->ts_ok = o != NULL && o[1] == 10 && c->peer_mss > 2 * TS_LEN;
	c->ts_recent = c->ts_ok ? get32(o + 2) : 0;
	c->ts_recent_at = now;
}

/* The timestamp option of a later segment, or NULL. */
static const unsigned char *timestamp(const struct ls_tcp_conn *c,
				      const unsigned char *seg, size_t hlen)
{
	const unsigned char *o;

	if (!c->ts_ok)
		return NULL;
	o = find_option(seg, hlen, 8);
	return o != NULL && o[1] == 10 ? o : NULL;
}

/* Is this older than what the peer has sent already (PAWS)? */
static int stale(const struct ls_tcp_conn *c, uint32_t tsval, ls_time_t now)
{
	return SEQ_LT(tsval, c->ts_recent) &&
	       now - c->ts_recent_at <= TS_MAX_IDLE;
}

/*
 * RFC 7323 section 4.3: keep the value to echo from a segment that is no
 * older and does not start beyond the last acknowledgement we sent.
 */
static void note_timestamp(struct ls_tcp_conn *c, const unsigned char *seg,
			   size_t hlen, ls_time_t now)
{
	const unsigned char *o = timestamp(c, seg, hlen);

	if (o != NULL && !SEQ_GT(get32(seg + 4), c->ack_sent) &&
	    !stale(c, get32(o + 2), now)) {
		c->ts_recent = get32(o + 2);
		c->ts_recent_at = now;
	}
}

/* Record the SACK blocks.  Returns 1 if any told us something new. */
static int sack_input(struct ls_tcp_conn *c, const unsigned char *seg,
		      size_t hlen)
{
	const unsigned char *o = find_option(seg, hlen, 5);
	uint32_t start, end, top;
	unsigned int i;
	int news = 0;

	if (!c->sack_ok || o == NULL || o[1] < 10 || (o[1] - 2) % 8 != 0)
		return 0;
	top = c->snd_nxt - (c->fin_sent ? 1u : 0u);
	for (i = 2; i < o[1]; i += 8) {
		start = get32(o + i);
		end = get32(o + i + 4);
		/* Only data that is in flight. */
		if (SEQ_GT(start, c->snd_una) && SEQ_GT(end, start) &&
		    !SEQ_GT(end, top))
			news |= ls_tcp_sack_add(c, start, end);
	}
	return news;
}

/*
 * In-order data arrived.  Hold the ACK back, unless two full segments
 * are now waiting for one, or half of a small receive buffer.  After a
 * loss every ACK counts, so none is held back for a while.
 */
static void ack_later(struct ls_netif *nif, struct ls_tcp_conn *c, size_t dlen,
		      ls_time_t now)
{
	size_t limit;

	if (dlen > c->rcv_mss)
		c->rcv_mss = dlen;
	limit = 2 * (c->rcv_mss > DEFAULT_MSS ? c->rcv_mss : DEFAULT_MSS);
	if (limit > LS_TCP_WINDOW / 2)
		limit = LS_TCP_WINDOW / 2;
	if (c->quickacks > 0) {
		c->quickacks--;
		ls_tcp_send_ack(nif, c, now);
	} else if ((size_t)(c->rcv_nxt - c->ack_sent) >= limit) {
		ls_tcp_send_ack(nif, c, now);
	} else if (!c->ack_pending) {
		c->ack_pending = 1;
		c->ack_due = now + LS_TCP_DELACK;
	}
}

/* Both SYNs are acknowledged.  window is in bytes. */
static void established(struct ls_tcp_conn *c, uint32_t seq, uint32_t ack,
			unsigned int window, ls_time_t now)
{
	c->state = LS_TCP_ESTABLISHED;
	c->snd_una = ack;
	c->snd_wnd = window;
	c->max_wnd = window;
	c->snd_wl1 = seq;
	c->snd_wl2 = ack;
	c->retries = 0;
	c->ka_timer = now;
	ls_tcp_cc_init(c);
	ls_tcp_rtt_end(c, now);
}

/* Did a handler free the connection, and perhaps reuse its slot? */
static int gone(const struct ls_tcp_conn *c, uint32_t serial)
{
	return c->state == LS_TCP_FREE || c->serial != serial;
}

/* The peer's SYN-ACK: we are connected, and it needs our ACK. */
static void connected(struct ls_netif *nif, struct ls_tcp_conn *c,
		      const unsigned char *seg, ls_time_t now)
{
	uint32_t serial = c->serial;

	/* The window on a SYN is never scaled. */
	established(c, get32(seg + 4), get32(seg + 8), get16(seg + 14), now);
	ls_tcp_send_ack(nif, c, now);
	c->handler(nif, c, LS_TCP_CONNECTED, now, c->ctx);
	if (!gone(c, serial))
		ls_tcp_output(nif, c, now);
}

static void syn_sent_input(struct ls_netif *nif, struct ls_tcp_conn *c,
			   const unsigned char *seg, size_t hlen, ls_time_t now)
{
	unsigned int flags = seg[13];
	uint32_t seq = get32(seg + 4);
	uint32_t ack = get32(seg + 8);

	if ((flags & ACK) && ack != c->snd_nxt) {
		if (!(flags & RST))
			ls_tcp_send_rst(nif, c->ip, c->local_port, c->port, ack,
					0, RST, now);
		return;
	}
	if (flags & RST) {
		if (flags & ACK) {
			c->error = LS_TCP_REFUSED;
			ls_tcp_destroy(nif, c, now);
		}
		return;
	}
	if (!(flags & SYN) || (!(flags & ACK) && (flags & FIN)))
		return;

	c->rcv_nxt = seq + 1; /* data on a SYN is sent again */
	syn_options(c, seg, hlen, now);
	ls_tcp_pmtu_start(nif, c, now);
	if (flags & ACK) {
		connected(nif, c, seg, now);
		return;
	}
	/* Both ends sent a SYN (RFC 9293 section 3.5). */
	c->state = LS_TCP_SYN_RCVD;
	c->rtt_timing = 0; /* our sequence number is sent again */
	ls_tcp_send_synack(nif, c, now);
}

/* A segment that belongs to no connection. */
static void unknown(struct ls_netif *nif, const unsigned char *src,
		    const unsigned char *seg, size_t hlen, size_t dlen,
		    ls_time_t now)
{
	unsigned int sport = get16(seg);
	unsigned int dport = get16(seg + 2);
	unsigned int flags = seg[13];
	uint32_t seq = get32(seg + 4);
	struct ls_tcp_listener *l = ls_tcp_listener(nif, dport);
	struct ls_tcp_conn *c;

	if (flags & RST)
		return;
	if (flags & ACK) {
		ls_tcp_send_rst(nif, src, dport, sport, get32(seg + 8), 0, RST,
				now);
		return;
	}
	if (l == NULL) {
		seq += (uint32_t)dlen + !!(flags & SYN) + !!(flags & FIN);
		ls_tcp_send_rst(nif, src, dport, sport, 0, seq, RST | ACK, now);
		return;
	}
	if (!(flags & SYN) || (flags & FIN))
		return;
	c = ls_tcp_new_conn(nif);
	if (c == NULL)
		return; /* full: the peer will try again */

	memset(c, 0, sizeof(*c));
	c->state = LS_TCP_SYN_RCVD;
	c->serial = ++nif->tcp_serial;
	memcpy(c->ip, src, 4);
	c->port = sport;
	c->local_port = dport;
	c->rcv_nxt = seq + 1;
	c->snd_una = ls_tcp_isn(nif, dport, src, sport, now);
	c->snd_nxt = c->snd_una + 1;
	c->ts_offset = ls_tcp_ts_offset(nif, dport, src, sport);
	syn_options(c, seg, hlen, now);
	ls_tcp_pmtu_start(nif, c, now);
	c->rto = LS_TCP_INIT_RTO;
	ls_tcp_rtt_begin(c, c->snd_nxt, now);
	c->handler = l->handler;
	c->ctx = l->ctx;
	ls_tcp_send_synack(nif, c, now);
}

void ls_tcp_input(struct ls_netif *nif, const unsigned char *src,
		  const unsigned char *seg, size_t len, ls_time_t now)
{
	struct ls_tcp_conn *c = NULL;
	const unsigned char *ts;
	unsigned int sport, dport, flags;
	uint32_t seq, ack, end, edge;
	size_t hlen, dlen;
	int i, fin, need_ack = 0, peer_closed = 0, got_data = 0;
	int news, dup;
	size_t held = 0;
	uint32_t serial;
	size_t window, space, freed = 0;

	if (len < LS_TCP_HDR_LEN || len > MAX_SEG)
		return;
	hlen = (size_t)(seg[12] >> 4) * 4;
	if (hlen < LS_TCP_HDR_LEN || hlen > len)
		return;
	if (ls_checksum_pseudo(src, nif->ip, LS_IP_P_TCP, seg, len) != 0)
		return;
	sport = get16(seg);
	dport = get16(seg + 2);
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

	serial = c->serial;

	if (c->state == LS_TCP_SYN_SENT) {
		syn_sent_input(nif, c, seg, hlen, now);
		return;
	}

	/* Our SYN-ACK was lost and the peer repeated its SYN. */
	if (c->state == LS_TCP_SYN_RCVD && (flags & (SYN | ACK | RST)) == SYN &&
	    seq + 1 == c->rcv_nxt) {
		c->rtt_timing = 0;
		ls_tcp_send_synack(nif, c, now);
		return;
	}

	/*
	 * After a simultaneous open the peer's SYN-ACK starts before the
	 * window, so it is checked here.
	 */
	if (c->state == LS_TCP_SYN_RCVD && c->active &&
	    (flags & (SYN | ACK | RST)) == (SYN | ACK) &&
	    seq + 1 == c->rcv_nxt) {
		if (get32(seg + 8) != c->snd_nxt)
			ls_tcp_send_rst(nif, src, dport, sport, get32(seg + 8),
					0, RST, now);
		else {
			note_timestamp(c, seg, hlen, now);
			connected(nif, c, seg, now);
		}
		return;
	}

	/*
	 * RFC 7323: once negotiated, a segment without a timestamp is
	 * dropped, and one with an old timestamp is only acknowledged.
	 * Resets are exempt; a SYN gets its challenge ACK below.
	 */
	if (c->ts_ok && !(flags & (SYN | RST))) {
		ts = timestamp(c, seg, hlen);
		if (ts == NULL)
			return;
		if (stale(c, get32(ts + 2), now)) {
			ls_tcp_send_ack(nif, c, now);
			return;
		}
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
				c->timer = now; /* our last ACK was lost */
			if (dlen > 0)
				c->quickacks = LS_TCP_QUICKACKS;
			ls_tcp_send_ack(nif, c, now);
		}
		return;
	}

	/* RFC 5961: only an exact RST or a fresh ACK is trusted. */
	if (flags & RST) {
		if (seq == c->rcv_nxt) {
			c->error = c->state == LS_TCP_SYN_RCVD && c->active
					   ? LS_TCP_REFUSED
					   : LS_TCP_RESET;
			ls_tcp_destroy(nif, c, now);
		} else {
			ls_tcp_send_ack(nif, c, now);
		}
		return;
	}
	if (flags & SYN) {
		ls_tcp_send_ack(nif, c, now);
		return;
	}
	if (!(flags & ACK))
		return;
	/* The peer is there. */
	c->ka_timer = now;
	c->ka_probes = 0;
	/* Before any answer, which should echo it. */
	note_timestamp(c, seg, hlen, now);

	/* Not a SYN, so scaled. */
	window = (size_t)get16(seg + 14) << c->snd_shift;
	if (c->state == LS_TCP_SYN_RCVD) {
		if (ack != c->snd_nxt) {
			ls_tcp_send_rst(nif, src, dport, sport, ack, 0, RST,
					now);
			return;
		}
		established(c, seq, ack, (unsigned int)window, now);
		c->handler(nif, c, c->active ? LS_TCP_CONNECTED : LS_TCP_ACCEPT,
			   now, c->ctx);
		if (gone(c, serial))
			return;
	} else {
		/*
		 * RFC 5961 section 5: an ACK for data not yet sent, or
		 * older than any window we were offered, is not believed.
		 */
		if (SEQ_GT(ack, c->snd_nxt) ||
		    SEQ_LT(ack, c->snd_una - c->max_wnd)) {
			ls_tcp_send_ack(nif, c, now);
			return;
		}
		if (SEQ_GT(ack, c->snd_una)) {
			freed = (size_t)(ack - c->snd_una);
			if (freed > c->snd_len)
				freed = c->snd_len; /* the FIN */
			c->snd_len -= freed;
			c->snd_head = (c->snd_head + freed) % LS_TCP_SNDBUF;
			c->snd_una = ack;
			ls_tcp_sack_trim(c);
			c->timer = now;
			c->retries = 0;
			c->dupacks = 0;
			ts = timestamp(c, seg, hlen);
			if (ts != NULL)
				ls_tcp_rtt_echo(c, get32(ts + 6), now);
			else
				ls_tcp_rtt_end(c, now);
			if (c->probe_size != 0 &&
			    !SEQ_LT(ack, c->probe_seq + c->probe_size -
						 ls_tcp_overhead(c)))
				ls_tcp_probe_ok(nif, c, now);
			ls_tcp_bh_ack(nif, c, now);
			if (ls_tcp_cc_ack(c, (unsigned int)freed))
				ls_tcp_retransmit(nif, c, now);
		}
		news = ack == c->snd_una && sack_input(c, seg, hlen);
		/* With SACK, a duplicate is one that reports more. */
		dup = c->sack_ok ? news
				 : dlen == 0 && !fin && window == c->snd_wnd;
		if (freed == 0 && ack == c->snd_una && dup &&
		    c->snd_una != c->snd_nxt) {
			if (window == 0) {
				/* Not a sign of loss. */
			} else if (c->probe_size != 0 &&
				   c->snd_una == c->probe_seq) {
				/* The probe is the segment missing. */
				if (++c->dupacks == 3)
					ls_tcp_probe_lost(nif, c, now);
			} else if (c->sack_ok) {
				c->dupacks++;
			} else if (ls_tcp_cc_dupack(c)) {
				/* Something older was lost. */
				ls_tcp_probe_cancel(c, now);
				ls_tcp_retransmit(nif, c, now);
			}
		}
		/* Three duplicates, or enough reported beyond a gap. */
		if (c->sack_ok && c->recovery == LS_TCP_REC_NONE &&
		    !SEQ_LT(c->snd_una, c->recover) &&
		    c->snd_una != c->snd_nxt &&
		    !(c->probe_size != 0 && c->snd_una == c->probe_seq) &&
		    (c->dupacks >= 3 || ls_tcp_sack_lost(c, c->snd_una))) {
			ls_tcp_probe_cancel(c, now);
			ls_tcp_sack_start(nif, c, now);
		}
		if (!SEQ_LT(ack, c->snd_una) &&
		    (SEQ_LT(c->snd_wl1, seq) ||
		     (c->snd_wl1 == seq && !SEQ_LT(ack, c->snd_wl2)))) {
			c->snd_wnd = (unsigned int)window;
			if (c->snd_wnd > c->max_wnd)
				c->max_wnd = c->snd_wnd;
			c->snd_wl1 = seq;
			c->snd_wl2 = ack;
		}
		if (window == 0)
			c->retries = 0; /* alive, just not reading */
	}

	if (c->fin_sent && c->snd_una == c->snd_nxt) {
		if (c->state == LS_TCP_FIN_WAIT_1) {
			c->state = LS_TCP_FIN_WAIT_2;
			c->timer = now;
		} else if (c->state == LS_TCP_CLOSING) {
			ls_tcp_enter_time_wait(nif, c, now);
			return;
		} else if (c->state == LS_TCP_LAST_ACK) {
			ls_tcp_destroy(nif, c, now);
			return;
		}
	}

	if ((dlen > 0 || fin) && SEQ_GT(seq, c->rcv_nxt)) {
		/* A gap.  Hold the data; a FIN here is sent again. */
		size_t off = (size_t)(seq - c->rcv_nxt);

		if (c->state == LS_TCP_ESTABLISHED && off < space) {
			size_t n = dlen < space - off ? dlen : space - off;

			if (n > 0) {
				ls_tcp_ring_put(c->rcvbuf, LS_TCP_WINDOW,
						c->rcv_head, c->rcv_len + off,
						seg + hlen, n);
				ooo_add(c, seq, seq + (uint32_t)n);
			}
		}
		c->quickacks = LS_TCP_QUICKACKS;
		ls_tcp_send_ack(nif, c, now); /* ask for what is missing */
	} else if ((dlen > 0 || fin) && (c->state == LS_TCP_ESTABLISHED ||
					 c->state == LS_TCP_FIN_WAIT_1 ||
					 c->state == LS_TCP_FIN_WAIT_2)) {
		/* Skip what we have and cut what does not fit. */
		size_t skip = (size_t)(c->rcv_nxt - seq);
		/* A repeat or a filled gap is acknowledged at once. */
		int now_please = skip > 0 || c->ooo_count > 0;

		if (now_please)
			c->quickacks = LS_TCP_QUICKACKS;
		dlen -= skip;
		if (dlen > space) {
			dlen = space;
			fin = 0;
			now_please = 1;
		}
		/* After ls_tcp_close nobody reads, so data is dropped. */
		if (dlen > 0 && c->state == LS_TCP_ESTABLISHED) {
			ls_tcp_ring_put(c->rcvbuf, LS_TCP_WINDOW, c->rcv_head,
					c->rcv_len, seg + hlen + skip, dlen);
			c->rcv_len += dlen;
			got_data = 1;
		}
		c->rcv_nxt += (uint32_t)dlen;
		ooo_merge(c);
		/* So is a FIN, and data that nobody will read. */
		if (now_please || fin || !got_data)
			need_ack = 1;
		else
			held = dlen;

		if (fin) {
			c->rcv_nxt++;
			if (c->state == LS_TCP_ESTABLISHED) {
				c->state = LS_TCP_CLOSE_WAIT;
				peer_closed = 1;
			} else if (c->state == LS_TCP_FIN_WAIT_1) {
				c->state = LS_TCP_CLOSING;
			} else {
				ls_tcp_send_ack(nif, c, now);
				ls_tcp_enter_time_wait(nif, c, now);
				return;
			}
		}
	}
	if (need_ack)
		ls_tcp_send_ack(nif, c, now);
	else if (held)
		ack_later(nif, c, held, now);

	/* Callbacks last: they may send, close or abort. */
	if (freed && c->handler != NULL)
		c->handler(nif, c, LS_TCP_SENT, now, c->ctx);
	if (got_data && !gone(c, serial) && c->handler != NULL)
		c->handler(nif, c, LS_TCP_DATA, now, c->ctx);
	if (peer_closed && !gone(c, serial) && c->handler != NULL)
		c->handler(nif, c, LS_TCP_PEER_CLOSED, now, c->ctx);
	if (!gone(c, serial))
		ls_tcp_output(nif, c, now);
}
