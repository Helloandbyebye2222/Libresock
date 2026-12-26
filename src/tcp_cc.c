/*
 * libresock - TCP congestion control (RFC 5681), with NewReno (RFC 6582)
 * and limited transmit (RFC 3042)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include "tcp_internal.h"

/* Far more than we can ever have in flight; stops cwnd overflowing. */
#define CWND_MAX (1u << 20)

/* The initial window: 2 to 4 segments, depending on their size. */
static unsigned int initial_window(const struct ls_tcp_conn *c)
{
	return (ls_tcp_payload(c) > 2190   ? 2
		: ls_tcp_payload(c) > 1095 ? 3
					   : 4) *
	       ls_tcp_payload(c);
}

/* The connection is established: the MSS is now known. */
void ls_tcp_cc_init(struct ls_tcp_conn *c)
{
	/* One segment only, if our SYN had to be sent again. */
	c->cwnd = c->syn_tx > 1 ? ls_tcp_payload(c) : initial_window(c);
	c->ssthresh = CWND_MAX;
	c->recovery = LS_TCP_REC_NONE;
	c->recover = c->snd_una;
	c->limited = 0;
}

/* Half of what was in flight, but at least two segments (equation 4). */
static unsigned int half_flight(const struct ls_tcp_conn *c)
{
	/* Limited transmit data does not count (RFC 3042). */
	unsigned int flight = (unsigned int)(c->snd_nxt - c->snd_una);

	flight = flight > c->limited ? flight - c->limited : 0;

	return flight / 2 > 2 * ls_tcp_payload(c) ? flight / 2
						  : 2 * ls_tcp_payload(c);
}

/* The retransmission timer expired with data or a FIN outstanding. */
void ls_tcp_cc_timeout(struct ls_tcp_conn *c)
{
	/* Only the first timeout of a segment says something new. */
	if (c->retries == 1)
		c->ssthresh = half_flight(c);
	c->cwnd = ls_tcp_payload(c);
	c->recovery = LS_TCP_REC_TIMEOUT;
	c->recover = c->snd_nxt;
	c->dupacks = 0;
	c->limited = 0;
	/* The peer may discard what it reported (RFC 2018). */
	c->sacked_count = 0;
}

void ls_tcp_cc_sack_enter(struct ls_tcp_conn *c)
{
	c->ssthresh = half_flight(c);
	c->cwnd = c->ssthresh;
	c->recovery = LS_TCP_REC_SACK;
	c->recover = c->snd_nxt;
	c->limited = 0;
}

/* snd_una advanced by acked bytes. */
int ls_tcp_cc_ack(struct ls_tcp_conn *c, unsigned int acked)
{
	unsigned int add;
	int again = 0;

	c->limited = 0;
	if (c->recovery == LS_TCP_REC_NONE) {
		/* Keep up, so that old values never wrap round. */
		if (SEQ_GT(c->snd_una, c->recover))
			c->recover = c->snd_una;
	} else if (SEQ_LT(c->snd_una, c->recover)) {
		/* With SACK the scoreboard decides what to send. */
		if (c->recovery == LS_TCP_REC_SACK)
			return 0;
		again = 1; /* partial ACK: the next one is lost too */
		if (c->recovery == LS_TCP_REC_FAST) {
			/* Deflate by what left the network. */
			c->cwnd = c->cwnd > acked ? c->cwnd - acked : 0;
			if (acked >= ls_tcp_payload(c) ||
			    c->cwnd < ls_tcp_payload(c))
				c->cwnd += ls_tcp_payload(c);
			return again;
		}
	} else if (c->recovery == LS_TCP_REC_FAST ||
		   c->recovery == LS_TCP_REC_SACK) {
		c->recovery = LS_TCP_REC_NONE;
		c->cwnd = c->ssthresh;
		return 0;
	} else {
		c->recovery = LS_TCP_REC_NONE;
	}

	if (c->cwnd < c->ssthresh) { /* slow start */
		add = acked < ls_tcp_payload(c) ? acked : ls_tcp_payload(c);
	} else { /* congestion avoidance */
		add = ls_tcp_payload(c) * ls_tcp_payload(c) / c->cwnd;
		if (add == 0)
			add = 1;
	}
	c->cwnd += add;
	if (c->cwnd > CWND_MAX)
		c->cwnd = CWND_MAX;
	return again;
}

/* A duplicate ACK: a segment has left the network, but not the next one. */
int ls_tcp_cc_dupack(struct ls_tcp_conn *c)
{
	c->dupacks++;
	if (c->recovery == LS_TCP_REC_FAST) {
		if (c->cwnd < CWND_MAX)
			c->cwnd += ls_tcp_payload(c);
		return 0;
	}
	/*
	 * Three duplicates: the segment was probably lost.  Not while
	 * still repairing an earlier loss (RFC 6582).
	 */
	if (c->dupacks != 3 || c->recovery != LS_TCP_REC_NONE ||
	    SEQ_LT(c->snd_una, c->recover))
		return 0;
	c->ssthresh = half_flight(c);
	c->cwnd = c->ssthresh + 3 * ls_tcp_payload(c);
	c->recovery = LS_TCP_REC_FAST;
	c->recover = c->snd_nxt;
	return 1;
}

/*
 * About to send with nothing in flight.  After a pause longer than the
 * timeout the window says little about the network: shrink it.
 */
void ls_tcp_cc_idle(struct ls_tcp_conn *c, ls_time_t now)
{
	unsigned int iw = initial_window(c);

	if (c->last_send != 0 && now - c->last_send > c->rto && c->cwnd > iw)
		c->cwnd = iw;
}
