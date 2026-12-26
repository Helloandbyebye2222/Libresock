/*
 * libresock - TCP congestion control (RFC 5681)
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
	return (c->mss > 2190 ? 2 : c->mss > 1095 ? 3 : 4) * c->mss;
}

/* The connection is established: the MSS is now known. */
void ls_tcp_cc_init(struct ls_tcp_conn *c)
{
	/* One segment only, if our SYN had to be sent again. */
	c->cwnd = c->syn_tx > 1 ? c->mss : initial_window(c);
	c->ssthresh = CWND_MAX;
}

/* snd_una advanced by acked bytes. */
void ls_tcp_cc_ack(struct ls_tcp_conn *c, unsigned int acked)
{
	unsigned int add;

	if (c->cwnd < c->ssthresh) {	/* slow start */
		add = acked < c->mss ? acked : c->mss;
	} else {			/* congestion avoidance */
		add = c->mss * c->mss / c->cwnd;
		if (add == 0)
			add = 1;
	}
	c->cwnd += add;
	if (c->cwnd > CWND_MAX)
		c->cwnd = CWND_MAX;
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
