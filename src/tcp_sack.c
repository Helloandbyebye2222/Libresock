/*
 * libresock - TCP: the SACK scoreboard (RFC 6675)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "tcp_internal.h"

int ls_tcp_sack_add(struct ls_tcp_conn *c, uint32_t start, uint32_t end)
{
	struct ls_tcp_range *r = c->sacked;
	int i = 0, j, n = c->sacked_count;

	/* r[i] to r[j - 1] touch the new range. */
	while (i < n && SEQ_LT(r[i].end, start))
		i++;
	if (i < n && !SEQ_GT(r[i].start, start) && !SEQ_LT(r[i].end, end))
		return 0;
	for (j = i; j < n && !SEQ_GT(r[j].start, end); j++) {
		if (SEQ_LT(r[j].start, start))
			start = r[j].start;
		if (SEQ_GT(r[j].end, end))
			end = r[j].end;
	}
	if (i == j) {
		/* A new entry.  When full, the highest one gives way. */
		if (n == LS_TCP_SACKS) {
			if (i == n)
				return 0;
			n--;
		}
		memmove(r + i + 1, r + i, (size_t)(n - i) * sizeof(*r));
		n++;
	} else {
		memmove(r + i + 1, r + j, (size_t)(n - j) * sizeof(*r));
		n -= j - i - 1;
	}
	r[i].start = start;
	r[i].end = end;
	c->sacked_count = n;
	return 1;
}

void ls_tcp_sack_trim(struct ls_tcp_conn *c)
{
	struct ls_tcp_range *r = c->sacked;

	while (c->sacked_count > 0 && !SEQ_GT(r[0].end, c->snd_una)) {
		c->sacked_count--;
		memmove(r, r + 1, (size_t)c->sacked_count * sizeof(*r));
	}
	if (c->sacked_count > 0 && SEQ_LT(r[0].start, c->snd_una))
		r[0].start = c->snd_una;
}

/* Three ranges above, or more than two segments of data. */
int ls_tcp_sack_lost(const struct ls_tcp_conn *c, uint32_t seq)
{
	size_t bytes = 0;
	int i, ranges = 0;

	for (i = 0; i < c->sacked_count; i++)
		if (SEQ_GT(c->sacked[i].start, seq)) {
			ranges++;
			bytes += c->sacked[i].end - c->sacked[i].start;
		}
	return ranges >= 3 || bytes > 2 * (size_t)ls_tcp_payload(c);
}

int ls_tcp_sack_hole(const struct ls_tcp_conn *c, uint32_t seq,
		     struct ls_tcp_range *hole)
{
	uint32_t start = c->snd_una;
	int i;

	for (i = 0; i < c->sacked_count; i++) {
		if (SEQ_GT(c->sacked[i].start, start) &&
		    SEQ_LT(seq, c->sacked[i].start)) {
			hole->start = SEQ_GT(seq, start) ? seq : start;
			hole->end = c->sacked[i].start;
			return 1;
		}
		start = c->sacked[i].end;
	}
	return 0;
}

size_t ls_tcp_sack_pipe(const struct ls_tcp_conn *c)
{
	uint32_t start = c->snd_una, stop;
	uint32_t end = c->snd_nxt - (c->fin_sent ? 1u : 0u);
	size_t pipe = 0;
	int i;

	/* Each gap counts if not lost, and again for what was resent. */
	for (i = 0; i <= c->sacked_count; i++) {
		stop = i < c->sacked_count ? c->sacked[i].start : end;
		if (SEQ_GT(stop, start)) {
			if (!ls_tcp_sack_lost(c, start))
				pipe += stop - start;
			if (SEQ_GT(c->high_rxt, start))
				pipe += (SEQ_LT(c->high_rxt, stop) ? c->high_rxt
								   : stop) -
					start;
		}
		if (i < c->sacked_count)
			start = c->sacked[i].end;
	}
	return pipe;
}
