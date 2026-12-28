/*
 * libresock - what the TCP source files share; not a public header
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_TCP_INTERNAL_H
#define LIBRESOCK_TCP_INTERNAL_H

#include "libresock/ether.h"
#include "libresock/ip.h"
#include "libresock/tcp.h"

#define FIN 0x01
#define SYN 0x02
#define RST 0x04
#define PSH 0x08
#define ACK 0x10

#define SEQ_LT(a, b) ((int32_t)((a) - (b)) < 0)
#define SEQ_GT(a, b) SEQ_LT(b, a)

/* The peer's MSS when its SYN names none (RFC 9293). */
#define DEFAULT_MSS 536

/* Path MTU handling never takes the MSS below this. */
#define MIN_PMTU_MSS 536

#define LS_TCP_REC_NONE	   0
#define LS_TCP_REC_TIMEOUT 1
#define LS_TCP_REC_FAST	   2
#define LS_TCP_REC_SACK	   3
#define TS_LEN		   12 /* the timestamp option, padded */
/* After 24 days of silence the peer's clock may have wrapped (RFC 7323). */
#define TS_MAX_IDLE ((ls_time_t)24 * 86400 * 1000)
#define MAX_SEG	    (LS_ETH_MTU - LS_IP_HDR_LEN)

/*
 * Copy into or out of a ring buffer, starting off bytes after head.
 * head is below size, and off + n is at most size.
 */
void ls_tcp_ring_put(unsigned char *ring, size_t size, size_t head, size_t off,
		     const unsigned char *src, size_t n);
void ls_tcp_ring_get(const unsigned char *ring, size_t size, size_t head,
		     size_t off, unsigned char *dst, size_t n);
uint32_t ls_tcp_isn(const struct ls_netif *nif, unsigned int lport,
		    const unsigned char *ip, unsigned int rport, ls_time_t now);
void ls_tcp_destroy(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now);
void ls_tcp_enter_time_wait(struct ls_netif *nif, struct ls_tcp_conn *c,
			    ls_time_t now);
struct ls_tcp_listener *ls_tcp_listener(struct ls_netif *nif,
					unsigned int port);
struct ls_tcp_conn *ls_tcp_new_conn(struct ls_netif *nif);
void ls_tcp_send_rst(struct ls_netif *nif, const unsigned char *dst,
		     unsigned int sport, unsigned int dport, uint32_t seq,
		     uint32_t ack, unsigned int flags, ls_time_t now);
void ls_tcp_send_ack(struct ls_netif *nif, struct ls_tcp_conn *c,
		     ls_time_t now);
/* An empty segment from just before snd_nxt, which asks for an ACK. */
void ls_tcp_send_probe(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now);
void ls_tcp_send_synack(struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now);
void ls_tcp_send_syn(struct ls_netif *nif, struct ls_tcp_conn *c,
		     ls_time_t now);
/* The SYN-ACK for a handshake that has no connection yet. */
void ls_tcp_send_half_synack(struct ls_netif *nif, const struct ls_tcp_syn *s,
			     ls_time_t now);
/* Read the options of a SYN into s. */
void ls_tcp_parse_syn(struct ls_tcp_syn *s, const unsigned char *seg,
		      size_t hlen, ls_time_t now);
/* Copy what a SYN said to its connection. */
void ls_tcp_take_syn(struct ls_tcp_conn *c, const struct ls_tcp_syn *s);
/* The option of this kind in a segment's header, or NULL. */
const unsigned char *ls_tcp_option(const unsigned char *seg, size_t hlen,
				   unsigned int kind);
/*
 * A segment that belongs to no connection.  If it completes a handshake,
 * returns the new connection, in SYN-RCVD, to take the segment in;
 * otherwise deals with it and returns NULL.
 */
struct ls_tcp_conn *ls_tcp_passive(struct ls_netif *nif,
				   const unsigned char *src,
				   const unsigned char *seg, size_t hlen,
				   size_t dlen, ls_time_t now);
void ls_tcp_syn_tick(struct ls_netif *nif, ls_time_t now);
/* Stop listening on port: reset the handshakes in progress. */
void ls_tcp_syn_unlisten(struct ls_netif *nif, unsigned int port,
			 ls_time_t now);
/* The MSS to start with towards ip, never above the peer's. */
unsigned int ls_tcp_pmtu_mss(const struct ls_netif *nif,
			     const unsigned char *ip, unsigned int peer_mss);
/* Choose a new connection's MSS and when it may first probe. */
void ls_tcp_pmtu_start(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now);
/* The MSS was just lowered: forget any search and wait. */
void ls_tcp_probe_reset(const struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now);
/* The size to probe with now, or 0 for none. */
unsigned int ls_tcp_probe_next(const struct ls_tcp_conn *c, ls_time_t now);
/* The probe in flight arrived. */
void ls_tcp_probe_ok(struct ls_netif *nif, struct ls_tcp_conn *c,
		     ls_time_t now);
/* Give up on the probe in flight without judging its size. */
void ls_tcp_probe_cancel(struct ls_tcp_conn *c, ls_time_t now);
/*
 * The probe in flight was too big: send its data again at the old size.
 * This is not congestion, so the window and the timeout stay.
 */
void ls_tcp_probe_lost(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now);
/*
 * Black hole detection, for paths that drop large packets silently.
 * Call on each timeout before resending, and when new data is acked.
 */
void ls_tcp_bh_timeout(struct ls_tcp_conn *c);
void ls_tcp_bh_ack(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now);
/* Remember that no more than mss fits on the way to ip. */
void ls_tcp_pmtu_lower(struct ls_netif *nif, const unsigned char *ip,
		       unsigned int mss, ls_time_t now);
void ls_tcp_cc_init(struct ls_tcp_conn *c);
/* Returns 1 if the oldest unacknowledged segment should be sent again. */
int ls_tcp_cc_ack(struct ls_tcp_conn *c, unsigned int acked);
void ls_tcp_cc_timeout(struct ls_tcp_conn *c);
/* Returns 1 if the oldest unacknowledged segment should be sent again. */
int ls_tcp_cc_dupack(struct ls_tcp_conn *c);
/* Start repairing a loss with what SACK told us. */
void ls_tcp_cc_sack_enter(struct ls_tcp_conn *c);
/*
 * The scoreboard.  ls_tcp_sack_add returns 1 if [start, end) told us
 * something new.  ls_tcp_sack_trim forgets what snd_una has passed.
 */
int ls_tcp_sack_add(struct ls_tcp_conn *c, uint32_t start, uint32_t end);
void ls_tcp_sack_trim(struct ls_tcp_conn *c);
/* Whether the unreported data at seq should be taken as lost. */
int ls_tcp_sack_lost(const struct ls_tcp_conn *c, uint32_t seq);
/* Data bytes thought to be in the network. */
size_t ls_tcp_sack_pipe(const struct ls_tcp_conn *c);
/*
 * The next range at or above seq that the peer has not reported, below
 * something it has.  Returns 0 if there is none.
 */
int ls_tcp_sack_hole(const struct ls_tcp_conn *c, uint32_t seq,
		     struct ls_tcp_range *hole);
/* Enter recovery and resend the first missing segment. */
void ls_tcp_sack_start(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now);
void ls_tcp_cc_idle(struct ls_tcp_conn *c, ls_time_t now);
void ls_tcp_rtt_begin(struct ls_tcp_conn *c, uint32_t end, ls_time_t now);
void ls_tcp_rtt_end(struct ls_tcp_conn *c, ls_time_t now);
/* Likewise, but measured from the timestamp the peer echoed. */
void ls_tcp_rtt_echo(struct ls_tcp_conn *c, uint32_t tsecr, ls_time_t now);
/* Where our timestamp clock starts for this connection. */
uint32_t ls_tcp_ts_offset(const struct ls_netif *nif, unsigned int lport,
			  const unsigned char *ip, unsigned int rport);
/* Option bytes in every segment, and the data that fits beside them. */
unsigned int ls_tcp_overhead(const struct ls_tcp_conn *c);
unsigned int ls_tcp_payload(const struct ls_tcp_conn *c);
void ls_tcp_output(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now);
void ls_tcp_retransmit(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now);

#endif
