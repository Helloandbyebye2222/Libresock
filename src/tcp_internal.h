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

#define PSEUDO_LEN 12

/* Path MTU handling never takes the MSS below this. */
#define MIN_PMTU_MSS 536

#define LS_TCP_REC_NONE	   0
#define LS_TCP_REC_TIMEOUT 1
#define LS_TCP_REC_FAST	   2
#define MAX_SEG		   (LS_ETH_MTU - LS_IP_HDR_LEN)

uint32_t ls_tcp_isn(const struct ls_netif *nif, unsigned int lport,
		    const unsigned char *ip, unsigned int rport, ls_time_t now);
void ls_tcp_destroy(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now);
void ls_tcp_enter_time_wait(struct ls_netif *nif, struct ls_tcp_conn *c,
			    ls_time_t now);
struct ls_tcp_listener *ls_tcp_listener(struct ls_netif *nif,
					unsigned int port);
struct ls_tcp_conn *ls_tcp_new_conn(struct ls_netif *nif);
unsigned int ls_tcp_checksum(const unsigned char *src, const unsigned char *dst,
			     const unsigned char *seg, size_t len);
void ls_tcp_send_rst(struct ls_netif *nif, const unsigned char *dst,
		     unsigned int sport, unsigned int dport, uint32_t seq,
		     uint32_t ack, unsigned int flags, ls_time_t now);
void ls_tcp_send_ack(struct ls_netif *nif, const struct ls_tcp_conn *c,
		     ls_time_t now);
void ls_tcp_send_synack(struct ls_netif *nif, struct ls_tcp_conn *c,
			ls_time_t now);
void ls_tcp_send_syn(struct ls_netif *nif, struct ls_tcp_conn *c,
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
void ls_tcp_cc_idle(struct ls_tcp_conn *c, ls_time_t now);
void ls_tcp_rtt_begin(struct ls_tcp_conn *c, uint32_t end, ls_time_t now);
void ls_tcp_rtt_end(struct ls_tcp_conn *c, ls_time_t now);
void ls_tcp_output(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now);
void ls_tcp_retransmit(struct ls_netif *nif, struct ls_tcp_conn *c,
		       ls_time_t now);

#endif
