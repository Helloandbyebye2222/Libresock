/*
 * libresock - TCP (RFC 9293)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_TCP_H
#define LIBRESOCK_TCP_H

#include <stddef.h>
#include <stdint.h>
#include "libresock/time.h"

#define LS_IP_P_TCP    6
#define LS_TCP_HDR_LEN 20
/*
 * The connection table and buffer sizes may be set at compile time, for
 * the library and the programs using it alike.
 */
#ifndef LS_TCP_CONNS
#define LS_TCP_CONNS 16
#endif
#define LS_TCP_LISTENERS 8
/*
 * Incoming handshakes not yet completed are held apart from the
 * connections.  The first LS_TCP_SYNS places are never taken from their
 * owners.  Later ones go to a rolling queue, with SYN cookies as sequence
 * numbers, where a new SYN may replace any of them: the cookie still
 * lets the peer's ACK through.  Both must be at least 1.
 */
#ifndef LS_TCP_SYNS
#define LS_TCP_SYNS 256
#endif
#ifndef LS_TCP_ROLLING_SYNS
#define LS_TCP_ROLLING_SYNS 256
#endif
#define LS_TCP_ALL_SYNS	   (LS_TCP_SYNS + LS_TCP_ROLLING_SYNS)
#define LS_TCP_SYN_RETRIES 5	  /* times a SYN-ACK is sent again */
#define LS_TCP_COOKIE_SLOT 64000  /* ms; a cookie lasts one or two */
#define LS_TCP_PMTUS	   16	  /* remembered paths */
#define LS_TCP_PROBE_WAIT  600000 /* before trying a larger size again */
#define LS_TCP_PROBE_GAP   5000	  /* after a probe was not answered */
#define LS_TCP_PROBE_STEP  32	  /* close enough: stop searching */
#define LS_TCP_BH_TRY	   2	  /* timeouts before trying small segments */
#define LS_TCP_BH_GIVE_UP  5	  /* timeouts before blaming something else */
#define LS_TCP_SECRET_LEN  16
#define LS_TCP_EPHEMERAL   49152 /* first local port for connect */
#define LS_TCP_MSS	   1460
#ifndef LS_TCP_WINDOW
#define LS_TCP_WINDOW 65536 /* receive buffer */
#endif
#ifndef LS_TCP_SNDBUF
#define LS_TCP_SNDBUF 65536
#endif
#if LS_TCP_WINDOW > 1048576 || LS_TCP_SNDBUF > 1048576
#error "TCP buffers are limited to 1 MiB, the largest congestion window"
#endif
#if LS_TCP_WINDOW < 1460 || LS_TCP_SNDBUF < 1460
#error "TCP buffers must hold a full segment"
#endif
/* Our window scale shift (RFC 7323): the smallest that fits 16 bits. */
#if LS_TCP_WINDOW <= 65535
#define LS_TCP_WSCALE 0
#elif LS_TCP_WINDOW >> 1 <= 65535
#define LS_TCP_WSCALE 1
#elif LS_TCP_WINDOW >> 2 <= 65535
#define LS_TCP_WSCALE 2
#elif LS_TCP_WINDOW >> 3 <= 65535
#define LS_TCP_WSCALE 3
#elif LS_TCP_WINDOW >> 4 <= 65535
#define LS_TCP_WSCALE 4
#else
#define LS_TCP_WSCALE 5
#endif
#define LS_TCP_OOO     16 /* separate out-of-order ranges held */
#define LS_TCP_SACKS   16 /* ranges the peer reported holding */
#define LS_TCP_RETRIES 10
/* Retransmission timeout (RFC 6298), in milliseconds. */
#define LS_TCP_INIT_RTO 1000
#define LS_TCP_MIN_RTO	200 /* below the RFC's 1 s, as Linux does */
#define LS_TCP_MAX_RTO	16000
/*
 * How long an ACK may wait for data to carry it, in milliseconds.  Well
 * below LS_TCP_MIN_RTO, so that the peer does not resend meanwhile.
 */
#define LS_TCP_DELACK 100
/* Segments acknowledged one by one after a sign of loss. */
#ifndef LS_TCP_QUICKACKS
#define LS_TCP_QUICKACKS 64
#endif
/* Keepalive: time between probes, and how many may go unanswered. */
#define LS_TCP_KA_INTERVAL 75000
#define LS_TCP_KA_PROBES   9
#define LS_TCP_LINGER	   60000 /* also the FIN-WAIT-2 limit */

enum ls_tcp_state {
	LS_TCP_FREE,
	LS_TCP_SYN_SENT,
	LS_TCP_SYN_RCVD,
	LS_TCP_ESTABLISHED,
	LS_TCP_FIN_WAIT_1,
	LS_TCP_FIN_WAIT_2,
	LS_TCP_CLOSE_WAIT,
	LS_TCP_CLOSING,
	LS_TCP_LAST_ACK,
	LS_TCP_TIME_WAIT
};

enum ls_tcp_event {
	LS_TCP_ACCEPT,	    /* an incoming handshake completed */
	LS_TCP_CONNECTED,   /* ls_tcp_connect succeeded */
	LS_TCP_DATA,	    /* data is waiting: call ls_tcp_recv */
	LS_TCP_SENT,	    /* send buffer space became free */
	LS_TCP_PEER_CLOSED, /* the peer sent FIN; call ls_tcp_close */
	LS_TCP_CLOSED	    /* last event; forget the connection */
};

/* Why a connection ended, valid during LS_TCP_CLOSED. */
enum ls_tcp_error {
	LS_TCP_OK,	   /* closed normally, or by us */
	LS_TCP_REFUSED,	   /* our SYN was answered with a reset */
	LS_TCP_RESET,	   /* the peer reset an open connection */
	LS_TCP_TIMED_OUT,  /* too many retransmissions */
	LS_TCP_ADDR_LOST,  /* our address is gone */
	LS_TCP_UNREACHABLE /* ICMP said the peer cannot be reached */
};

struct ls_netif;
struct ls_tcp_conn;

typedef void (*ls_tcp_handler)(struct ls_netif *nif, struct ls_tcp_conn *c,
			       enum ls_tcp_event event, ls_time_t now,
			       void *ctx);

struct ls_tcp_listener {
	unsigned int port; /* 0 means the slot is free */
	ls_tcp_handler handler;
	void *ctx;
};

/*
 * A SYN we answered and whose handshake is not complete: what the SYN
 * said, and our SYN-ACK's retransmission.
 */
struct ls_tcp_syn {
	int used;
	unsigned char ip[4];
	unsigned int port, local_port;
	uint32_t iss, irs; /* our first sequence number and the peer's */
	unsigned int peer_mss;
	int sack_ok, wscale_ok, ts_ok;
	unsigned int snd_shift;
	uint32_t ts_recent;
	ls_time_t ts_recent_at;
	ls_time_t timer; /* when the SYN-ACK last went */
	int sent;	 /* times it went */
	int retries;	 /* of those, after a timeout */
};

/* Data received beyond a gap: sequence numbers [start, end). */
struct ls_tcp_range {
	uint32_t start, end;
};

/* A path that could not carry full-sized segments. */
struct ls_tcp_pmtu {
	int used;
	unsigned char ip[4]; /* destination */
	unsigned int mss;    /* what fits */
	ls_time_t updated;   /* the last reduction */
};

struct ls_tcp_conn {
	enum ls_tcp_state state;
	uint32_t serial; /* tells one use of this slot from the next */
	/* Keepalive (RFC 9293 section 3.8.4). */
	ls_time_t ka_idle;  /* silence before the first probe; 0: off */
	ls_time_t ka_timer; /* when we last heard or probed */
	unsigned int ka_probes;
	enum ls_tcp_error error;
	/* ICMP reported trouble since the peer last answered. */
	int soft_error;
	unsigned char ip[4]; /* peer address */
	unsigned int port, local_port;
	uint32_t snd_una, snd_nxt; /* oldest unacked, next to send */
	uint32_t rcv_nxt;	   /* next expected from the peer */
	/* Delayed ACK (RFC 9293 section 3.8.6.3). */
	uint32_t ack_sent; /* the last acknowledgement we sent */
	int ack_pending;   /* an ACK is being held back */
	ls_time_t ack_due; /* when it must go */
	size_t rcv_mss;	   /* the largest segment the peer has sent */
	int quickacks;	   /* segments still to acknowledge at once */
	/* Nagle's algorithm (RFC 9293 section 3.7.4). */
	int nodelay;
	uint32_t snd_sml;      /* the end of the last small segment sent */
	unsigned int mss;      /* the size we send now */
	unsigned int peer_mss; /* the peer's limit */
	/* Probing for a larger MSS (RFC 4821). */
	unsigned int probe_size; /* of the probe in flight; 0: none */
	unsigned int probe_bad;	 /* smallest size that failed, or 0 */
	unsigned int probe_hint; /* size a router suggested, or 0 */
	unsigned int bh_mss;	 /* MSS before a black hole trial, or 0 */
	uint32_t probe_seq;	 /* where the probe starts */
	ls_time_t probe_from;	 /* probe again once probe_wait */
	ls_time_t probe_wait;	 /* has passed since probe_from */
	ls_time_t timer;	 /* last transmission or activity */
	int retries;
	unsigned int rto;	   /* current timeout, ms */
	unsigned int srtt, rttvar; /* smoothed estimate; 0: none yet */
	int rtt_timing;		   /* a segment is being timed */
	uint32_t rtt_seq;	   /* it is acked once snd_una reaches this */
	ls_time_t rtt_start;
	ls_tcp_handler handler; /* NULL once CLOSED was reported */
	void *ctx;
	uint32_t snd_wl1, snd_wl2; /* last window update */
	unsigned int snd_wnd;	   /* the peer's window */
	unsigned int max_wnd;	   /* the largest it has offered */
	int fin_pending, fin_sent, dupacks;
	int active; /* opened by ls_tcp_connect, not a listener */
	/* Timestamps (RFC 7323): used only if ts_ok. */
	int ts_ok;
	uint32_t ts_offset;	/* added to our clock */
	uint32_t ts_recent;	/* the peer's value that we echo */
	ls_time_t ts_recent_at; /* when it was last set */
	/* Window scaling: the peer's shift applies only if wscale_ok. */
	int wscale_ok;
	unsigned int snd_shift;
	/* Congestion control (RFC 5681), in bytes. */
	unsigned int cwnd, ssthresh;
	unsigned int syn_tx;	 /* times our SYN left */
	ls_time_t last_send;	 /* when data was last sent */
	int recovery;		 /* LS_TCP_REC_*: repairing a loss */
	uint32_t recover;	 /* snd_nxt when it was noticed */
	unsigned int limited;	 /* bytes sent by limited transmit */
	size_t snd_len, rcv_len; /* bytes held in the buffers */
	int ooo_count;
	struct ls_tcp_range ooo[LS_TCP_OOO]; /* most recent first */
	/* Selective acknowledgement (RFC 2018 and RFC 6675). */
	int sack_ok;	  /* both SYNs permitted it */
	int sacked_count; /* what the peer holds, in order */
	struct ls_tcp_range sacked[LS_TCP_SACKS];
	uint32_t high_rxt; /* resent up to here in this recovery */
	/* Ring buffers.  snd_head holds snd_una, rcv_head the next to read. */
	size_t snd_head, rcv_head;
	unsigned char sndbuf[LS_TCP_SNDBUF];
	unsigned char rcvbuf[LS_TCP_WINDOW];
};

/*
 * Set the key for initial sequence numbers: LS_TCP_SECRET_LEN bytes from
 * a cryptographically secure source.  Call after ls_netif_init; until
 * then ls_tcp_listen and ls_tcp_connect fail.
 */
void ls_tcp_set_secret(struct ls_netif *nif, const unsigned char *secret);

/* Accept connections on port.  Returns 0 or -1. */
int ls_tcp_listen(struct ls_netif *nif, unsigned int port,
		  ls_tcp_handler handler, void *ctx);

/*
 * Stop listening, and reset handshakes not yet accepted.  Accepted
 * connections stay.  Returns 0, or -1 if nothing listens on port.
 */
int ls_tcp_unlisten(struct ls_netif *nif, unsigned int port, ls_time_t now);

/*
 * Open a connection to ip:port, on the local network or through the
 * gateway.  Returns the connection, or NULL if no secret is set, the
 * address or port is invalid, or the table is full.  The route is not
 * checked: without one nothing is sent, and the attempt fails later.
 * ls_ip_next_hop tells beforehand.  The handler is never called from
 * inside this function: it later gets LS_TCP_CONNECTED, or
 * LS_TCP_CLOSED with c->error saying why.  ls_tcp_close before then
 * gives up.
 */
struct ls_tcp_conn *ls_tcp_connect(struct ls_netif *nif,
				   const unsigned char *ip, unsigned int port,
				   ls_tcp_handler handler, void *ctx,
				   ls_time_t now);

/* Queue data for sending.  Returns how many bytes were accepted. */
size_t ls_tcp_send(struct ls_netif *nif, struct ls_tcp_conn *c,
		   const unsigned char *data, size_t len, ls_time_t now);

/*
 * Nagle's algorithm is on for every new connection: a segment smaller
 * than the MSS waits while an earlier small one is unacknowledged.  A
 * non-zero nodelay switches it off and sends what was held.
 */
void ls_tcp_set_nodelay(struct ls_netif *nif, struct ls_tcp_conn *c,
			int nodelay, ls_time_t now);

/* Free space in the send buffer. */
size_t ls_tcp_send_space(const struct ls_tcp_conn *c);

/* Take up to len received bytes.  Returns how many were copied. */
size_t ls_tcp_recv(struct ls_netif *nif, struct ls_tcp_conn *c,
		   unsigned char *buf, size_t len, ls_time_t now);

/* Send FIN after any queued data.  Does nothing if already closing. */
void ls_tcp_close(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now);

/* Handle a TCP segment (the IPv4 payload) received from src. */
void ls_tcp_input(struct ls_netif *nif, const unsigned char *src,
		  const unsigned char *seg, size_t len, ls_time_t now);

/*
 * A router could not forward a packet of ours.  quote is the start of that
 * packet, from its IPv4 header, and mtu is what the router reported (0 if
 * it did not say).  Called by the ICMP code.
 */
void ls_tcp_frag_needed(struct ls_netif *nif, const unsigned char *quote,
			size_t len, unsigned int mtu, ls_time_t now);

/*
 * ICMP "destination unreachable" or "time exceeded" for a segment of
 * ours, sent to dst.  seg holds at least the first 8 bytes of its TCP
 * header.  refused is set for port and protocol unreachable, which end a
 * connection attempt with error; anything else is only noted.  Called by
 * the ICMP code.
 */
void ls_tcp_unreachable(struct ls_netif *nif, const unsigned char *dst,
			const unsigned char *seg, int refused,
			enum ls_tcp_error error, ls_time_t now);

/*
 * Keepalive, off by default.  After idle ms without a word from the
 * peer, probe it; if LS_TCP_KA_PROBES probes go unanswered, close with
 * LS_TCP_TIMED_OUT.  0 turns it off.  RFC 9293 asks that a default
 * idle time be no less than two hours.
 */
void ls_tcp_set_keepalive(struct ls_tcp_conn *c, ls_time_t idle, ls_time_t now);

/*
 * Reset a connection and free it at once, discarding unsent and unread
 * data.  CLOSED is reported, with LS_TCP_OK, before this returns.  Safe
 * to call from a handler.
 */
void ls_tcp_abort(struct ls_netif *nif, struct ls_tcp_conn *c, ls_time_t now);

/* Send the peer of every connection a reset, without dropping any. */
void ls_tcp_reset_all(struct ls_netif *nif, ls_time_t now);

/* Drop every connection, sending nothing: our address is gone. */
void ls_tcp_abort_all(struct ls_netif *nif, ls_time_t now);

/*
 * Run timers.  Call at least every 50 ms: a delayed ACK leaves on the
 * first call after LS_TCP_DELACK.
 */
void ls_tcp_tick(struct ls_netif *nif, ls_time_t now);

#endif
