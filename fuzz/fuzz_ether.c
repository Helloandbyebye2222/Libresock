/*
 * libresock - fuzz target for Ethernet input
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdlib.h>
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/ip.h"
#include "bytes.h"

/*
 * The input is a list of records: a control byte, a 16-bit length and
 * that many bytes of frame.  The control byte says what to repair, so
 * that the fuzzer gets past the checks on addresses and checksums.
 */
#define FIX_MAC	 0x01 /* address the frame to us */
#define FIX_IP	 0x02 /* IPv4 header, addresses and checksum */
#define FIX_SUM	 0x04 /* ICMP, UDP or TCP checksum */
#define RELATIVE 0x08 /* TCP ports and numbers of a connection */
#define LATER	 0x10 /* let time pass first */

#define ECHO_PORT 7
#define PEER_PORT 1000

static const unsigned char our_mac[6] = { 0x02, 0, 0, 0, 0, 0x02 };
static const unsigned char peer_mac[6] = { 0x02, 0, 0, 0, 0, 0x01 };
static const unsigned char our_ip[4] = { 10, 0, 0, 2 };
static const unsigned char peer_ip[4] = { 10, 0, 0, 1 };

static struct ls_netif nif;
static uint32_t their_seq; /* from the last TCP segment we sent */

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

static int xmit(void *ctx, const unsigned char *frame, size_t len)
{
	(void)ctx;
	if (len >= 54 && get16(frame + 12) == LS_ETH_P_IP &&
	    frame[23] == LS_IP_P_TCP)
		their_seq = get32(frame + 38);
	return 0;
}

static void udp_echo(struct ls_netif *n, const struct ls_udp_peer *peer,
		     const unsigned char *data, size_t len, ls_time_t now,
		     void *ctx)
{
	(void)ctx;
	ls_udp_send(n, peer->ip, peer->local_port, peer->port, data, len, now);
}

static void udp_error(struct ls_netif *n, const struct ls_udp_peer *peer,
		      enum ls_udp_error error, ls_time_t now, void *ctx)
{
	(void)ctx;
	if (error == LS_UDP_HOST_UNREACHABLE)
		ls_udp_send(n, peer->ip, peer->local_port, peer->port, NULL, 0,
			    now);
}

static void tcp_echo(struct ls_netif *n, struct ls_tcp_conn *c,
		     enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	unsigned char buf[512];
	size_t len;

	(void)ctx;
	if (event == LS_TCP_CLOSED)
		return;
	while ((len = ls_tcp_recv(n, c, buf, sizeof(buf), now)) > 0)
		ls_tcp_send(n, c, buf, len, now);
	if (event == LS_TCP_PEER_CLOSED)
		ls_tcp_close(n, c, now);
}

/* Whether the peer offers timestamps in this run. */
static int timestamps;

/* A handshake segment from the peer, its timestamp clock at 1000. */
static void peer_tcp(unsigned int flags, uint32_t seq, uint32_t ack)
{
	unsigned char f[74];
	/* A SYN also carries SACK-permitted and a window scale. */
	size_t len = flags & 0x02 ? 28 : 20;
	size_t ts = len; /* where the timestamp goes */

	if (timestamps)
		len += 12;

	memset(f, 0, sizeof(f));
	memcpy(f, our_mac, 6);
	memcpy(f + 6, peer_mac, 6);
	put16(f + 12, LS_ETH_P_IP);
	f[14] = 0x45;
	put16(f + 16, (unsigned int)(20 + len));
	f[22] = 64;
	f[23] = LS_IP_P_TCP;
	memcpy(f + 26, peer_ip, 4);
	memcpy(f + 30, our_ip, 4);
	put16(f + 24, ls_checksum(f + 14, 20));
	put16(f + 34, PEER_PORT);
	put16(f + 36, ECHO_PORT);
	put32(f + 38, seq);
	put32(f + 42, ack);
	f[46] = (unsigned char)((len / 4) << 4);
	f[47] = (unsigned char)flags;
	put16(f + 48, 8192);
	if (flags & 0x02) {
		f[54] = 4;
		f[55] = 2;
		f[56] = 1;
		f[57] = 1;
		f[58] = 1;
		f[59] = 3;
		f[60] = 3;
		f[61] = 2;
	}
	if (timestamps) {
		unsigned char *o = f + 34 + ts;

		o[0] = o[1] = 1;
		o[2] = 8;
		o[3] = 10;
		put32(o + 4, 1000);
	}
	put16(f + 50,
	      ls_checksum_pseudo(peer_ip, our_ip, LS_IP_P_TCP, f + 34, len));
	ls_ether_input(&nif, f, 34 + len, 1);
}

/*
 * One open connection (from PEER_PORT) and one waiting for the answer to
 * its SYN, with the peer's MAC address known.  Or, if not configured, no
 * address and only the DHCP client port bound.
 */
static void setup(int configured)
{
	static const unsigned char netmask[4] = { 255, 255, 255, 0 };
	static const unsigned char secret[LS_TCP_SECRET_LEN] = { 0 };
	static const unsigned char zero[4] = { 0 };
	unsigned char arp[42] = { 0 };

	if (!configured) {
		ls_netif_init(&nif, our_mac, zero, xmit, NULL);
		ls_udp_bind(&nif, 68, udp_echo, NULL);
		return;
	}
	ls_netif_init(&nif, our_mac, our_ip, xmit, NULL);
	ls_netif_set_route(&nif, netmask, peer_ip);
	ls_tcp_set_secret(&nif, secret);
	ls_udp_bind(&nif, ECHO_PORT, udp_echo, NULL);
	ls_udp_set_error_handler(&nif, ECHO_PORT, udp_error);
	ls_tcp_listen(&nif, ECHO_PORT, tcp_echo, NULL);

	memcpy(arp, our_mac, 6);
	memcpy(arp + 6, peer_mac, 6);
	put16(arp + 12, LS_ETH_P_ARP);
	put16(arp + 14, 1);
	put16(arp + 16, LS_ETH_P_IP);
	arp[18] = 6;
	arp[19] = 4;
	put16(arp + 20, 1);
	memcpy(arp + 22, peer_mac, 6);
	memcpy(arp + 28, peer_ip, 4);
	memcpy(arp + 38, our_ip, 4);
	ls_ether_input(&nif, arp, sizeof(arp), 1);

	peer_tcp(0x02, 5000, 0);	     /* SYN */
	peer_tcp(0x10, 5001, their_seq + 1); /* ACK */
	ls_tcp_connect(&nif, peer_ip, PEER_PORT, tcp_echo, NULL, 1);
}

/*
 * Make the edges of a SACK option (1 1 5 len) relative.  It comes first,
 * or right after a timestamp.
 */
static void shift_sack(unsigned char *seg, size_t slen, uint32_t base)
{
	size_t hlen = (size_t)(seg[12] >> 4) * 4, i;
	size_t at = 20;

	if (hlen >= 32 && hlen <= slen && seg[22] == 8)
		at = 32;
	if (hlen < at + 12 || hlen > slen || seg[at] != 1 || seg[at + 1] != 1 ||
	    seg[at + 2] != 5)
		return;
	for (i = at + 4; i + 4 <= hlen; i += 4)
		put32(seg + i, get32(seg + i) + base);
}

/* f holds len bytes of frame; repair what control asks for. */
static void repair(unsigned char *f, size_t len, unsigned int control)
{
	unsigned char *ip = f + 14, *seg;
	size_t hlen, total, slen;

	if ((control & FIX_MAC) && len >= 14) {
		memcpy(f, our_mac, 6);
		memcpy(f + 6, peer_mac, 6);
	}
	if (len < 34 || get16(f + 12) != LS_ETH_P_IP)
		return;
	if (control & FIX_IP) {
		ip[0] = 0x45;
		put16(ip + 2, (unsigned int)(len - 14));
		put16(ip + 6, 0);
		memcpy(ip + 12, peer_ip, 4);
		memcpy(ip + 16, our_ip, 4);
		put16(ip + 10, 0);
		put16(ip + 10, ls_checksum(ip, 20));
	}
	hlen = (size_t)(ip[0] & 0x0f) * 4;
	total = get16(ip + 2);
	if (hlen < 20 || total < hlen || total > len - 14)
		return;
	seg = ip + hlen;
	slen = total - hlen;
	if (ip[9] == LS_IP_P_TCP && slen >= 20) {
		if (control & RELATIVE) {
			/* Bit 5 picks the open or the opening connection. */
			const struct ls_tcp_conn *c =
				&nif.tcp[control >> 5 & 1];

			put16(seg, c->port);
			put16(seg + 2, c->local_port);
			put32(seg + 4, get32(seg + 4) + c->rcv_nxt);
			put32(seg + 8, get32(seg + 8) + c->snd_una);
			shift_sack(seg, slen, c->snd_una);
		}
		if (control & FIX_SUM) {
			put16(seg + 16, 0);
			put16(seg + 16,
			      ls_checksum_pseudo(ip + 12, ip + 16, LS_IP_P_TCP,
						 seg, slen));
		}
	} else if (ip[9] == LS_IP_P_UDP && slen >= 8) {
		if (control & FIX_SUM)
			put16(seg + 6, 0); /* none */
	} else if (ip[9] == LS_IP_P_ICMP && slen >= 4) {
		/* An error quoting a packet of a connection of ours. */
		if ((control & RELATIVE) && slen >= 36 &&
		    (seg[0] == 11 || (seg[0] == 3 && seg[1] != 4)) &&
		    seg[17] == LS_IP_P_TCP) {
			const struct ls_tcp_conn *c =
				&nif.tcp[control >> 5 & 1];

			memcpy(seg + 20, our_ip, 4);
			memcpy(seg + 24, c->ip, 4);
			put16(seg + 28, c->local_port);
			put16(seg + 30, c->port);
			put32(seg + 32, get32(seg + 32) + c->snd_una);
		}
		if (control & FIX_SUM) {
			put16(seg + 2, 0);
			put16(seg + 2, ls_checksum(seg, slen));
		}
	}
}

static void run(const unsigned char *data, size_t size, int configured)
{
	ls_time_t now = 1;

	setup(configured);
	while (size >= 3) {
		unsigned int control = data[0];
		size_t len = get16(data + 1);
		unsigned char *frame;

		data += 3;
		size -= 3;
		if (len > size)
			len = size;
		/* Exactly len bytes, so that any overrun is caught. */
		frame = malloc(len ? len : 1);
		if (frame == NULL)
			break;
		memcpy(frame, data, len);
		data += len;
		size -= len;
		if (control & LATER) {
			now += (ls_time_t)(control >> 5) * 700 + 1;
			ls_arp_tick(&nif, now);
			ls_tcp_tick(&nif, now);
		}
		repair(frame, len, control);
		ls_ether_input(&nif, frame, len, now);
		free(frame);
	}
}

/*
 * Every input is tried with and without an address, and with an address
 * both with and without timestamps.
 */
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	timestamps = 0;
	run(data, size, 1);
	timestamps = 1;
	run(data, size, 1);
	timestamps = 0;
	run(data, size, 0);
	return 0;
}
