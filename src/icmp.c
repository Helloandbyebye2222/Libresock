/*
 * libresock - ICMP (RFC 792): echo and errors
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/icmp.h"
#include "libresock/ip.h"
#include "bytes.h"

#define ICMP_ECHO_REPLY	       0
#define ICMP_UNREACHABLE       3
#define ICMP_NET_UNREACHABLE   0 /* code */
#define ICMP_HOST_UNREACHABLE  1 /* code */
#define ICMP_PROTO_UNREACHABLE 2 /* code */
#define ICMP_PORT_UNREACHABLE  3 /* code */
#define ICMP_FRAG_NEEDED       4 /* code, RFC 1191 */
#define ICMP_ECHO_REQUEST      8
#define ICMP_TIME_EXCEEDED     11
#define ICMP_REASSEMBLY	       1 /* code */
#define ICMP_HDR_LEN	       8

/*
 * An error about a packet we are said to have sent.  quote is the start of
 * it: its IPv4 header and at least 8 bytes more (RFC 792).
 */
static void unreachable(struct ls_netif *nif, unsigned int type,
			unsigned int code, const unsigned char *quote,
			size_t len, ls_time_t now)
{
	const unsigned char *t;
	size_t hlen;

	if (len < LS_IP_HDR_LEN || (quote[0] >> 4) != 4)
		return;
	hlen = (size_t)(quote[0] & 0x0f) * 4;
	/* Only a first fragment starts with the transport header. */
	if (hlen < LS_IP_HDR_LEN || len < hlen + 8 ||
	    (get16(quote + 6) & 0x1fff) != 0 ||
	    memcmp(quote + 12, nif->ip, 4) != 0)
		return;
	t = quote + hlen;

	if (quote[9] == LS_IP_P_TCP) {
		int port = type == ICMP_UNREACHABLE &&
			   code == ICMP_PORT_UNREACHABLE;
		int proto = type == ICMP_UNREACHABLE &&
			    code == ICMP_PROTO_UNREACHABLE;

		ls_tcp_unreachable(nif, quote + 16, t, port || proto,
				   port ? LS_TCP_REFUSED : LS_TCP_UNREACHABLE,
				   now);
	} else if (quote[9] == LS_IP_P_UDP && type == ICMP_UNREACHABLE) {
		if (code == ICMP_PORT_UNREACHABLE)
			ls_udp_unreachable(nif, quote + 16, t,
					   LS_UDP_PORT_UNREACHABLE, now);
		else if (code == ICMP_NET_UNREACHABLE ||
			 code == ICMP_HOST_UNREACHABLE)
			ls_udp_unreachable(nif, quote + 16, t,
					   LS_UDP_HOST_UNREACHABLE, now);
	}
}

void ls_icmp_input(struct ls_netif *nif, const unsigned char *src,
		   const unsigned char *msg, size_t len, ls_time_t now)
{
	unsigned char reply[LS_IP_MAX_DATA];
	unsigned int sum;

	if (len < ICMP_HDR_LEN || len > sizeof(reply))
		return;
	if (ls_checksum(msg, len) != 0)
		return;
	if (msg[0] == ICMP_UNREACHABLE && msg[1] == ICMP_FRAG_NEEDED) {
		ls_tcp_frag_needed(nif, msg + ICMP_HDR_LEN, len - ICMP_HDR_LEN,
				   get16(msg + 6), now);
		return;
	}
	if (msg[0] == ICMP_UNREACHABLE || msg[0] == ICMP_TIME_EXCEEDED) {
		unreachable(nif, msg[0], msg[1], msg + ICMP_HDR_LEN,
			    len - ICMP_HDR_LEN, now);
		return;
	}
	if (msg[0] != ICMP_ECHO_REQUEST || msg[1] != 0)
		return;

	memcpy(reply, msg, len);
	reply[0] = ICMP_ECHO_REPLY;
	put16(reply + 2, 0);
	sum = ls_checksum(reply, len);
	put16(reply + 2, sum);

	ls_ip_output(nif, src, LS_IP_P_ICMP, reply, len, now);
}

static void error(struct ls_netif *nif, unsigned int type, unsigned int code,
		  const unsigned char *orig, size_t len, ls_time_t now)
{
	/* header, then the original IP header and 8 bytes of its payload */
	unsigned char msg[ICMP_HDR_LEN + 60 + 8];
	size_t quote = (size_t)(orig[0] & 0x0f) * 4 + 8;
	unsigned int sum;

	if (quote > len)
		quote = len;
	if (now / 1000 != nif->icmp_sec) {
		nif->icmp_sec = now / 1000;
		nif->icmp_count = 0;
	}
	if (nif->icmp_count >= 10)
		return;
	nif->icmp_count++;

	memset(msg, 0, ICMP_HDR_LEN);
	msg[0] = (unsigned char)type;
	msg[1] = (unsigned char)code;
	memcpy(msg + ICMP_HDR_LEN, orig, quote);
	sum = ls_checksum(msg, ICMP_HDR_LEN + quote);
	put16(msg + 2, sum);
	ls_ip_output(nif, orig + 12, LS_IP_P_ICMP, msg, ICMP_HDR_LEN + quote,
		     now);
}

void ls_icmp_port_unreachable(struct ls_netif *nif, const unsigned char *orig,
			      size_t len, ls_time_t now)
{
	error(nif, ICMP_UNREACHABLE, ICMP_PORT_UNREACHABLE, orig, len, now);
}

void ls_icmp_time_exceeded(struct ls_netif *nif, const unsigned char *orig,
			   size_t len, ls_time_t now)
{
	error(nif, ICMP_TIME_EXCEEDED, ICMP_REASSEMBLY, orig, len, now);
}
