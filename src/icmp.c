/*
 * libresock - ICMP echo (RFC 792)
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

#define ICMP_ECHO_REPLY	      0
#define ICMP_UNREACHABLE      3
#define ICMP_PORT_UNREACHABLE 3 /* code */
#define ICMP_FRAG_NEEDED      4 /* code, RFC 1191 */
#define ICMP_ECHO_REQUEST     8
#define ICMP_TIME_EXCEEDED    11
#define ICMP_REASSEMBLY	      1 /* code */
#define ICMP_HDR_LEN	      8

void ls_icmp_input(struct ls_netif *nif, const unsigned char *src,
		   const unsigned char *msg, size_t len, ls_time_t now)
{
	unsigned char reply[LS_ETH_MTU - LS_IP_HDR_LEN];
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
