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

#define ICMP_ECHO_REPLY   0
#define ICMP_UNREACHABLE  3
#define ICMP_FRAG_NEEDED  4	/* code, RFC 1191 */
#define ICMP_ECHO_REQUEST 8
#define ICMP_HDR_LEN      8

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
				   ((unsigned int)msg[6] << 8) | msg[7], now);
		return;
	}
	if (msg[0] != ICMP_ECHO_REQUEST || msg[1] != 0)
		return;

	memcpy(reply, msg, len);
	reply[0] = ICMP_ECHO_REPLY;
	reply[2] = 0;
	reply[3] = 0;
	sum = ls_checksum(reply, len);
	reply[2] = (unsigned char)(sum >> 8);
	reply[3] = (unsigned char)(sum & 0xff);

	ls_ip_output(nif, src, LS_IP_P_ICMP, reply, len, now);
}

void ls_icmp_port_unreachable(struct ls_netif *nif, const unsigned char *orig,
			      size_t len, ls_time_t now)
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
	msg[0] = 3;		/* destination unreachable */
	msg[1] = 3;		/* port */
	memcpy(msg + ICMP_HDR_LEN, orig, quote);
	sum = ls_checksum(msg, ICMP_HDR_LEN + quote);
	msg[2] = (unsigned char)(sum >> 8);
	msg[3] = (unsigned char)(sum & 0xff);
	ls_ip_output(nif, orig + 12, LS_IP_P_ICMP, msg,
		     ICMP_HDR_LEN + quote, now);
}
