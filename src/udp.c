/*
 * libresock - UDP (RFC 768)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/ip.h"
#include "libresock/udp.h"

#define PSEUDO_LEN 12

/* Checksum of the IPv4 pseudo-header followed by the datagram. */
static unsigned int udp_checksum(const unsigned char *src,
				 const unsigned char *dst,
				 const unsigned char *seg, size_t len)
{
	unsigned char buf[PSEUDO_LEN + LS_UDP_HDR_LEN + LS_UDP_MAX_DATA];

	memcpy(buf, src, 4);
	memcpy(buf + 4, dst, 4);
	buf[8] = 0;
	buf[9] = LS_IP_P_UDP;
	buf[10] = (unsigned char)(len >> 8);
	buf[11] = (unsigned char)(len & 0xff);
	memcpy(buf + PSEUDO_LEN, seg, len);
	return ls_checksum(buf, PSEUDO_LEN + len);
}

static struct ls_udp_port *find(struct ls_netif *nif, unsigned int port)
{
	int i;

	for (i = 0; i < LS_UDP_PORTS; i++)
		if (nif->udp[i].port == port)
			return &nif->udp[i];
	return NULL;
}

int ls_udp_bind(struct ls_netif *nif, unsigned int port,
		ls_udp_handler handler, void *ctx)
{
	struct ls_udp_port *p;

	if (port == 0 || port > 0xffff || handler == NULL || find(nif, port))
		return -1;
	p = find(nif, 0);
	if (p == NULL)
		return -1;
	p->port = port;
	p->handler = handler;
	p->ctx = ctx;
	return 0;
}

void ls_udp_unbind(struct ls_netif *nif, unsigned int port)
{
	struct ls_udp_port *p = port ? find(nif, port) : NULL;

	if (p != NULL)
		p->port = 0;
}

int ls_udp_send(struct ls_netif *nif, const unsigned char *dst,
		unsigned int src_port, unsigned int dst_port,
		const unsigned char *data, size_t len, ls_time_t now)
{
	unsigned char seg[LS_UDP_HDR_LEN + LS_UDP_MAX_DATA];
	size_t total = LS_UDP_HDR_LEN + len;
	unsigned int sum;

	if (len > LS_UDP_MAX_DATA || src_port > 0xffff ||
	    dst_port == 0 || dst_port > 0xffff)
		return -1;

	seg[0] = (unsigned char)(src_port >> 8);
	seg[1] = (unsigned char)(src_port & 0xff);
	seg[2] = (unsigned char)(dst_port >> 8);
	seg[3] = (unsigned char)(dst_port & 0xff);
	seg[4] = (unsigned char)(total >> 8);
	seg[5] = (unsigned char)(total & 0xff);
	seg[6] = 0;
	seg[7] = 0;
	if (len)
		memcpy(seg + LS_UDP_HDR_LEN, data, len);

	sum = udp_checksum(nif->ip, dst, seg, total);
	if (sum == 0)
		sum = 0xffff;	/* 0 on the wire means "no checksum" */
	seg[6] = (unsigned char)(sum >> 8);
	seg[7] = (unsigned char)(sum & 0xff);

	return ls_ip_output(nif, dst, LS_IP_P_UDP, seg, total, now);
}

int ls_udp_input(struct ls_netif *nif, const unsigned char *src,
		  const unsigned char *seg, size_t len, ls_time_t now)
{
	struct ls_udp_peer peer;
	struct ls_udp_port *p;
	size_t total;

	if (len < LS_UDP_HDR_LEN)
		return 0;
	total = ((size_t)seg[4] << 8) | seg[5];
	if (total < LS_UDP_HDR_LEN || total > len ||
	    total > LS_UDP_HDR_LEN + LS_UDP_MAX_DATA)
		return 0;
	if ((seg[6] || seg[7]) && udp_checksum(src, nif->ip, seg, total) != 0)
		return 0;

	memcpy(peer.ip, src, 4);
	peer.port = ((unsigned int)seg[0] << 8) | seg[1];
	peer.local_port = ((unsigned int)seg[2] << 8) | seg[3];
	if (peer.local_port == 0)
		return 0;
	p = find(nif, peer.local_port);
	if (p == NULL)
		return -1;
	p->handler(nif, &peer, seg + LS_UDP_HDR_LEN,
			   total - LS_UDP_HDR_LEN, now, p->ctx);
	return 0;
}
