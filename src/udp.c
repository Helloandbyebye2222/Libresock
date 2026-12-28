/*
 * libresock - UDP (RFC 768)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "bytes.h"
#include "libresock/checksum.h"
#include "libresock/ether.h"
#include "libresock/ip.h"
#include "libresock/udp.h"

static struct ls_udp_port *find(struct ls_netif *nif, unsigned int port)
{
	int i;

	for (i = 0; i < LS_UDP_PORTS; i++)
		if (nif->udp[i].port == port)
			return &nif->udp[i];
	return NULL;
}

int ls_udp_bind(struct ls_netif *nif, unsigned int port, ls_udp_handler handler,
		void *ctx)
{
	struct ls_udp_port *p;

	if (port == 0 || port > 0xffff || handler == NULL || find(nif, port))
		return -1;
	p = find(nif, 0);
	if (p == NULL)
		return -1;
	p->port = port;
	p->handler = handler;
	p->error = NULL;
	p->ctx = ctx;
	return 0;
}

void ls_udp_unbind(struct ls_netif *nif, unsigned int port)
{
	struct ls_udp_port *p = port ? find(nif, port) : NULL;

	if (p != NULL)
		p->port = 0;
}

int ls_udp_set_error_handler(struct ls_netif *nif, unsigned int port,
			     ls_udp_error_handler handler)
{
	struct ls_udp_port *p = port ? find(nif, port) : NULL;

	if (p == NULL)
		return -1;
	p->error = handler;
	return 0;
}

void ls_udp_unreachable(struct ls_netif *nif, const unsigned char *dst,
			const unsigned char *hdr, enum ls_udp_error error,
			ls_time_t now)
{
	struct ls_udp_peer peer;
	struct ls_udp_port *p;

	memcpy(peer.ip, dst, 4);
	peer.local_port = get16(hdr);
	peer.port = get16(hdr + 2);
	p = peer.local_port ? find(nif, peer.local_port) : NULL;
	if (p != NULL && p->error != NULL)
		p->error(nif, &peer, error, now, p->ctx);
}

int ls_udp_send(struct ls_netif *nif, const unsigned char *dst,
		unsigned int src_port, unsigned int dst_port,
		const unsigned char *data, size_t len, ls_time_t now)
{
	unsigned char seg[LS_UDP_HDR_LEN + LS_UDP_MAX_DATA];
	size_t total = LS_UDP_HDR_LEN + len;
	unsigned int sum;

	if (len > LS_UDP_MAX_DATA || src_port > 0xffff || dst_port == 0 ||
	    dst_port > 0xffff)
		return -1;

	put16(seg, src_port);
	put16(seg + 2, dst_port);
	put16(seg + 4, (unsigned int)total);
	put16(seg + 6, 0);
	if (len)
		memcpy(seg + LS_UDP_HDR_LEN, data, len);

	sum = ls_checksum_pseudo(nif->ip, dst, LS_IP_P_UDP, seg, total);
	if (sum == 0)
		sum = 0xffff; /* 0 on the wire means "no checksum" */
	put16(seg + 6, sum);

	return ls_ip_output(nif, dst, LS_IP_P_UDP, seg, total, now);
}

int ls_udp_input(struct ls_netif *nif, const unsigned char *src,
		 const unsigned char *dst, const unsigned char *seg, size_t len,
		 ls_time_t now)
{
	struct ls_udp_peer peer;
	struct ls_udp_port *p;
	size_t total;

	if (len < LS_UDP_HDR_LEN)
		return 0;
	total = get16(seg + 4);
	if (total < LS_UDP_HDR_LEN || total > len ||
	    total > LS_UDP_HDR_LEN + LS_UDP_MAX_DATA)
		return 0;
	if ((seg[6] || seg[7]) &&
	    ls_checksum_pseudo(src, dst, LS_IP_P_UDP, seg, total) != 0)
		return 0;

	memcpy(peer.ip, src, 4);
	peer.port = get16(seg);
	peer.local_port = get16(seg + 2);
	if (peer.local_port == 0)
		return 0;
	p = find(nif, peer.local_port);
	if (p == NULL)
		return -1;
	p->handler(nif, &peer, seg + LS_UDP_HDR_LEN, total - LS_UDP_HDR_LEN,
		   now, p->ctx);
	return 0;
}
