/*
 * libresock - DHCP client (RFC 2131)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/dhcp_client.h"
#include "libresock/ether.h"
#include "siphash.h"

#define FIRST_WAIT     4000 /* doubled up to 64 s */
#define MAX_DOUBLINGS  4
#define REQUEST_SENDS  4
#define RENEW_MIN_WAIT 60000
#define SEND_RETRY     1000 /* after a failed send, as during ARP */
#define PROBE_GAP      1000
#define DECLINE_WAIT   10000
#define INFINITE_LEASE 0xffffffffu

static const unsigned char everyone[4] = { 255, 255, 255, 255 };

static uint64_t random_number(struct ls_dhcp *d)
{
	unsigned char in[8];

	memcpy(in, &d->counter, sizeof(in));
	d->counter++;
	return ls_siphash(d->secret, in, sizeof(in));
}

/* A new exchange in state, with its first message due at when. */
static void enter(struct ls_dhcp *d, enum ls_dhcp_state state, ls_time_t when)
{
	d->state = state;
	d->sends = 0;
	d->next_send = when;
}

static void restart(struct ls_dhcp *d, ls_time_t when)
{
	d->xid = (uint32_t)random_number(d);
	memset(&d->lease, 0, sizeof(d->lease));
	memset(d->nif->arp_probe, 0, 4);
	enter(d, LS_DHCP_SELECTING, when);
}

/* Remove the address and everything that depended on it. */
static void lose(struct ls_dhcp *d, ls_time_t now)
{
	struct ls_netif *nif = d->nif;

	memset(nif->ip, 0, 4);
	memset(nif->netmask, 0, 4);
	memset(nif->gateway, 0, 4);
	nif->arp_announce = 0;
	nif->arp_lost = 0;
	ls_tcp_abort_all(nif, now);
	memset(&nif->arp, 0, sizeof(nif->arp));
	memset(nif->tcp_pmtu, 0, sizeof(nif->tcp_pmtu));
	d->handler(nif, LS_DHCP_LOST, NULL, now, d->ctx);
}

static void configure(struct ls_dhcp *d, ls_time_t now)
{
	struct ls_netif *nif = d->nif;
	unsigned char mask[4];
	/* A renewal keeps the address: nothing new to announce. */
	int fresh = memcmp(nif->ip, d->lease.ip, 4) != 0;

	memcpy(mask, d->lease.netmask, 4);
	if ((mask[0] | mask[1] | mask[2] | mask[3]) == 0) {
		/* No netmask: the old default for the address class. */
		mask[0] = 255;
		mask[1] = d->lease.ip[0] >= 128 ? 255 : 0;
		mask[2] = d->lease.ip[0] >= 192 ? 255 : 0;
	}
	memcpy(nif->ip, d->lease.ip, 4);
	/* A gateway we cannot use means none. */
	if (ls_netif_set_route(nif, mask, d->lease.router) != 0)
		ls_netif_set_route(nif, mask, NULL);
	enter(d, LS_DHCP_BOUND, now);
	if (fresh)
		ls_arp_announce(nif, now);
	d->handler(nif, LS_DHCP_CONFIGURED, &d->lease, now, d->ctx);
}

static void probe(struct ls_dhcp *d, ls_time_t now)
{
	memcpy(d->nif->arp_probe, d->lease.ip, 4);
	d->nif->arp_conflict = 0;
	enter(d, LS_DHCP_PROBING, now);
}

static void reply(struct ls_netif *nif, const struct ls_udp_peer *peer,
		  const unsigned char *data, size_t len, ls_time_t now,
		  void *ctx)
{
	struct ls_dhcp *d = ctx;
	struct ls_dhcp_reply r;
	int same_server;

	if (peer->port != LS_DHCP_SERVER_PORT ||
	    ls_dhcp_parse(data, len, d->xid, nif->mac, &r) != 0)
		return;
	/* The address was just given up: the tick declines it. */
	if (nif->arp_lost)
		return;
	same_server = memcmp(r.server, d->lease.server, 4) == 0;

	if (d->state == LS_DHCP_SELECTING) {
		/* The first offer wins. */
		if (r.type == LS_DHCP_OFFER && d->sends > 0) {
			d->lease = r;
			enter(d, LS_DHCP_REQUESTING, now);
		}
		return;
	}
	if (d->state != LS_DHCP_REQUESTING && d->state != LS_DHCP_RENEWING &&
	    d->state != LS_DHCP_REBINDING)
		return;
	/* Not asked yet, or not the server we asked. */
	if (d->sends == 0 || (d->state != LS_DHCP_REBINDING && !same_server))
		return;

	if (r.type == LS_DHCP_NAK) {
		if (d->state != LS_DHCP_REQUESTING)
			lose(d, now);
		restart(d, now + FIRST_WAIT);
	} else if (r.type == LS_DHCP_ACK) {
		if (d->state == LS_DHCP_REQUESTING) {
			d->lease = r;
			probe(d, now);
		} else if (memcmp(r.ip, nif->ip, 4) == 0) {
			d->lease = r;
			configure(d, now);
		} else {
			/* A different address: check it like a new one. */
			lose(d, now);
			d->lease = r;
			probe(d, now);
		}
	}
}

static void transmit(struct ls_dhcp *d, ls_time_t deadline, ls_time_t now)
{
	const unsigned char *ciaddr = NULL, *requested = NULL, *server = NULL;
	const unsigned char *dst = everyone;
	enum ls_dhcp_type type = LS_DHCP_REQUEST;
	unsigned char msg[LS_DHCP_MSG_LEN];
	ls_time_t wait;
	int len;

	if (d->state == LS_DHCP_SELECTING) {
		type = LS_DHCP_DISCOVER;
	} else if (d->state == LS_DHCP_REQUESTING) {
		requested = d->lease.ip;
		server = d->lease.server;
	} else {
		ciaddr = d->nif->ip;
		if (d->state == LS_DHCP_RENEWING)
			dst = d->lease.server;
	}
	len = ls_dhcp_build(msg, sizeof(msg), type, d->xid, d->nif->mac, ciaddr,
			    requested, server);
	if (ls_udp_send(d->nif, dst, LS_DHCP_CLIENT_PORT, LS_DHCP_SERVER_PORT,
			msg, (size_t)len, now) != 0) {
		d->next_send = now + SEND_RETRY;
		return;
	}
	if (d->sends == 0)
		d->asked = now;
	if (d->state == LS_DHCP_SELECTING || d->state == LS_DHCP_REQUESTING) {
		int n = d->sends < MAX_DOUBLINGS ? d->sends : MAX_DOUBLINGS;

		wait = ((ls_time_t)FIRST_WAIT << n) + random_number(d) % 1001;
	} else {
		/* Half the time left, but not too often. */
		wait = (deadline - now) / 2;
		if (wait < RENEW_MIN_WAIT)
			wait = RENEW_MIN_WAIT;
	}
	d->next_send = now + wait;
	d->sends++;
}

/* Someone else has the address: tell the server, and start again. */
static void decline(struct ls_dhcp *d, ls_time_t now)
{
	struct ls_netif *nif = d->nif;
	unsigned char msg[LS_DHCP_MSG_LEN];
	int len;

	len = ls_dhcp_build(msg, sizeof(msg), LS_DHCP_DECLINE,
			    (uint32_t)random_number(d), nif->mac, NULL,
			    d->lease.ip, d->lease.server);
	ls_udp_send(nif, everyone, LS_DHCP_CLIENT_PORT, LS_DHCP_SERVER_PORT,
		    msg, (size_t)len, now);
	restart(d, now + DECLINE_WAIT);
}

static void probe_tick(struct ls_dhcp *d, ls_time_t now)
{
	struct ls_netif *nif = d->nif;

	if (nif->arp_conflict) {
		decline(d, now);
	} else if (now < d->next_send) {
		return;
	} else if (d->sends < 2) {
		/* Our address is still 0.0.0.0, so this is a probe. */
		ls_arp_request(nif, d->lease.ip);
		d->next_send = now + PROBE_GAP;
		d->sends++;
	} else {
		memset(nif->arp_probe, 0, 4);
		configure(d, now);
	}
}

void ls_dhcp_tick(struct ls_dhcp *d, ls_time_t now)
{
	ls_time_t t2, end, deadline = 0;

	if (d->state == LS_DHCP_PROBING) {
		probe_tick(d, now);
		return;
	}
	if (d->state >= LS_DHCP_BOUND) {
		if (d->nif->arp_lost) {
			lose(d, now);
			decline(d, now);
			return;
		}
		if (d->lease.lease == INFINITE_LEASE)
			return;
		/* asked moves when a REQUEST is sent, so fix these first. */
		if (d->state == LS_DHCP_BOUND) {
			if (now < d->asked + (ls_time_t)d->lease.t1 * 1000)
				return;
			d->t2 = d->asked + (ls_time_t)d->lease.t2 * 1000;
			d->expires =
				d->asked + (ls_time_t)d->lease.lease * 1000;
			d->xid = (uint32_t)random_number(d);
			enter(d, LS_DHCP_RENEWING, now);
		}
		t2 = d->t2;
		end = d->expires;
		if (now >= end) {
			lose(d, now);
			restart(d, now);
		} else if (d->state == LS_DHCP_RENEWING && now >= t2) {
			enter(d, LS_DHCP_REBINDING, now);
		}
		deadline = d->state == LS_DHCP_RENEWING ? t2 : end;
	}
	if (d->state == LS_DHCP_REQUESTING && d->sends >= REQUEST_SENDS &&
	    now >= d->next_send)
		restart(d, now);
	if (now >= d->next_send)
		transmit(d, deadline, now);
}

int ls_dhcp_start(struct ls_dhcp *d, struct ls_netif *nif,
		  const unsigned char *secret, ls_dhcp_handler handler,
		  void *ctx, ls_time_t now)
{
	if ((nif->ip[0] | nif->ip[1] | nif->ip[2] | nif->ip[3]) != 0 ||
	    handler == NULL)
		return -1;
	memset(d, 0, sizeof(*d));
	d->nif = nif;
	d->handler = handler;
	d->ctx = ctx;
	memcpy(d->secret, secret, sizeof(d->secret));
	if (ls_udp_bind(nif, LS_DHCP_CLIENT_PORT, reply, d) != 0)
		return -1;
	restart(d, now);
	return 0;
}
