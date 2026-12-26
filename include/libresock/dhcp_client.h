/*
 * libresock - DHCP client (RFC 2131)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_DHCP_CLIENT_H
#define LIBRESOCK_DHCP_CLIENT_H

#include <stdint.h>

#include "libresock/dhcp.h"
#include "libresock/time.h"

struct ls_netif;

enum ls_dhcp_state {
	LS_DHCP_SELECTING,
	LS_DHCP_REQUESTING,
	LS_DHCP_PROBING, /* is someone else using the address? */
	LS_DHCP_BOUND,
	LS_DHCP_RENEWING,
	LS_DHCP_REBINDING
};

enum ls_dhcp_event {
	LS_DHCP_CONFIGURED, /* the interface was set up, or renewed */
	LS_DHCP_LOST	    /* the address is gone */
};

/* lease is only valid during the call, and NULL for LS_DHCP_LOST. */
typedef void (*ls_dhcp_handler)(struct ls_netif *nif, enum ls_dhcp_event event,
				const struct ls_dhcp_reply *lease,
				ls_time_t now, void *ctx);

struct ls_dhcp {
	struct ls_netif *nif;
	enum ls_dhcp_state state;
	ls_dhcp_handler handler;
	void *ctx;
	unsigned char secret[16];
	uint64_t counter;
	uint32_t xid;
	int sends;	       /* in this state */
	ls_time_t next_send;   /* or the next probe step */
	ls_time_t asked;       /* first REQUEST: the lease runs from here */
	ls_time_t t2, expires; /* fixed while renewing */
	struct ls_dhcp_reply lease;
};

/*
 * Configure nif, which must have no address, by DHCP.  secret is 16
 * random bytes.  dhcp must stay alive as long as nif is in use.  Returns
 * 0, or -1 if nif has an address or port 68 cannot be bound.
 */
int ls_dhcp_start(struct ls_dhcp *dhcp, struct ls_netif *nif,
		  const unsigned char *secret, ls_dhcp_handler handler,
		  void *ctx, ls_time_t now);

/* Send, retry and run the lease timers.  Call every 100 ms or so. */
void ls_dhcp_tick(struct ls_dhcp *dhcp, ls_time_t now);

#endif
