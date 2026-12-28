/*
 * libresock - stack daemon
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "libresock/dhcp_client.h"
#include "libresock/dns.h"
#include "libresock/dump.h"
#include "libresock/ether.h"
#include "libresock/ip.h"
#include "libresock/tap.h"

static int loss; /* percentage of frames to drop, for testing */

static int lost(void)
{
	return loss > 0 && rand() % 100 < loss;
}

static int tap_xmit(void *ctx, const unsigned char *frame, size_t len)
{
	int fd = *(int *)ctx;

	if (lost())
		return 0;
	if (write(fd, frame, len) != (ssize_t)len) {
		perror("libresockd: write");
		return -1;
	}
	return 0;
}

#define ECHO_PORT    7
#define DISCARD_PORT 9 /* RFC 863 */

static void udp_echo(struct ls_netif *nif, const struct ls_udp_peer *peer,
		     const unsigned char *data, size_t len, ls_time_t now,
		     void *ctx)
{
	(void)ctx;
	/* Never answer another echo service: that would loop forever. */
	if (peer->port == 0 || peer->port == ECHO_PORT)
		return;
	ls_udp_send(nif, peer->ip, peer->local_port, peer->port, data, len,
		    now);
}

static void tcp_log(const struct ls_tcp_conn *c, const char *what)
{
	printf("tcp: %u.%u.%u.%u:%u -> %u %s\n", c->ip[0], c->ip[1], c->ip[2],
	       c->ip[3], c->port, c->local_port, what);
	fflush(stdout);
}

/* Echo (port 7, RFC 862) or discard (port 9, RFC 863). */
static void tcp_service(struct ls_netif *nif, struct ls_tcp_conn *c,
			enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	unsigned char data[1024];
	int echo = c->local_port == ECHO_PORT;
	size_t n, space;

	(void)ctx;
	if (event == LS_TCP_ACCEPT) {
		tcp_log(c, "connected");
		return;
	}
	if (event == LS_TCP_CLOSED) {
		tcp_log(c, "closed");
		return;
	}
	for (;;) {
		space = echo ? ls_tcp_send_space(c) : sizeof(data);
		if (space > sizeof(data))
			space = sizeof(data);
		n = ls_tcp_recv(nif, c, data, space, now);
		if (n == 0)
			break;
		if (echo)
			ls_tcp_send(nif, c, data, n, now);
	}
	/* Close only once everything the peer sent has been handled. */
	if (c->state == LS_TCP_CLOSE_WAIT && c->rcv_len == 0)
		ls_tcp_close(nif, c, now);
}

static ls_time_t to_ms(const struct timespec *ts)
{
	return (ls_time_t)ts->tv_sec * 1000 +
	       (ls_time_t)(ts->tv_nsec / 1000000);
}

/* Fill buf from the kernel's random source.  Returns 0 or -1. */
static int random_bytes(unsigned char *buf, size_t len)
{
	int fd = open("/dev/urandom", O_RDONLY);
	size_t got = 0;

	if (fd < 0)
		return -1;
	while (got < len) {
		ssize_t n = read(fd, buf + got, len - got);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		got += (size_t)n;
	}
	close(fd);
	return got == len ? 0 : -1;
}

#define GREETING "hello from libresock\n"

static unsigned long bulk_left; /* -s: bytes still to queue */
static int bulk;		/* -s was given */
static unsigned int shown_mss;

/* Queue as much of the -s data as fits, and close after the last of it. */
static void send_bulk(struct ls_netif *nif, struct ls_tcp_conn *c,
		      ls_time_t now)
{
	unsigned char data[1024];
	size_t n, i;

	if (!bulk || c->state != LS_TCP_ESTABLISHED)
		return;
	while (bulk_left > 0) {
		n = ls_tcp_send_space(c);
		if (n > sizeof(data))
			n = sizeof(data);
		if (n > bulk_left)
			n = (size_t)bulk_left;
		if (n == 0)
			return;
		for (i = 0; i < n; i++)
			data[i] = i % 64 == 63 ? '\n' : 'x';
		bulk_left -= (unsigned long)ls_tcp_send(nif, c, data, n, now);
	}
	ls_tcp_close(nif, c, now);
}

static const char *tcp_error(enum ls_tcp_error error)
{
	switch (error) {
	case LS_TCP_REFUSED:
		return "refused";
	case LS_TCP_TIMED_OUT:
		return "timed out";
	case LS_TCP_RESET:
		return "reset";
	case LS_TCP_ADDR_LOST:
		return "address lost";
	case LS_TCP_UNREACHABLE:
		return "unreachable";
	default:
		return "closed";
	}
}

/* The -c demo: send a line, print the replies until the peer closes. */
static void tcp_client(struct ls_netif *nif, struct ls_tcp_conn *c,
		       enum ls_tcp_event event, ls_time_t now, void *ctx)
{
	unsigned char data[1024];
	size_t n;

	(void)ctx;
	if (bulk && c->mss != shown_mss) {
		shown_mss = c->mss;
		printf("tcp: MSS %u\n", shown_mss);
		fflush(stdout);
	}
	if (event == LS_TCP_CONNECTED) {
		tcp_log(c, "connected");
		ls_tcp_send(nif, c, (const unsigned char *)GREETING,
			    sizeof(GREETING) - 1, now);
		send_bulk(nif, c, now);
		return;
	}
	if (event == LS_TCP_CLOSED) {
		tcp_log(c, tcp_error(c->error));
		return;
	}
	if (event == LS_TCP_SENT)
		send_bulk(nif, c, now);
	while ((n = ls_tcp_recv(nif, c, data, sizeof(data), now)) > 0)
		fwrite(data, 1, n, stdout);
	fflush(stdout);
	if (c->state == LS_TCP_CLOSE_WAIT)
		ls_tcp_close(nif, c, now);
}

/* Split "name:port".  Returns 0 or -1. */
static int parse_name(const char *s, char *name, size_t size,
		      unsigned int *port)
{
	const char *colon = strrchr(s, ':');
	size_t len;
	unsigned int p;
	char end;

	if (colon == NULL)
		return -1;
	len = (size_t)(colon - s);
	if (len == 0 || len >= size ||
	    sscanf(colon + 1, "%5u%c", &p, &end) != 1 || p == 0 || p > 0xffff)
		return -1;
	memcpy(name, s, len);
	name[len] = '\0';
	/* Only digits and dots: a mistyped address, not a name. */
	if (strspn(name, "0123456789.") == len)
		return -1;
	*port = p;
	return 0;
}

static unsigned int peer_port;
static int failed; /* the -c demo cannot go on */

static void connect_to(struct ls_netif *nif, const unsigned char *ip,
		       ls_time_t now)
{
	if (ls_ip_next_hop(nif, ip) == NULL) {
		fprintf(stderr,
			"libresockd: no route to %u.%u.%u.%u (use -g)\n", ip[0],
			ip[1], ip[2], ip[3]);
		failed = 1;
	} else if (ls_tcp_connect(nif, ip, peer_port, tcp_client, NULL, now) ==
		   NULL) {
		fprintf(stderr, "libresockd: cannot connect to %u.%u.%u.%u\n",
			ip[0], ip[1], ip[2], ip[3]);
		failed = 1;
	}
}

static const char *dns_error(enum ls_dns_status status)
{
	switch (status) {
	case LS_DNS_NO_NAME:
		return "no such name";
	case LS_DNS_NO_ADDRESS:
		return "no IPv4 address";
	case LS_DNS_SERVER_FAILURE:
		return "server failure";
	case LS_DNS_TRUNCATED:
		return "reply truncated";
	case LS_DNS_TIMEOUT:
		return "timed out";
	default:
		return "lookup failed";
	}
}

static void resolved(struct ls_netif *nif, const char *name,
		     enum ls_dns_status status, const unsigned char *ip,
		     ls_time_t now, void *ctx)
{
	(void)ctx;
	if (status != LS_DNS_OK) {
		fprintf(stderr, "libresockd: %s: %s\n", name,
			dns_error(status));
		failed = 1;
		return;
	}
	printf("dns: %s is %u.%u.%u.%u\n", name, ip[0], ip[1], ip[2], ip[3]);
	fflush(stdout);
	connect_to(nif, ip, now);
}

/* What has to be finished once there is an address. */
struct setup {
	struct ls_dns *dns;
	unsigned char server[LS_DNS_SERVERS][4]; /* -d, else the lease's */
	int servers, have_dns;
	const unsigned char *peer; /* -c with an address */
	const char *name;	   /* -c with a name */
	int started;		   /* -c is under way */
};

static int start_dns(struct ls_dns *dns, struct ls_netif *nif,
		     const unsigned char *server, int count)
{
	unsigned char key[16];
	int i;

	if (random_bytes(key, sizeof(key)) != 0) {
		fprintf(stderr, "libresockd: cannot read /dev/urandom\n");
		return -1;
	}
	if (ls_dns_init(dns, nif, server, key) != 0) {
		fprintf(stderr, "libresockd: cannot reach the DNS server\n");
		return -1;
	}
	for (i = 1; i < count; i++)
		if (ls_dns_add_server(dns, server + 4 * i) != 0)
			fprintf(stderr,
				"libresockd: cannot reach a DNS server\n");
	return 0;
}

/* The interface has its address: start the DNS resolver and -c. */
static void have_address(struct ls_netif *nif, const unsigned char *lease_dns,
			 struct setup *s, ls_time_t now)
{
	const unsigned char *server = s->servers ? s->server[0] : lease_dns;

	if (!s->have_dns && server != NULL && server[0] != 0)
		s->have_dns = start_dns(s->dns, nif, server,
					s->servers ? s->servers : 1) == 0;
	if (s->started)
		return;
	s->started = 1;
	if (s->peer != NULL) {
		connect_to(nif, s->peer, now);
	} else if (s->name != NULL &&
		   (!s->have_dns || ls_dns_resolve(s->dns, s->name, resolved,
						   NULL, now) != 0)) {
		fprintf(stderr, "libresockd: cannot look up %s\n", s->name);
		failed = 1;
	}
}

static void dhcp_event(struct ls_netif *nif, enum ls_dhcp_event event,
		       const struct ls_dhcp_reply *lease, ls_time_t now,
		       void *ctx)
{
	struct setup *s = ctx;
	const unsigned char *ip = nif->ip, *gw = nif->gateway;

	if (event == LS_DHCP_LOST) {
		printf("dhcp: address lost\n");
		fflush(stdout);
		return;
	}
	printf("dhcp: %u.%u.%u.%u netmask %u.%u.%u.%u gateway %u.%u.%u.%u"
	       " lease %lu s\n",
	       ip[0], ip[1], ip[2], ip[3], nif->netmask[0], nif->netmask[1],
	       nif->netmask[2], nif->netmask[3], gw[0], gw[1], gw[2], gw[3],
	       (unsigned long)lease->lease);
	fflush(stdout);

	have_address(nif, lease->dns, s, now);
}

/* Parse "a.b.c.d".  Returns 0 or -1. */
static int parse_ip(const char *s, unsigned char *ip)
{
	unsigned int a, b, c, d;
	char end;

	if (sscanf(s, "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &end) != 4 ||
	    a > 255 || b > 255 || c > 255 || d > 255)
		return -1;
	ip[0] = (unsigned char)a;
	ip[1] = (unsigned char)b;
	ip[2] = (unsigned char)c;
	ip[3] = (unsigned char)d;
	return 0;
}

/* The address given to an option; complains if it is not one. */
static int parse_ip_option(const char *what, const char *val, unsigned char *ip)
{
	if (parse_ip(val, ip) == 0)
		return 0;
	fprintf(stderr, "libresockd: bad %s %s\n", what, val);
	return -1;
}

/* Parse "a.b.c.d:port".  Returns 0 or -1. */
static int parse_target(const char *s, unsigned char *ip, unsigned int *port)
{
	unsigned int a, b, c, d, p;
	char end;

	if (sscanf(s, "%3u.%3u.%3u.%3u:%5u%c", &a, &b, &c, &d, &p, &end) != 5 ||
	    a > 255 || b > 255 || c > 255 || d > 255 || p == 0 || p > 0xffff)
		return -1;
	ip[0] = (unsigned char)a;
	ip[1] = (unsigned char)b;
	ip[2] = (unsigned char)c;
	ip[3] = (unsigned char)d;
	*port = p;
	return 0;
}

int main(int argc, char **argv)
{
	static const unsigned char mac[6] = { 0x02, 0, 0, 0, 0, 0x02 };
	static const unsigned char fixed_ip[4] = { 10, 0, 0, 2 };
	static const unsigned char no_ip[4] = { 0 };
	static struct ls_dhcp dhcp;
	static struct setup setup;
	int use_dhcp = 0, have_route = 0, probing = 0;
	static unsigned char buf[2048];
	static struct ls_netif nif;
	const char *ifname = "tap0";
	const char *target = NULL;
	unsigned char peer[4];
	unsigned char netmask[4] = { 255, 255, 255, 0 };
	unsigned char gateway[4] = { 0 };
	unsigned char secret[LS_TCP_SECRET_LEN];
	static struct ls_dns dns;
	unsigned char server[LS_DNS_SERVERS][4];
	char name[LS_DNS_MAX_NAME + 2]; /* room for a trailing dot */
	int servers = 0, by_name = 0;
	struct timespec ts;
	int verbose = 0;
	unsigned long probe_secs = 0; /* 0: the default */
	int fd, i = 1;
	ssize_t n;

	for (; i < argc && argv[i][0] == '-'; i++) {
		const char *opt = argv[i], *val;

		if (strcmp(opt, "-v") == 0) {
			verbose = 1;
			continue;
		}
		if (strcmp(opt, "-D") == 0) {
			use_dhcp = 1;
			continue;
		}
		if (i + 1 >= argc)
			goto usage;
		val = argv[++i];
		if (strcmp(opt, "-l") == 0) {
			loss = atoi(val);
			if (loss < 0 || loss > 90) {
				fprintf(stderr,
					"libresockd: loss must be 0 to 90\n");
				return 2;
			}
		} else if (strcmp(opt, "-p") == 0) {
			char last;

			if (val[0] == '-' ||
			    sscanf(val, "%5lu%c", &probe_secs, &last) != 1 ||
			    probe_secs == 0) {
				fprintf(stderr, "libresockd: bad wait %s\n",
					val);
				return 2;
			}
		} else if (strcmp(opt, "-s") == 0) {
			char last;

			if (val[0] == '-' ||
			    sscanf(val, "%9lu%c", &bulk_left, &last) != 1) {
				fprintf(stderr, "libresockd: bad size %s\n",
					val);
				return 2;
			}
			bulk = 1;
		} else if (strcmp(opt, "-c") == 0) {
			target = val;
			by_name = parse_target(val, peer, &peer_port) != 0;
			if (by_name && parse_name(val, name, sizeof(name),
						  &peer_port) != 0) {
				fprintf(stderr, "libresockd: bad address %s\n",
					val);
				return 2;
			}
		} else if (strcmp(opt, "-d") == 0) {
			if (servers == LS_DNS_SERVERS) {
				fprintf(stderr,
					"libresockd: too many servers\n");
				return 2;
			}
			if (parse_ip_option("server", val, server[servers]) !=
			    0)
				return 2;
			servers++;
		} else if (strcmp(opt, "-m") == 0) {
			if (parse_ip_option("netmask", val, netmask) != 0)
				return 2;
			have_route = 1;
		} else if (strcmp(opt, "-g") == 0) {
			if (parse_ip_option("gateway", val, gateway) != 0)
				return 2;
			have_route = 1;
		} else {
			goto usage;
		}
	}
	if (i < argc)
		ifname = argv[i++];
	if (i < argc)
		goto usage;

	if (use_dhcp && have_route) {
		fprintf(stderr,
			"libresockd: -D cannot be used with -m or -g\n");
		return 2;
	}

	fd = ls_tap_open(ifname);
	if (fd < 0) {
		fprintf(stderr, "libresockd: %s: %s\n", ifname,
			strerror(errno));
		return 1;
	}
	ls_netif_init(&nif, mac, use_dhcp ? no_ip : fixed_ip, tap_xmit, &fd);
	if (probe_secs != 0)
		nif.tcp_probe_wait = (ls_time_t)probe_secs * 1000;
	if (!use_dhcp && ls_netif_set_route(&nif, netmask, gateway) != 0) {
		fprintf(stderr, "libresockd: bad netmask or gateway\n");
		return 2;
	}
	if (by_name && servers == 0 && !use_dhcp) {
		fprintf(stderr, "libresockd: %s needs a DNS server (use -d)\n",
			target);
		return 2;
	}
	if (!use_dhcp && target != NULL && !by_name &&
	    ls_ip_next_hop(&nif, peer) == NULL) {
		fprintf(stderr, "libresockd: no route to %s (use -g)\n",
			target);
		return 2;
	}
	if (ls_udp_bind(&nif, ECHO_PORT, udp_echo, NULL) != 0) {
		fprintf(stderr, "libresockd: cannot bind echo port\n");
		return 1;
	}
	if (random_bytes(secret, sizeof(secret)) != 0) {
		fprintf(stderr, "libresockd: cannot read /dev/urandom\n");
		return 1;
	}
	ls_tcp_set_secret(&nif, secret);
	if (ls_tcp_listen(&nif, ECHO_PORT, tcp_service, NULL) != 0 ||
	    ls_tcp_listen(&nif, DISCARD_PORT, tcp_service, NULL) != 0) {
		fprintf(stderr, "libresockd: cannot listen\n");
		return 1;
	}
	setup.dns = &dns;
	setup.servers = servers;
	if (servers > 0)
		memcpy(setup.server, server, sizeof(server));
	if (target != NULL && by_name)
		setup.name = name;
	else if (target != NULL)
		setup.peer = peer;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		perror("libresockd: clock_gettime");
		return 1;
	}
	if (use_dhcp) {
		unsigned char key[16];

		if (random_bytes(key, sizeof(key)) != 0 ||
		    ls_dhcp_start(&dhcp, &nif, key, dhcp_event, &setup,
				  to_ms(&ts)) != 0) {
			fprintf(stderr, "libresockd: cannot start DHCP\n");
			return 1;
		}
		printf("libresockd 0.12: DHCP on %s\n", ifname);
	} else {
		/* No address until nobody else is seen to have it. */
		memset(nif.ip, 0, 4);
		ls_arp_probe_start(&nif, fixed_ip, to_ms(&ts));
		probing = 1;
	}
	fflush(stdout);

	while (!failed) {
		struct pollfd p;
		ls_time_t now;
		int ready;

		p.fd = fd;
		p.events = POLLIN;
		p.revents = 0;
		ready = poll(&p, 1, 50);
		if (ready < 0 && errno != EINTR) {
			perror("libresockd: poll");
			break;
		}
		if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
			perror("libresockd: clock_gettime");
			break;
		}
		now = to_ms(&ts);
		if (ready > 0) {
			n = read(fd, buf, sizeof(buf));
			if (n < 0) {
				if (errno == EINTR)
					continue;
				perror("libresockd: read");
				break;
			}
			if (verbose) {
				ls_dump_frame(stdout, buf, (size_t)n);
				fflush(stdout);
			}
			if (!lost())
				ls_ether_input(&nif, buf, (size_t)n, now);
		}
		if (probing) {
			enum ls_arp_probe_state state =
				ls_arp_probe_tick(&nif, now);

			if (state == LS_ARP_TAKEN) {
				fprintf(stderr, "libresockd: 10.0.0.2 is"
						" already in use\n");
				break;
			}
			if (state == LS_ARP_FREE) {
				probing = 0;
				memcpy(nif.ip, fixed_ip, 4);
				ls_arp_announce(&nif, now);
				printf("libresockd 0.12: 10.0.0.2 on %s\n",
				       ifname);
				fflush(stdout);
				have_address(&nif, NULL, &setup, now);
			}
		}
		if (!use_dhcp && nif.arp_lost) {
			fprintf(stderr, "libresockd: another host uses our"
					" address\n");
			break;
		}
		ls_arp_tick(&nif, now);
		ls_tcp_tick(&nif, now);
		ls_ip_tick(&nif, now);
		if (use_dhcp)
			ls_dhcp_tick(&dhcp, now);
		if (setup.have_dns)
			ls_dns_tick(&dns, now);
	}

	close(fd);
	return 1;

usage:
	fprintf(stderr,
		"usage: %s [-v] [-D] [-l percent] [-m netmask]"
		" [-g gateway]"
		" [-d server]"
		" [-c host:port]"
		" [-s bytes] [-p seconds] [interface]\n",
		argv[0]);
	return 2;
}
