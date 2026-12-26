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

#include "libresock/dump.h"
#include "libresock/ether.h"
#include "libresock/tap.h"

static int loss;		/* percentage of frames to drop, for testing */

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

#define ECHO_PORT 7
#define DISCARD_PORT 9	/* RFC 863 */

static void udp_echo(struct ls_netif *nif, const struct ls_udp_peer *peer,
		     const unsigned char *data, size_t len, ls_time_t now,
		     void *ctx)
{
	(void)ctx;
	/* Never answer another echo service: that would loop forever. */
	if (peer->port == 0 || peer->port == ECHO_PORT)
		return;
	ls_udp_send(nif, peer->ip, peer->local_port, peer->port,
		    data, len, now);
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

/* Unpredictable start for TCP sequence numbers. */
static uint32_t random_seed(void)
{
	uint32_t seed = 0;
	int fd = open("/dev/urandom", O_RDONLY);

	if (fd < 0 || read(fd, &seed, sizeof(seed)) != (ssize_t)sizeof(seed))
		seed = (uint32_t)time(NULL);
	if (fd >= 0)
		close(fd);
	return seed;
}

int main(int argc, char **argv)
{
	static const unsigned char mac[6] = { 0x02, 0, 0, 0, 0, 0x02 };
	static const unsigned char ip[4] = { 10, 0, 0, 2 };
	static unsigned char buf[2048];
	static struct ls_netif nif;
	const char *ifname = "tap0";
	struct timespec ts;
	int verbose = 0;
	int fd, i = 1;
	ssize_t n;

	if (i < argc && strcmp(argv[i], "-v") == 0) {
		verbose = 1;
		i++;
	}
	if (i + 1 < argc && strcmp(argv[i], "-l") == 0) {
		loss = atoi(argv[i + 1]);
		if (loss < 0 || loss > 90) {
			fprintf(stderr, "libresockd: loss must be 0 to 90\n");
			return 2;
		}
		i += 2;
	}
	if (i < argc && argv[i][0] != '-')
		ifname = argv[i++];
	if (i < argc) {
		fprintf(stderr, "usage: %s [-v] [-l percent] [interface]\n", argv[0]);
		return 2;
	}

	fd = ls_tap_open(ifname);
	if (fd < 0) {
		fprintf(stderr, "libresockd: %s: %s\n", ifname, strerror(errno));
		return 1;
	}
	ls_netif_init(&nif, mac, ip, tap_xmit, &fd);
	if (ls_udp_bind(&nif, ECHO_PORT, udp_echo, NULL) != 0) {
		fprintf(stderr, "libresockd: cannot bind echo port\n");
		return 1;
	}
	nif.tcp_isn = random_seed();
	if (ls_tcp_listen(&nif, ECHO_PORT, tcp_service, NULL) != 0 ||
	    ls_tcp_listen(&nif, DISCARD_PORT, tcp_service, NULL) != 0) {
		fprintf(stderr, "libresockd: cannot listen\n");
		return 1;
	}
	printf("libresockd 0.01: 10.0.0.2 on %s\n", ifname);
	fflush(stdout);

	for (;;) {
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
		now = (ls_time_t)ts.tv_sec * 1000 +
		      (ls_time_t)(ts.tv_nsec / 1000000);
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
				ls_ether_input(&nif, buf, (size_t)n,
					       now);
		}
		ls_tcp_tick(&nif, now);
	}

	close(fd);
	return 1;
}
