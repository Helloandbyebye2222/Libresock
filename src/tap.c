/*
 * libresock - TAP device access
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/if_tun.h>

#include "libresock/tap.h"

int ls_tap_open(const char *name)
{
	struct ifreq ifr;
	int fd, saved;

	/* Refuse to truncate: it could attach to a different interface. */
	if (name == NULL || name[0] == '\0' || strlen(name) >= IFNAMSIZ) {
		errno = EINVAL;
		return -1;
	}

	fd = open("/dev/net/tun", O_RDWR);
	if (fd < 0)
		return -1;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TAP | IFF_NO_PI;	/* raw Ethernet frames */
	strcpy(ifr.ifr_name, name);

	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}
