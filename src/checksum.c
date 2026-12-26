/*
 * libresock - Internet checksum (RFC 1071)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include "libresock/checksum.h"

unsigned int ls_checksum(const unsigned char *buf, size_t len)
{
	unsigned long sum = 0;

	while (len > 1) {
		sum += ((unsigned long)buf[0] << 8) | buf[1];
		/* Fold as we go so the sum can never overflow. */
		sum = (sum & 0xffff) + (sum >> 16);
		buf += 2;
		len -= 2;
	}
	if (len) {
		sum += (unsigned long)buf[0] << 8;
		sum = (sum & 0xffff) + (sum >> 16);
	}
	return (unsigned int)(~sum & 0xffff);
}
