/*
 * libresock - Internet checksum (RFC 1071)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/checksum.h"
#include "bytes.h"

#define PSEUDO_LEN 12

/*
 * Add buf to a running ones' complement sum.  Only the last piece of a
 * message may have an odd length.
 */
static unsigned long add(unsigned long sum, const unsigned char *buf,
			 size_t len)
{
	while (len > 1) {
		sum += get16(buf);
		/* Fold as we go so the sum can never overflow. */
		sum = (sum & 0xffff) + (sum >> 16);
		buf += 2;
		len -= 2;
	}
	if (len) {
		sum += (unsigned long)buf[0] << 8;
		sum = (sum & 0xffff) + (sum >> 16);
	}
	return sum;
}

static unsigned int finish(unsigned long sum)
{
	return (unsigned int)(~sum & 0xffff);
}

unsigned int ls_checksum(const unsigned char *buf, size_t len)
{
	return finish(add(0, buf, len));
}

unsigned int ls_checksum_pseudo(const unsigned char *src,
				const unsigned char *dst, unsigned int proto,
				const unsigned char *seg, size_t len)
{
	unsigned char pseudo[PSEUDO_LEN];

	memcpy(pseudo, src, 4);
	memcpy(pseudo + 4, dst, 4);
	pseudo[8] = 0;
	pseudo[9] = (unsigned char)proto;
	put16(pseudo + 10, (unsigned int)len);
	return finish(add(add(0, pseudo, sizeof(pseudo)), seg, len));
}
