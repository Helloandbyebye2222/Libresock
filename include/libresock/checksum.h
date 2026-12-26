/*
 * libresock - Internet checksum (RFC 1071)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_CHECKSUM_H
#define LIBRESOCK_CHECKSUM_H

#include <stddef.h>

/*
 * Checksum of len bytes.  Store the result big-endian.  Running it over
 * data that already holds a correct checksum gives 0.
 */
unsigned int ls_checksum(const unsigned char *buf, size_t len);

/*
 * The same over an IPv4 pseudo-header followed by the len bytes at seg,
 * as UDP and TCP require.
 */
unsigned int ls_checksum_pseudo(const unsigned char *src,
				const unsigned char *dst, unsigned int proto,
				const unsigned char *seg, size_t len);

#endif
