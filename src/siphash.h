/*
 * libresock - SipHash-2-4, a keyed hash for short inputs
 * (J-P. Aumasson and D. J. Bernstein); not a public header
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_SIPHASH_H
#define LIBRESOCK_SIPHASH_H

#include <stddef.h>
#include <stdint.h>

#define LS_SIPHASH_KEY_LEN 16

/* Hash len bytes of data under a 16-byte key.  data needs no alignment. */
uint64_t ls_siphash(const unsigned char *key, const unsigned char *data,
		    size_t len);

#endif
