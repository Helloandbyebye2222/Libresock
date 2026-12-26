/*
 * libresock - SipHash-2-4
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include "siphash.h"

/* b must be 1 to 63: a shift by 64 would be undefined. */
#define ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))

#define ROUND(v)                                                               \
	do {                                                                   \
		v[0] += v[1];                                                  \
		v[1] = ROTL(v[1], 13);                                         \
		v[1] ^= v[0];                                                  \
		v[0] = ROTL(v[0], 32);                                         \
		v[2] += v[3];                                                  \
		v[3] = ROTL(v[3], 16);                                         \
		v[3] ^= v[2];                                                  \
		v[0] += v[3];                                                  \
		v[3] = ROTL(v[3], 21);                                         \
		v[3] ^= v[0];                                                  \
		v[2] += v[1];                                                  \
		v[1] = ROTL(v[1], 17);                                         \
		v[1] ^= v[2];                                                  \
		v[2] = ROTL(v[2], 32);                                         \
	} while (0)

/* Read n (at most 8) bytes as a little-endian number. */
static uint64_t load_le(const unsigned char *p, size_t n)
{
	uint64_t v = 0;
	size_t i;

	for (i = 0; i < n; i++)
		v |= (uint64_t)p[i] << (8 * i);
	return v;
}

static void compress(uint64_t *v, uint64_t m)
{
	v[3] ^= m;
	ROUND(v);
	ROUND(v);
	v[0] ^= m;
}

uint64_t ls_siphash(const unsigned char *key, const unsigned char *data,
		    size_t len)
{
	uint64_t k0 = load_le(key, 8);
	uint64_t k1 = load_le(key + 8, 8);
	uint64_t v[4];
	size_t left = len;
	int i;

	v[0] = k0 ^ 0x736f6d6570736575ULL;
	v[1] = k1 ^ 0x646f72616e646f6dULL;
	v[2] = k0 ^ 0x6c7967656e657261ULL;
	v[3] = k1 ^ 0x7465646279746573ULL;

	for (; left >= 8; left -= 8, data += 8)
		compress(v, load_le(data, 8));
	/* The last word holds the remaining bytes and the length. */
	compress(v, load_le(data, left) | ((uint64_t)(len & 0xff) << 56));

	v[2] ^= 0xff;
	for (i = 0; i < 4; i++)
		ROUND(v);
	return v[0] ^ v[1] ^ v[2] ^ v[3];
}
