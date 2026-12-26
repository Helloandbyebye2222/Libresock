/*
 * libresock - big-endian (network order) integers; not a public header
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_BYTES_H
#define LIBRESOCK_BYTES_H

#include <stdint.h>

/* The pointers need no alignment. */
static __inline__ unsigned int get16(const unsigned char *p)
{
	return ((unsigned int)p[0] << 8) | p[1];
}

static __inline__ uint32_t get32(const unsigned char *p)
{
	return ((uint32_t)get16(p) << 16) | get16(p + 2);
}

static __inline__ void put16(unsigned char *p, unsigned int v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)(v & 0xff);
}

static __inline__ void put32(unsigned char *p, uint32_t v)
{
	put16(p, v >> 16);
	put16(p + 2, v & 0xffff);
}

/* 0.0.0.0: the interface has no address yet. */
static __inline__ int ip_unset(const unsigned char *ip)
{
	return (ip[0] | ip[1] | ip[2] | ip[3]) == 0;
}

/* 255.255.255.255, the limited broadcast address */
static __inline__ int ip_broadcast(const unsigned char *ip)
{
	return (ip[0] & ip[1] & ip[2] & ip[3]) == 0xff;
}

#endif
