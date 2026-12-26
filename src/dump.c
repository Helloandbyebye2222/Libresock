/*
 * libresock - frame dumper
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include "libresock/dump.h"

#define ETH_HDR_LEN 14

static void dump_mac(FILE *out, const unsigned char *m)
{
	fprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3],
		m[4], m[5]);
}

static const char *type_name(unsigned int type)
{
	switch (type) {
	case 0x0800:
		return "IPv4";
	case 0x0806:
		return "ARP";
	case 0x86dd:
		return "IPv6";
	default:
		return "unknown";
	}
}

void ls_dump_frame(FILE *out, const unsigned char *buf, size_t len)
{
	size_t i;
	unsigned int type;

	if (len < ETH_HDR_LEN) {
		fprintf(out, "short frame, %lu bytes\n", (unsigned long)len);
	} else {
		type = ((unsigned int)buf[12] << 8) | buf[13];
		dump_mac(out, buf + 6);
		fprintf(out, " -> ");
		dump_mac(out, buf);
		fprintf(out, " type 0x%04x (%s), %lu bytes\n", type,
			type_name(type), (unsigned long)len);
	}

	for (i = 0; i < len; i++) {
		if (i % 16 == 0)
			fprintf(out, "  %04lx ", (unsigned long)i);
		fprintf(out, " %02x", buf[i]);
		if (i % 16 == 15 || i + 1 == len)
			fputc('\n', out);
	}
}
