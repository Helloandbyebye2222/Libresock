/*
 * libresock - DHCP message tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libresock/dhcp.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

#define XID 0x12345678

static int bad;
static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 2 };
static const unsigned char ip[4] = { 10, 0, 0, 2 };
static const unsigned char server[4] = { 10, 0, 0, 1 };

/* An ACK header with these options; returns the length. */
static size_t message(unsigned char *m, const unsigned char *opts, size_t n)
{
	static const unsigned char head[8] = { 2,    1,	   6,	 0,
					       0x12, 0x34, 0x56, 0x78 };
	static const unsigned char cookie[4] = { 99, 130, 83, 99 };

	memset(m, 0, 400);
	memcpy(m, head, sizeof(head));
	memcpy(m + 16, ip, 4);
	memcpy(m + 28, mac, 6);
	memcpy(m + 236, cookie, 4);
	memcpy(m + 240, opts, n);
	return 240 + n;
}

/* Exact-size heap copy so AddressSanitizer catches over-reads. */
static int parse(const unsigned char *m, size_t len, struct ls_dhcp_reply *r)
{
	unsigned char *copy = malloc(len ? len : 1);
	int ret;

	if (copy == NULL)
		exit(1);
	memcpy(copy, m, len);
	ret = ls_dhcp_parse(copy, len, XID, mac, r);
	free(copy);
	return ret;
}

static int try_options(const unsigned char *opts, size_t n)
{
	unsigned char m[400];
	struct ls_dhcp_reply r;

	return parse(m, message(m, opts, n), &r);
}

#define BAD(...)                                                               \
	do {                                                                   \
		static const unsigned char o_[] = { __VA_ARGS__ };             \
		CHECK(try_options(o_, sizeof(o_)) == -1);                      \
	} while (0)

/* message type ACK, server ID, lease of 800 seconds */
#define ACK   53, 1, 5
#define SID   54, 4, 10, 0, 0, 1
#define LEASE 51, 4, 0, 0, 3, 32

static void test_build(void)
{
	unsigned char m[LS_DHCP_MSG_LEN];

	CHECK(ls_dhcp_build(m, sizeof(m), LS_DHCP_DISCOVER, XID, mac, NULL,
			    NULL, NULL) == LS_DHCP_MSG_LEN);
	CHECK(m[0] == 1 && m[4] == 0x12 && m[7] == 0x78);
	CHECK(memcmp(m + 28, mac, 6) == 0);
	CHECK(m[240] == 53 && m[242] == LS_DHCP_DISCOVER && m[243] == 55);

	CHECK(ls_dhcp_build(m, sizeof(m), LS_DHCP_REQUEST, XID, mac, NULL, ip,
			    server) == LS_DHCP_MSG_LEN);
	CHECK(m[12] == 0 && m[243] == 50 && memcmp(m + 245, ip, 4) == 0);
	CHECK(m[249] == 54 && memcmp(m + 251, server, 4) == 0);

	CHECK(ls_dhcp_build(m, sizeof(m), LS_DHCP_REQUEST, XID, mac, ip, NULL,
			    NULL) == LS_DHCP_MSG_LEN);
	CHECK(memcmp(m + 12, ip, 4) == 0 && m[243] == 55);

	CHECK(ls_dhcp_build(m, sizeof(m) - 1, LS_DHCP_DISCOVER, XID, mac, NULL,
			    NULL, NULL) == -1);
	CHECK(ls_dhcp_build(m, sizeof(m), LS_DHCP_DISCOVER, XID, mac, ip, NULL,
			    NULL) == -1);
	CHECK(ls_dhcp_build(m, sizeof(m), LS_DHCP_REQUEST, XID, mac, NULL, NULL,
			    NULL) == -1);
	CHECK(ls_dhcp_build(m, sizeof(m), LS_DHCP_REQUEST, XID, mac, NULL, ip,
			    NULL) == -1);
	CHECK(ls_dhcp_build(m, sizeof(m), LS_DHCP_REQUEST, XID, mac, ip, ip,
			    server) == -1);
}

static void test_parse(void)
{
	static const unsigned char full[] = { ACK, SID, LEASE, 1, 4,  255, 255,
					      255, 0,	3,     8, 10, 0,   0,
					      1,   10,	0,     0, 9,  6,   4,
					      1,   1,	1,     1, 255 };
	unsigned char m[400];
	struct ls_dhcp_reply r;
	size_t len, i;

	len = message(m, full, sizeof(full));
	CHECK(parse(m, len, &r) == 0);
	CHECK(r.type == LS_DHCP_ACK && memcmp(r.ip, ip, 4) == 0);
	CHECK(memcmp(r.server, server, 4) == 0 && r.netmask[2] == 255);
	CHECK(r.router[3] == 1 && r.dns[0] == 1);
	CHECK(r.lease == 800 && r.t1 == 400 && r.t2 == 700);

	for (i = 0; i < len; i++)
		CHECK(parse(m, i, &r) == -1);

	/* Each of the checked header fields. */
	{
		static const size_t field[] = { 0, 1, 2, 7, 33, 236 };

		for (i = 0; i < sizeof(field) / sizeof(field[0]); i++) {
			m[field[i]] ^= 1;
			CHECK(parse(m, len, &r) == -1);
			m[field[i]] ^= 1;
		}
	}
	m[16] = 224;
	CHECK(parse(m, len, &r) == -1);

	BAD(ACK, SID, LEASE);		       /* no end marker */
	BAD(ACK, SID, LEASE, 12, 9, 'a', 255); /* overrun */
	BAD(ACK, SID, LEASE, 12);	       /* no length byte */
	BAD(SID, LEASE, 255);		       /* no type */
	BAD(ACK, LEASE, 255);		       /* no server */
	BAD(ACK, SID, 255);		       /* ACK with no lease */
	BAD(ACK, SID, 51, 4, 0, 0, 0, 0, 255);
	BAD(ACK, SID, LEASE, 1, 3, 255, 255, 255, 255);
	BAD(ACK, SID, LEASE, 1, 4, 255, 0, 255, 0, 255);
	BAD(ACK, SID, LEASE, 3, 0, 255);
	BAD(ACK, SID, LEASE, 6, 5, 1, 1, 1, 1, 1, 255);
	BAD(ACK, SID, LEASE, LEASE, 255); /* twice */
	BAD(53, 1, 1, SID, LEASE, 255);	  /* not a reply type */
}

static void test_types(void)
{
	static const unsigned char nak[] = { 53, 1, 6, SID, 255 };
	static const unsigned char offer[] = { 53, 1, 2, SID, 255 };
	static const unsigned char times[] = {
		ACK, SID, LEASE, 58, 4, 0, 0, 3, 0, 59, 4, 0, 0, 0, 1, 255
	};
	unsigned char m[400];
	struct ls_dhcp_reply r;

	CHECK(parse(m, message(m, nak, sizeof(nak)), &r) == 0);
	CHECK(r.type == LS_DHCP_NAK && r.ip[0] == 0);
	CHECK(parse(m, message(m, offer, sizeof(offer)), &r) == 0);
	CHECK(r.type == LS_DHCP_OFFER && r.lease == 0);
	CHECK(parse(m, message(m, times, sizeof(times)), &r) == 0);
	CHECK(r.t1 == 400 && r.t2 == 700);
}

static void test_overload(void)
{
	static const unsigned char both[] = { 52, 1, 3, 255 };
	static const unsigned char file[] = { ACK, SID, 255 };
	static const unsigned char sname[] = { LEASE, 255 };
	unsigned char m[400];
	struct ls_dhcp_reply r;
	size_t len;

	len = message(m, both, sizeof(both));
	memcpy(m + 108, file, sizeof(file));
	memcpy(m + 44, sname, sizeof(sname));
	CHECK(parse(m, len, &r) == 0);
	CHECK(r.type == LS_DHCP_ACK && r.lease == 800);
	m[44 + sizeof(sname) - 1] = 0; /* sname has no end marker */
	CHECK(parse(m, len, &r) == -1);

	BAD(ACK, SID, LEASE, 52, 1, 0, 255);
	BAD(ACK, SID, LEASE, 52, 1, 4, 255);
	BAD(ACK, SID, LEASE, 52, 1, 1, 255); /* empty file field */
}

int main(void)
{
	test_build();
	test_parse();
	test_types();
	test_overload();
	if (bad) {
		fprintf(stderr, "DHCP tests failed\n");
		return 1;
	}
	printf("DHCP tests passed\n");
	return 0;
}
