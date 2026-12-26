/*
 * libresock - DNS message tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libresock/dns.h"

#define CHECK(x)                                                               \
	do {                                                                   \
		if (!(x)) {                                                    \
			fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);   \
			bad++;                                                 \
		}                                                              \
	} while (0)

static int bad;
static struct ls_dns_answer ans;

/* Exact-size heap copy so AddressSanitizer catches over-reads. */
static enum ls_dns_status parse(const unsigned char *msg, size_t len)
{
	unsigned char *copy = malloc(len ? len : 1);
	enum ls_dns_status s;

	if (copy == NULL)
		exit(1);
	memcpy(copy, msg, len);
	s = ls_dns_parse_reply(copy, len, 0x1234, "a.io", &ans);
	free(copy);
	return s;
}

/* a.io CNAME b.io (TTL 60), b.io A 1.2.3.4 (TTL 300) */
static const unsigned char good[] = {
	0x12, 0x34, 0x81, 0x80, 0,   1, 0, 2, 0, 0,  0, 0,
	1,    'a',  2,	  'i',	'o', 0, 0, 1, 0, 1,	   /* 12: question */
	0xc0, 12,   0,	  5,	0,   1, 0, 0, 0, 60, 0, 4, /* 22: CNAME */
	1,    'B',  0xc0, 14,				   /* 34: b.io */
	0xc0, 34,   0,	  1,	0,   1, 0, 0, 1, 44, 0, 4, /* 38: A */
	1,    2,    3,	  4
};

/* Parse the good reply with one byte changed. */
static enum ls_dns_status patched(size_t at, unsigned char value)
{
	unsigned char msg[sizeof(good)];

	memcpy(msg, good, sizeof(good));
	msg[at] = value;
	return parse(msg, sizeof(msg));
}

static void test_query(void)
{
	unsigned char q[LS_DNS_MAX_QUERY];
	char name[300];
	int i;

	CHECK(ls_dns_build_query(q, sizeof(q), 0x1234, "a.io") == 22);
	CHECK(memcmp(q + 12, good + 12, 10) == 0);
	CHECK(q[0] == 0x12 && q[1] == 0x34 && q[2] == 1 && q[5] == 1);
	CHECK(ls_dns_build_query(q, sizeof(q), 1, "a.io.") == 22);
	CHECK(ls_dns_build_query(q, 21, 1, "a.io") == -1);
	CHECK(ls_dns_build_query(q, sizeof(q), 1, "") == -1);
	CHECK(ls_dns_build_query(q, sizeof(q), 1, ".") == -1);
	CHECK(ls_dns_build_query(q, sizeof(q), 1, "a..io") == -1);
	CHECK(ls_dns_build_query(q, sizeof(q), 1, ".io") == -1);
	CHECK(ls_dns_build_query(q, sizeof(q), 1, "io..") == -1);

	memset(name, 'x', sizeof(name));
	name[64] = '\0';
	CHECK(ls_dns_build_query(q, sizeof(q), 1, name) == -1);
	name[63] = '\0';
	CHECK(ls_dns_build_query(q, sizeof(q), 1, name) > 0);
	name[63] = 'x';
	name[64] = 'x';
	for (i = 63; i < LS_DNS_MAX_NAME; i += 64)
		name[i] = '.';
	name[LS_DNS_MAX_NAME] = '\0';
	CHECK(ls_dns_build_query(q, sizeof(q), 1, name) == LS_DNS_MAX_QUERY);
	name[LS_DNS_MAX_NAME] = 'x';
	name[LS_DNS_MAX_NAME + 1] = '\0';
	CHECK(ls_dns_build_query(q, sizeof(q), 1, name) == -1);
}

int main(void)
{
	static const unsigned char ip[4] = { 1, 2, 3, 4 };
	unsigned char msg[sizeof(good)];
	size_t n;
	int i, j;

	test_query();

	CHECK(parse(good, sizeof(good)) == LS_DNS_OK);
	CHECK(memcmp(ans.ip, ip, 4) == 0 && ans.ttl == 60);
	CHECK(ls_dns_parse_reply(good, sizeof(good), 0x1234, "A.IO.", &ans) ==
	      LS_DNS_OK);
	CHECK(ls_dns_parse_reply(good, sizeof(good), 0x1235, "a.io", &ans) ==
	      LS_DNS_BAD);
	CHECK(ls_dns_parse_reply(good, sizeof(good), 0x1234, "a.i", &ans) ==
	      LS_DNS_BAD);

	for (n = 0; n < sizeof(good); n++)
		CHECK(parse(good, n) == LS_DNS_BAD);

	CHECK(patched(2, 0x01) == LS_DNS_BAD); /* a query */
	CHECK(patched(2, 0x89) == LS_DNS_BAD); /* wrong opcode */
	CHECK(patched(5, 2) == LS_DNS_BAD);    /* two questions */
	CHECK(patched(2, 0x83) == LS_DNS_TRUNCATED);
	CHECK(patched(3, 0x83) == LS_DNS_NO_NAME);
	CHECK(patched(3, 0x82) == LS_DNS_SERVER_FAILURE);
	CHECK(patched(7, 1) == LS_DNS_NO_ADDRESS);   /* CNAME only */
	CHECK(patched(7, 3) == LS_DNS_OK);	     /* stops at the A */
	CHECK(patched(39, 12) == LS_DNS_NO_ADDRESS); /* A for a.io */
	CHECK(patched(49, 3) == LS_DNS_BAD);	     /* short A */
	CHECK(patched(33, 5) == LS_DNS_BAD);	     /* CNAME length */

	/* Pointers: to itself, forwards, into the header, and a loop. */
	CHECK(patched(23, 22) == LS_DNS_BAD);
	CHECK(patched(23, 38) == LS_DNS_BAD);
	CHECK(patched(23, 0) == LS_DNS_BAD);
	CHECK(patched(37, 34) == LS_DNS_BAD);
	CHECK(patched(34, 0x41) == LS_DNS_BAD); /* label type */
	CHECK(patched(35, '.') == LS_DNS_BAD);

	/* Random damage must never crash or hang. */
	srand(1);
	for (i = 0; i < 200000; i++) {
		memcpy(msg, good, sizeof(good));
		for (j = rand() % 4; j >= 0; j--)
			msg[rand() % sizeof(msg)] = (unsigned char)rand();
		parse(msg,
		      rand() % 4 ? sizeof(msg) : (size_t)rand() % sizeof(msg));
	}

	if (bad)
		return 1;
	printf("test_dns: ok\n");
	return 0;
}
