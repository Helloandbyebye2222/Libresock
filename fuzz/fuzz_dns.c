/*
 * libresock - fuzz target for DNS replies
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/dns.h"
#include "bytes.h"

#define NAME "example.com"

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

/*
 * The input is parsed twice: as a whole reply, and as the flags, answer
 * count and records of a reply to the right question, which the fuzzer
 * would rarely build by itself.
 */
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	struct ls_dns_answer answer;
	unsigned char msg[512];
	size_t len;
	int n;

	/* Expect the reply's own ID, so that it is always right. */
	ls_dns_parse_reply(data, size, size >= 2 ? get16(data) : 0, NAME,
			   &answer);

	n = ls_dns_build_query(msg, sizeof(msg), 1, NAME);
	if (n < 0 || size < 4)
		return 0;
	len = size - 4;
	if (len > sizeof(msg) - (size_t)n)
		len = sizeof(msg) - (size_t)n;
	memcpy(msg + 2, data, 2);     /* flags */
	memcpy(msg + 6, data + 2, 2); /* answer count */
	memcpy(msg + n, data + 4, len);
	ls_dns_parse_reply(msg, (size_t)n + len, 1, NAME, &answer);
	return 0;
}
