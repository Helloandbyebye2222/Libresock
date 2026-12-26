/*
 * libresock - fuzz target for DHCP replies
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <string.h>

#include "libresock/dhcp.h"
#include "bytes.h"

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

/*
 * The input is parsed twice: as a whole reply, and as the sname, file and
 * options of a reply with a correct header.
 */
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 2 };
	static const unsigned char cookie[4] = { 99, 130, 83, 99 };
	struct ls_dhcp_reply reply;
	unsigned char msg[576] = { 2, 1, 6 };
	size_t fields = 192, len = 0;

	/* Expect the reply's own ID, so that it is always right. */
	ls_dhcp_parse(data, size, size >= 8 ? get32(data + 4) : 0, mac, &reply);

	put32(msg + 4, 1);
	msg[16] = 10;
	memcpy(msg + 28, mac, 6);
	memcpy(msg + 236, cookie, 4);
	if (size < fields)
		fields = size;
	memcpy(msg + 44, data, fields);
	if (size > fields) {
		len = size - fields;
		if (len > sizeof(msg) - 240)
			len = sizeof(msg) - 240;
		memcpy(msg + 240, data + fields, len);
	}
	ls_dhcp_parse(msg, 240 + len, 1, mac, &reply);
	return 0;
}
