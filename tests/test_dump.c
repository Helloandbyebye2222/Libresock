/*
 * libresock - frame dumper tests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#include <stdio.h>
#include <string.h>

#include "libresock/dump.h"

static int check(const unsigned char *frame, size_t len, const char *want)
{
	char out[1024];
	size_t n;
	FILE *f = tmpfile();

	if (f == NULL) {
		perror("tmpfile");
		return 1;
	}
	ls_dump_frame(f, frame, len);
	rewind(f);
	n = fread(out, 1, sizeof(out) - 1, f);
	out[n] = '\0';
	fclose(f);

	if (strstr(out, want) == NULL) {
		fprintf(stderr, "FAIL: wanted \"%s\" in:\n%s", want, out);
		return 1;
	}
	return 0;
}

int main(void)
{
	static const unsigned char arp[14] = { 0xff, 0xff, 0xff, 0xff, 0xff,
					       0xff, 0x02, 0x00, 0x00, 0x00,
					       0x00, 0x01, 0x08, 0x06 };
	int bad = 0;

	bad += check(
		arp, sizeof(arp),
		"02:00:00:00:00:01 -> ff:ff:ff:ff:ff:ff type 0x0806 (ARP)");
	bad += check(arp, 13, "short frame, 13 bytes");

	printf("%s\n", bad ? "tests failed" : "all tests passed");
	return bad != 0;
}
