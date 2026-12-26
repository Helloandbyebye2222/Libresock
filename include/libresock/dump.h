/*
 * libresock - frame dumper
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_DUMP_H
#define LIBRESOCK_DUMP_H

#include <stddef.h>
#include <stdio.h>

/* Print a summary of an Ethernet frame followed by a hex dump. */
void ls_dump_frame(FILE *out, const unsigned char *buf, size_t len);

#endif
