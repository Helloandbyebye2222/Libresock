/*
 * libresock - TAP device access
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Alexander
 */
#ifndef LIBRESOCK_TAP_H
#define LIBRESOCK_TAP_H

/*
 * Attach to the TAP interface called name, creating it if permitted.
 * Returns a file descriptor, or -1 with errno set.
 */
int ls_tap_open(const char *name);

#endif
