# libresock - a free TCP/IP stack
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Alexander

CC       = cc
AR       = ar
CFLAGS   = -std=gnu89 -Wall -Wextra -Wdeclaration-after-statement -g
CPPFLAGS = -Iinclude
CLANG_FORMAT = clang-format
FORMAT_SRCS  = $(wildcard include/libresock/*.h src/*.[ch] apps/*.c tests/*.c)

LIB      = libresock.a
DAEMON   = libresockd
LIBOBJS  = src/tap.o src/dump.o src/ether.o src/arp.o \
	  src/checksum.o src/ip.o src/icmp.o src/udp.o src/tcp.o \
	  src/tcp_input.o src/tcp_output.o \
	  src/tcp_cc.o src/tcp_pmtu.o \
	  src/siphash.o src/dns.o \
	  src/dns_resolver.o
HEADERS  = include/libresock/tap.h include/libresock/dump.h \
	  include/libresock/ether.h include/libresock/arp.h \
	  include/libresock/checksum.h include/libresock/ip.h \
	  include/libresock/icmp.h include/libresock/udp.h \
	  include/libresock/tcp.h include/libresock/time.h \
	  include/libresock/dns.h \
	  src/tcp_internal.h src/siphash.h src/bytes.h

all: $(LIB) $(DAEMON)

$(LIB): $(LIBOBJS)
	$(AR) rcs $@ $(LIBOBJS)

$(DAEMON): apps/libresockd.o $(LIB)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ apps/libresockd.o $(LIB)

TESTS    = tests/test_dump tests/test_arp tests/test_ip tests/test_udp tests/test_tcp \
	  tests/test_siphash tests/test_dns \
	  tests/test_resolver
TESTOBJS = $(TESTS:=.o)

$(TESTS): %: %.o $(LIB)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB)

$(LIBOBJS) apps/libresockd.o $(TESTOBJS): $(HEADERS)

check: $(TESTS)
	./tests/test_dump
	./tests/test_arp
	./tests/test_ip
	./tests/test_udp
	./tests/test_tcp
	./tests/test_siphash
	./tests/test_dns
	./tests/test_resolver

format:
	$(CLANG_FORMAT) -i $(FORMAT_SRCS)

format-check:
	$(CLANG_FORMAT) --dry-run -Werror $(FORMAT_SRCS)

clean:
	rm -f src/*.o apps/*.o tests/*.o $(LIB) $(DAEMON) $(TESTS)

.PHONY: all check format format-check clean
