# libresock - a free TCP/IP stack
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Alexander

CC       = cc
AR       = ar
CFLAGS   = -std=gnu89 -Wall -Wextra -Wdeclaration-after-statement -g
CPPFLAGS = -Iinclude
CLANG_FORMAT = clang-format
FORMAT_SRCS  = $(wildcard include/libresock/*.h src/*.[ch] apps/*.c tests/*.c fuzz/*.c)

LIB      = libresock.a
DAEMON   = libresockd
LIBOBJS  = src/tap.o src/dump.o src/ether.o src/arp.o \
	  src/checksum.o src/ip.o src/ip_reasm.o src/icmp.o src/udp.o src/tcp.o \
	  src/tcp_input.o src/tcp_output.o src/tcp_syn.o \
	  src/tcp_cc.o src/tcp_pmtu.o src/tcp_sack.o \
	  src/siphash.o src/dns.o \
	  src/dns_resolver.o src/dhcp.o \
	  src/dhcp_client.o
HEADERS  = include/libresock/tap.h include/libresock/dump.h \
	  include/libresock/ether.h include/libresock/arp.h \
	  include/libresock/checksum.h include/libresock/ip.h \
	  include/libresock/icmp.h include/libresock/udp.h \
	  include/libresock/ip_reasm.h \
	  include/libresock/tcp.h include/libresock/time.h \
	  include/libresock/dns.h include/libresock/dhcp.h \
	  include/libresock/dhcp_client.h \
	  src/tcp_internal.h src/siphash.h src/bytes.h

all: $(LIB) $(DAEMON)

$(LIB): $(LIBOBJS)
	$(AR) rcs $@ $(LIBOBJS)

$(DAEMON): apps/libresockd.o $(LIB)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ apps/libresockd.o $(LIB)

TESTS    = tests/test_dump tests/test_arp tests/test_ip tests/test_udp tests/test_tcp \
	  tests/test_siphash tests/test_dns \
	  tests/test_resolver tests/test_dhcp \
	  tests/test_dhcp_client tests/test_sack tests/test_reasm \
	  tests/test_simopen tests/test_dnstcp \
	  tests/test_ts tests/test_nagle \
	  tests/test_abort tests/test_keepalive tests/test_synflood \
	  tests/test_icmp tests/test_conflict \
	  tests/test_route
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
	./tests/test_dhcp
	./tests/test_dhcp_client
	./tests/test_sack
	./tests/test_reasm
	./tests/test_simopen
	./tests/test_dnstcp
	./tests/test_ts
	./tests/test_nagle
	./tests/test_abort
	./tests/test_keepalive
	./tests/test_synflood
	./tests/test_icmp
	./tests/test_conflict
	./tests/test_route

# libFuzzer targets, built from the sources so that all of it is
# instrumented.
FUZZ_CC     = clang
FUZZ_CFLAGS = -std=gnu89 -Wall -Wextra -g -O1 \
	      -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all
# seconds for each target
FUZZ_TIME   = 30
# Two connections, to clear less for each input, small buffers, so that
# they wrap, and short SYN queues, so that they fill.
FUZZ_DEFS   = -DLS_TCP_CONNS=2 -DLS_TCP_WINDOW=4096 -DLS_TCP_SNDBUF=4096 \
	      -DLS_TCP_SYNS=2 -DLS_TCP_ROLLING_SYNS=2
FUZZERS     = fuzz/fuzz_ether fuzz/fuzz_dns fuzz/fuzz_dhcp \
	      fuzz/fuzz_reasm
LIBSRCS     = $(LIBOBJS:.o=.c)

$(FUZZERS): %: %.c $(LIBSRCS) $(HEADERS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_DEFS) $(CPPFLAGS) -Isrc -o $@ $< $(LIBSRCS)

fuzz: $(FUZZERS)
	mkdir -p fuzz/corpus_ether fuzz/corpus_dns fuzz/corpus_dhcp \
		fuzz/corpus_reasm
	./fuzz/fuzz_ether -max_len=4096 -max_total_time=$(FUZZ_TIME) \
		-artifact_prefix=fuzz/ fuzz/corpus_ether fuzz/seeds_ether
	./fuzz/fuzz_dns -max_len=512 -max_total_time=$(FUZZ_TIME) \
		-artifact_prefix=fuzz/ fuzz/corpus_dns
	./fuzz/fuzz_dhcp -max_len=576 -max_total_time=$(FUZZ_TIME) \
		-artifact_prefix=fuzz/ fuzz/corpus_dhcp
	./fuzz/fuzz_reasm -max_len=4096 -max_total_time=$(FUZZ_TIME) \
		-artifact_prefix=fuzz/ fuzz/corpus_reasm

format:
	$(CLANG_FORMAT) -i $(FORMAT_SRCS)

format-check:
	$(CLANG_FORMAT) --dry-run -Werror $(FORMAT_SRCS)

clean:
	rm -f src/*.o apps/*.o tests/*.o $(LIB) $(DAEMON) $(TESTS) $(FUZZERS)

.PHONY: all check fuzz format format-check clean
