#!/usr/bin/env python3
# libresock - end-to-end TCP echo check
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Alexander
"""Send random bytes to the echo port and check they all come back."""
import os
import socket
import sys
import threading
import time

size = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
data = os.urandom(size)
start = time.time()
s = socket.create_connection(("10.0.0.2", 7), timeout=60)
s.settimeout(60)


def send():
    s.sendall(data)
    s.shutdown(socket.SHUT_WR)


threading.Thread(target=send, daemon=True).start()
back = bytearray()
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    back += chunk
ok = bytes(back) == data
print("%s: sent %d, got %d, %.1f s"
      % ("PASS" if ok else "FAIL", size, len(back), time.time() - start))
sys.exit(0 if ok else 1)
