#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Drain native commands and return small framed replies."""

import os
import struct
import sys

sys.dont_write_bytecode = True
from atomic_marker import publish_marker

publish_marker(sys.argv[0] + '.pid', str(os.getpid()).encode())
source = sys.stdin.buffer
sink = sys.stdout.buffer
while True:
    prefix = source.read(4)
    if len(prefix) != 4:
        break
    size, = struct.unpack('>I', prefix)
    body = source.read(size)
    if len(body) != size:
        break
    kind = 70 if body[1] == 101 else 68
    payload = bytes(8) + b'\x01e' if kind == 70 else b'{}'
    sink.write(struct.pack('>IBB', len(payload) + 2, 1, kind) + payload)
    sink.flush()
