#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Delay both pipe drain and reply within one native operation."""

import struct
import sys
import time

# sleep: hold the write for less than the shared operation deadline.
time.sleep(1.7)
source = sys.stdin.buffer
length, = struct.unpack('>I', source.read(4))
source.read(length)
# sleep: make the two phases together exceed the shared operation deadline.
time.sleep(1.7)
payload = bytes(8) + b'\x01e'
sys.stdout.buffer.write(struct.pack('>IBB', len(payload) + 2, 1, 70) + payload)
sys.stdout.buffer.flush()
