#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Interleave native video frames with solicited surface control replies."""

import struct
import sys

assert "--surface-capture" in sys.argv


def send(kind, body):
    """Send a complete native reply or video frame."""
    sys.stdout.buffer.write(struct.pack('>IBB', len(body) + 2, 1, kind) + body)
    sys.stdout.buffer.flush()


for phase in range(3):
    header = sys.stdin.buffer.read(6)
    length, _version, kind = struct.unpack('>IBB', header)
    sys.stdin.buffer.read(length - 2)
    if phase == 0:
        assert kind == 2
        send(66, b'{}')
        send(70, struct.pack('>QB', 1, 1) + b'first')
        send(70, struct.pack('>QB', 2, 0) + b'newest')
    elif phase == 1:
        assert kind == 6
        send(68, b'{"capture_ticks":3}')
    else:
        assert kind == 6
        send(70, struct.pack('>QB', 3, 0) + b'delta')
        send(70, struct.pack('>QB', 4, 1) + b'repaired')
        send(68, b'{"capture_ticks":4}')
sys.stdin.buffer.read()
