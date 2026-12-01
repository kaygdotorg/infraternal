#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Acknowledge control cleanup and block on encoder input."""

import json
import signal
import struct
import sys

source = sys.stdin.buffer
sink = sys.stdout.buffer
encoder = '--encoder' in sys.argv
while True:
    header = source.read(6)
    if len(header) != 6:
        break
    length, _version, kind = struct.unpack('>IBB', header)
    if encoder and kind == 101:
        # The parent observes only existence; create the empty event in one step.
        open(sys.argv[0] + '.ready', 'xb').close()
        signal.pause()
        break
    if len(source.read(length - 2)) != length - 2:
        break
    if encoder:
        payload = {"capture_ticks": 1}
    else:
        payload = {
            "capture_rect": {"x": 0, "y": 0, "width": 512, "height": 512},
            "restored": True,
        }
    body = json.dumps(payload).encode()
    reply = 66 if kind == 2 else 68
    sink.write(struct.pack('>IBB', len(body) + 2, 1, reply) + body)
    sink.flush()
