#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Block at the native pipe boundary named by the executable alias."""

from pathlib import Path
import signal
import struct
import sys

sys.dont_write_bytecode = True
from atomic_marker import publish_marker

publish_marker(sys.argv[0] + ".started", b"started")
source = sys.stdin.buffer
if Path(sys.argv[0]).stem == "write":
    source.read(1)
else:
    length, = struct.unpack(">I", source.read(4))
    source.read(length)
publish_marker(sys.argv[0] + ".ready", b"ready")
signal.pause()
