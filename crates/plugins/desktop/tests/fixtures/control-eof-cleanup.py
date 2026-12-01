#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Mark cleanup after the native controller closes its input."""

import struct
import sys

sys.dont_write_bytecode = True
from atomic_marker import publish_marker

# Tell the test the interpreter is up before the call's deadline starts.
publish_marker(sys.argv[0] + '.ready', b'ready')
source = sys.stdin.buffer
length, = struct.unpack('>I', source.read(4))
source.read(length)
if source.read(4) == b'':
    publish_marker(sys.argv[0] + '.restored', b'restored')
