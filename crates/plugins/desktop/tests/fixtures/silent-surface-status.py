#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Answer Start, then record Status requests without answering them.

The bridge retires this helper when Status reaches its control deadline: it
closes the socket and sends SIGTERM straight away. A busy host can stall this
process past that deadline before it has read Status or written the marker,
and the default SIGTERM action would then kill it with the marker unwritten.
So SIGTERM is ignored. The Status bytes are already in the socket ahead of the
EOF, so the marker is always written, and EOF then ends the loop. The bridge
already allows for this: EOF drives the real helper's cleanup, and a retired
helper gets 12 s after SIGTERM before SIGKILL.
"""

import json
import os
import signal
import socket
import struct
import sys

signal.signal(signal.SIGTERM, signal.SIG_IGN)
sys.dont_write_bytecode = True
from atomic_marker import publish_marker
from launcher_peer import read_launcher_token

launcher_token = read_launcher_token()
os.umask(0o077)
base = sys.argv[sys.argv.index("--companion-runtime") + 1]
listener = socket.socket(socket.AF_UNIX)
listener.bind(os.path.join(sys.argv[1], "desktop.sock"))
listener.listen(1)
connection, _ = listener.accept()
listener.close()
connection.sendall(launcher_token)
source = connection.makefile("rb", buffering=0)


def exact(n):
    """Read one complete frame part, or report EOF."""
    data = b""
    while len(data) < n:
        part = source.read(n - len(data))
        if not part:
            return None
        data += part
    return data


def send(kind, body):
    """Write a complete native frame."""
    connection.sendall(struct.pack(">IBB", len(body) + 2, 1, kind) + body)


while True:
    header = exact(6)
    if header is None:
        break
    length, version, kind = struct.unpack(">IBB", header)
    assert version == 1 and 2 <= length <= 65536
    if exact(length - 2) is None:
        break
    if kind == 2:
        send(66, b'{"capture_rect":{"x":0,"y":0,"width":960,"height":600}}')
        send(70, struct.pack(">Q", 1) + b'\x01\x00\x00\x00\x01\x65' + bytes(100))
    elif kind == 6:
        body = json.dumps({"kind": kind, "pid": os.getpid()}).encode()
        publish_marker(os.path.join(base, "received"), body)
connection.close()
