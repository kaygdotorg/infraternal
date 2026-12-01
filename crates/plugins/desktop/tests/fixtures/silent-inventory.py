#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Record an inventory request without replying to it."""

import os
import socket
import sys

sys.dont_write_bytecode = True
from atomic_marker import publish_marker
from launcher_peer import read_launcher_token

launcher_token = read_launcher_token()
os.umask(0o077)
listener = socket.socket(socket.AF_UNIX)
listener.bind(os.path.join(sys.argv[1], "desktop.sock"))
listener.listen(1)
connection, _ = listener.accept()
listener.close()
connection.sendall(launcher_token)
request = connection.recv(65536)
base = sys.argv[sys.argv.index("--companion-runtime") + 1]
publish_marker(os.path.join(base, "received"), str(request[5]).encode())
while connection.recv(65536):
    pass
