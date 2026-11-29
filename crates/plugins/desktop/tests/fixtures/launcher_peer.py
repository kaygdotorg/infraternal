# SPDX-License-Identifier: AGPL-3.0-only
"""Launcher-bound helper handshake embedded in desktop helper fixtures (#615)."""

import sys as _launcher_sys


def read_launcher_token():
    """Read the agent's one-time token: exactly 32 bytes on stdin, as `--launcher-peer` promises."""
    assert "--launcher-peer" in _launcher_sys.argv
    token = _launcher_sys.stdin.buffer.read(32)
    assert len(token) == 32 and _launcher_sys.stdin.buffer.read(1) == b""
    return token
