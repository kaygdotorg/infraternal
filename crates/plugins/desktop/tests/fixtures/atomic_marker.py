# SPDX-License-Identifier: AGPL-3.0-only
"""Shared atomic marker publisher for desktop test fixtures."""

import os
import tempfile


def publish_marker(path, body):
    """Publish complete marker bytes through a same-directory rename.

    The rename is what makes the marker atomic: a reader sees no file or the whole one. There is
    no fsync, because a test marker never has to survive a power cut, and on a build host busy
    writing other jobs' output one fsync can wait seconds for that writeback. That can push a
    fixture past the product deadlines and grace periods the tests exercise (#963).
    """
    parent = os.path.dirname(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".marker-", dir=parent)
    try:
        with os.fdopen(descriptor, "wb") as marker:
            marker.write(body)
            marker.flush()
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
