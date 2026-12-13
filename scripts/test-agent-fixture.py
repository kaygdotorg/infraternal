#!/usr/bin/env python3
"""Validate binary paths and private socket roots before real-binary fixtures launch."""
import sys
sys.dont_write_bytecode = True
from pathlib import Path
from contextlib import redirect_stderr
import io
import os
import runpy
import socket
import stat
import tempfile
import unittest
from unittest.mock import patch

import agent_fixture
from agent_fixture import Binary, cleanup, fixture_state, visible_text


class BinaryPathTests(unittest.TestCase):
    def test_oracle_without_build_root_requires_a_binary_before_allocating_state(self):
        script = Path(__file__).with_name('verify-agent.py')
        with patch.dict(os.environ), patch.object(sys, 'argv', [str(script), '--functional']):
            os.environ.pop('CARGO_TARGET_DIR', None)
            with patch('agent_fixture.fixture_state', side_effect=AssertionError('allocated state')):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    runpy.run_path(str(script), run_name='__main__')
            self.assertEqual(error.exception.code, 2)

    def test_missing_binary_names_path_before_opening_sockets(self):
        binary = Path(__file__).resolve().parent / 'missing-fixture-binary'
        with patch('agent_fixture.socket.socketpair', side_effect=AssertionError('opened socket')):
            with self.assertRaisesRegex(FileNotFoundError, str(binary)):
                Binary(binary, Path('unused-state'))

    def test_non_executable_binary_names_path_before_opening_sockets(self):
        binary = Path(__file__).resolve()
        with patch('agent_fixture.socket.socketpair', side_effect=AssertionError('opened socket')):
            with self.assertRaisesRegex(PermissionError, str(binary)):
                Binary(binary, Path('unused-state'))

    def test_a_build_without_the_browser_peer_switch_is_refused_with_its_fix(self):
        """A rerun against a binary rebuilt without the switch names the fix, not a refusal (#1006)."""
        with tempfile.TemporaryDirectory() as scratch:
            binary = Path(scratch) / 'infraternal'
            # Larger than one read, so the marker search crosses chunk boundaries.
            binary.write_bytes(b'\x7fELF' + bytes(3 << 20))
            binary.chmod(0o700)
            with patch('agent_fixture.socket.socketpair', side_effect=AssertionError('opened socket')):
                with self.assertRaisesRegex(RuntimeError, 'built without test-only-fd-browser-peers'):
                    Binary(binary, Path('unused-state'))

    def test_a_switched_build_passes_even_with_the_marker_across_a_read_boundary(self):
        """The marker check accepts a switched build and reads it once per build."""
        with tempfile.TemporaryDirectory() as scratch:
            binary = Path(scratch) / 'infraternal'
            # The marker straddles the first 1 MiB read.
            start = (1 << 20) - len(agent_fixture.FD_BROWSER_PEER_MARKER) // 2
            binary.write_bytes(bytes(start) + agent_fixture.FD_BROWSER_PEER_MARKER + bytes(4096))
            binary.chmod(0o700)
            for _ in range(2):
                # Past the check, the fixture opens its sockets: the stand-in stops it there.
                with patch('agent_fixture.socket.socketpair', side_effect=AssertionError('opened socket')):
                    with self.assertRaisesRegex(AssertionError, 'opened socket'):
                        Binary(binary, Path('unused-state'))
                with patch('agent_fixture.open', side_effect=AssertionError('read again'), create=True):
                    agent_fixture.require_browser_peer_build(binary)


class FixtureStateTests(unittest.TestCase):
    def test_deep_roots_use_private_short_sockets_and_release_the_parent(self):
        with tempfile.TemporaryDirectory(prefix='ift-', dir='/tmp') as scratch:
            deep = str(Path(scratch) / ('deep-worktree-' * 12))
            for override in (None, 'INFRATERNAL_TEST_STATE_ROOT',
                             'INFRATERNAL_AGENT_TEST_STATE_ROOT'):
                with self.subTest(override=override), patch.dict(os.environ):
                    for key in ('INFRATERNAL_TEST_STATE_ROOT',
                                'INFRATERNAL_AGENT_TEST_STATE_ROOT'):
                        os.environ.pop(key, None)
                    os.environ.update(HOME=deep, TMPDIR=deep)
                    if override is not None:
                        os.environ[override] = deep
                    state = fixture_state('rr257')
                    parent = state.parent
                    try:
                        self.assertEqual(parent.parent, Path('/tmp'))
                        self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
                        self.assertFalse(state.exists())
                        sessions = state / 'sessions'
                        sessions.mkdir(parents=True, mode=0o700)
                        for suffix in ('.sock', '.upstream'):
                            path = sessions / ('a' * 32 + suffix)
                            self.assertLess(len(os.fsencode(path)), 108)
                            with socket.socket(socket.AF_UNIX) as listener:
                                listener.bind(str(path))
                    finally:
                        cleanup(state)
                    self.assertFalse(parent.exists())


class VisibleTextTests(unittest.TestCase):
    def test_a_cell_by_cell_repaint_reads_like_the_raw_output(self):
        # Captured from a loaded run (#878): the repaint reached viewer B after
        # A's `stty size` output, and paints each cell with its own sequences.
        repaint = (b'\x1b[5;12H\x1b[0ms\x1b[5;13H\x1b[0mt\x1b[6;1H\x1b[0m2\x1b[6;2H\x1b[0m4'
                   b'\x1b[6;3H\x1b[0m \x1b[6;4H\x1b[0m8\x1b[6;5H\x1b[0m0\x1b[0m\x1b[?7h\x1b[?25h')
        raw = b'stty size\r\n\x1b[?2004l24 80\r\n\x1b[?2004hshim-test% '
        self.assertNotIn(b'24 80', repaint)
        self.assertIn(b'24 80', visible_text(repaint))
        self.assertIn(b'24 80', visible_text(raw))
        self.assertEqual(visible_text(bytearray(b'\x1b[1mhi\x1b[0m')), b'hi')


if __name__ == '__main__':
    unittest.main()
