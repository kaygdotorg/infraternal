#!/usr/bin/env python3
"""Prove the terminal relay guard fails on each way a relay entry could come back (#893).

Each case edits a copy of the real sources the way a regression would (a relay arm moved
ahead of the refusal, a narrower refusal, an attachment table brought back, the agent stop
removed, a runtime proof deleted) and requires the guard to report it. The unedited sources must pass.
"""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("guard", REPO / "scripts/verify.d/terminal-relay-guard.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

WEBSOCKET = (REPO / guard.WEBSOCKET).read_text()
DAEMON = (REPO / guard.DAEMON).read_text()


def edit(source, old, new):
    """Replace the one occurrence of `old`, failing the test if it is not there exactly once."""
    if source.count(old) != 1:
        raise AssertionError(f"fixture text not found once: {old!r}")
    return source.replace(old, new)


class TerminalRelayGuardTests(unittest.TestCase):
    def test_current_sources_pass(self):
        self.assertEqual(guard.check_websocket(WEBSOCKET), [])
        self.assertEqual(guard.check_agent(DAEMON), [])
        self.assertEqual(guard.check_proofs(REPO), [])

    def test_open_refusal_removed_from_an_action(self):
        broken = edit(WEBSOCKET, 'action_id: "terminal.open" | "ssh.session.open" | "terminal.startup",',
                      'action_id: "ssh.session.open" | "terminal.startup",')
        self.assertTrue(guard.check_websocket(broken))

    def test_attach_refusal_guard_widened(self):
        broken = edit(WEBSOCKET, f"if {guard.ATTACH_GUARD} =>", "if stream_id % 2 == 1 && stream_id > 7 =>")
        self.assertTrue(guard.check_websocket(broken))

    def test_attach_refusal_drops_input(self):
        broken = edit(WEBSOCKET, "        Frame::AttachTerm { .. }\n        | Frame::Input { .. }\n",
                      "        Frame::AttachTerm { .. }\n")
        self.assertTrue(guard.check_websocket(broken))

    def test_new_attachment_insert_elsewhere(self):
        broken = edit(WEBSOCKET, "        Frame::Ping { nonce, sent_us } if stream_id == CONTROL_STREAM => {\n",
                      "        Frame::Ping { nonce, sent_us } if stream_id == CONTROL_STREAM => {\n"
                      "            attachments.insert(stream_id, todo!());\n")
        self.assertTrue(guard.check_websocket(broken))

    def test_relay_arm_ahead_of_the_refusal(self):
        broken = edit(WEBSOCKET, "        Frame::Ping { nonce, sent_us } if stream_id == CONTROL_STREAM => {\n",
                      "        Frame::Input { .. } if stream_id % 2 == 1 => todo!(),\n"
                      "        Frame::Ping { nonce, sent_us } if stream_id == CONTROL_STREAM => {\n")
        self.assertTrue(guard.check_websocket(broken))

    def test_attachment_table_brought_back(self):
        broken = WEBSOCKET + "\nstruct ClientAttachment {}\n"
        self.assertTrue(guard.check_websocket(broken))

    def test_agent_stop_removed(self):
        self.assertTrue(guard.check_agent(edit(DAEMON, "const _: () = assert!(!SERVER_LINK_TERMINALS);", "")))
        self.assertTrue(guard.check_agent(edit(DAEMON, "const SERVER_LINK_TERMINALS: bool = false;",
                                               "const SERVER_LINK_TERMINALS: bool = true;")))

    def test_runtime_proof_deleted(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for path in guard.RUNTIME_PROOFS:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO / path, root / path)
            self.assertEqual(guard.check_proofs(root), [])
            path = next(iter(guard.RUNTIME_PROOFS))
            (root / path).write_text("")
            self.assertTrue(guard.check_proofs(root))


if __name__ == "__main__":
    unittest.main()
