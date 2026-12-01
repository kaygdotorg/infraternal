#!/usr/bin/env python3
"""Check that `scripts/gate` records a result only for the exact source it ran [D23, #580].

Each case builds a throwaway repository holding a copy of the real wrapper and a stand-in
`scripts/verify`, whose behaviour the case chooses. A false "green" record would let an
unattended release publish source that never passed, so the refusals are tested as closely as
the successes.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

WRAPPER = Path(__file__).resolve().parent / "gate"


class GateRecordTests(unittest.TestCase):
    """The record's content, replacement and refusal rules."""

    def setUp(self):
        """Create a clean one-commit repository and an empty results folder."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "repo"
        self.results = Path(scratch.name) / "results"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy2(WRAPPER, self.root / "scripts/gate")
        # The stand-in runs the shell snippet the case passes, from the repository root.
        verify = self.root / "scripts/verify"
        verify.write_text(
            '#!/usr/bin/env bash\n'
            '[[ "$*" == fast ]] || exit 64\n'
            'cd -- "$(dirname -- "$0")/.." && eval "${GATE_TEST_STEP:-true}"\n'
        )
        verify.chmod(0o755)
        (self.root / ".gitignore").write_text("ignored/\n")
        (self.root / "tracked").write_text("one\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.commit("start")

    def git(self, *args):
        """Run git in the fixture repository without the developer's own configuration."""
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=True,
            capture_output=True,
            text=True,
            env=self.environment(),
        ).stdout.strip()

    def commit(self, message):
        """Commit the index as a fixed test identity."""
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", message)

    def environment(self, step="true"):
        """A minimal environment, so no outer gate setting reaches the wrapper."""
        return {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root.parent),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "INFRATERNAL_GATE_RESULTS": str(self.results),
            "GATE_TEST_STEP": step,
        }

    def gate(self, step="true", *args):
        """Run the wrapper with a stand-in gate that executes `step`."""
        return subprocess.run(
            [str(self.root / "scripts/gate"), *args],
            capture_output=True,
            text=True,
            env=self.environment(step),
        )

    def record(self, commit):
        """The stored record for `commit`, or None."""
        path = self.results / f"{commit}.json"
        return json.loads(path.read_text()) if path.exists() else None

    def test_a_pass_is_recorded_for_the_commit_and_its_tree(self):
        head = self.git("rev-parse", "HEAD")
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VERIFY_EXIT=0\n", result.stdout)
        record = self.record(head)
        self.assertEqual(
            (record["commit"], record["tree"], record["exit"]),
            (head, self.git("rev-parse", "HEAD^{tree}"), 0),
        )
        self.assertRegex(record["finished"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual((self.results.stat().st_mode & 0o777), 0o700)
        self.assertEqual([path.name for path in self.results.iterdir()], [f"{head}.json"])

    def test_a_later_failure_replaces_the_pass(self):
        head = self.git("rev-parse", "HEAD")
        self.gate()
        result = self.gate("exit 7")
        self.assertEqual(result.returncode, 7)
        self.assertIn("VERIFY_EXIT=7\n", result.stdout)
        self.assertEqual(self.record(head)["exit"], 7)

    def test_the_gate_keeps_the_callers_umask(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        result = self.gate("umask")
        self.assertIn("0022\n", result.stdout)

    def test_uncommitted_and_untracked_source_is_never_recorded(self):
        head = self.git("rev-parse", "HEAD")
        for name in ("tracked", "new-source"):
            with self.subTest(name):
                (self.root / name).write_text("changed\n")
                result = self.gate()
                self.assertEqual(result.returncode, 0)
                self.assertIn("not recorded", result.stderr)
                self.assertIsNone(self.record(head))
                self.git("checkout", "-q", "--", "tracked")
                (self.root / "new-source").unlink(missing_ok=True)

    def test_ignored_files_and_a_target_link_do_not_refuse_the_record(self):
        head = self.git("rev-parse", "HEAD")
        (self.root / "ignored").mkdir()
        (self.root / "ignored/output").write_text("x")
        (self.root / "target").symlink_to(self.root.parent)
        self.assertEqual(self.gate().returncode, 0)
        self.assertEqual(self.record(head)["exit"], 0)

    def test_new_build_output_during_the_run_is_allowed(self):
        head = self.git("rev-parse", "HEAD")
        self.assertEqual(self.gate("echo x > left-behind").returncode, 0)
        self.assertEqual(self.record(head)["exit"], 0)

    def test_a_tracked_change_during_the_run_refuses_the_record(self):
        head = self.git("rev-parse", "HEAD")
        result = self.gate("echo two > tracked")
        self.assertIn("tracked files changed", result.stderr)
        self.assertIsNone(self.record(head))

    def test_a_moved_head_records_neither_commit(self):
        first = self.git("rev-parse", "HEAD")
        move = (
            "git -c user.name=t -c user.email=t@example.invalid "
            "commit -q --allow-empty -m moved"
        )
        result = self.gate(move)
        self.assertIn("HEAD moved", result.stderr)
        self.assertIsNone(self.record(first))
        self.assertIsNone(self.record(self.git("rev-parse", "HEAD")))

    def test_an_interrupted_run_leaves_no_record(self):
        head = self.git("rev-parse", "HEAD")
        # The stand-in ends the wrapper itself, as a stopped build slot would.
        result = self.gate('kill -TERM "$PPID"; sleep 0')
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(self.record(head))

    def test_an_unwritable_results_folder_keeps_the_gate_status(self):
        self.results.write_text("a file, not a folder")
        result = self.gate()
        self.assertEqual(result.returncode, 0)
        self.assertIn("could not write", result.stderr)

    def test_arguments_are_refused_before_the_gate_runs(self):
        result = self.gate("echo ran", "iterate")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("ran", result.stdout)


if __name__ == "__main__":
    unittest.main()
