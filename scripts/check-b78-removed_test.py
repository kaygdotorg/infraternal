# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for scripts/check-b78-removed.sh, the B7/B8 grep gate (#1140, #1141).

Each case builds its own small git repository with a copy of the checker, a two-pattern data
file and an allowlist, changes one thing, and checks the exact exit code and the finding line.
Every failing case is paired with the clean repository passing, so a checker that fails on
everything cannot pass these tests.

Run: python3 -B scripts/check-b78-removed_test.py
"""

import pathlib
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
CHECKER = HERE / "check-b78-removed.sh"
REAL_PATTERNS = HERE / "check-b78-removed.patterns"

# The fixture's patterns: the real file, so the required-symbol check passes, with nothing else.
ALLOWED_LINE = '    assert_refused(&["agent", "move-to-system"]);'


def git(repo, *args):
    """Runs git in the fixture repository and fails the test on error."""
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=repo, check=True, capture_output=True,
    )


class CheckerTest(unittest.TestCase):
    """One fixture repository per test; see the module doc."""

    def setUp(self):
        self.repo = pathlib.Path(tempfile.mkdtemp(prefix="b78-check-"))
        self.addCleanup(shutil.rmtree, self.repo)
        git(self.repo, "init", "-q")
        scripts = self.repo / "scripts"
        scripts.mkdir()
        shutil.copy(CHECKER, scripts / "check-b78-removed.sh")
        shutil.copy(REAL_PATTERNS, scripts / "check-b78-removed.patterns")
        self.write("crates/cli/tests/removed.rs", f"fn t() {{\n{ALLOWED_LINE}\n}}\n")
        self.write("crates/cli/src/lib.rs", "pub fn kept() {}\n")
        self.allow([("crates/cli/tests/removed.rs", "negative test", ALLOWED_LINE)])

    def write(self, path, text):
        """Writes and stages one file in the fixture."""
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        git(self.repo, "add", path)

    def allow(self, records):
        """Replaces the allowlist with `records` of (path, reason, line text)."""
        body = "".join(f"{path}\t{reason}\t{text}\n" for path, reason, text in records)
        self.write("scripts/check-b78-removed.allow", "# path<TAB>reason<TAB>text\n" + body)

    def run_checker(self, *args):
        """Runs the copied checker against the fixture and returns (exit code, stdout lines)."""
        done = subprocess.run(
            ["bash", str(self.repo / "scripts/check-b78-removed.sh"), "-C", str(self.repo), *args],
            capture_output=True, text=True,
        )
        return done.returncode, done.stdout.splitlines()

    def assert_clean_passes(self):
        """The control: the untouched fixture passes with no finding."""
        code, lines = self.run_checker()
        self.assertEqual(code, 0, lines)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith("1 content matches, 0 descriptor files, 0 findings"), lines)

    def assert_one_finding(self, expected, *args):
        """The checker exits 1 and prints exactly `expected` plus its summary line."""
        code, lines = self.run_checker(*args)
        self.assertEqual(code, 1, lines)
        self.assertEqual(lines[:-1], [expected])
        self.assertTrue(lines[-1].endswith("1 findings"), lines)

    def test_clean_fixture_passes(self):
        self.assert_clean_passes()

    def test_an_added_match_fails(self):
        self.assert_clean_passes()
        self.write("crates/cli/src/lib.rs", "pub fn kept() {}\n// HostUpgrading\n")
        self.assert_one_finding(
            "contents: not in the allowlist (1x): crates/cli/src/lib.rs: // HostUpgrading"
        )

    def test_a_stale_allowlist_record_fails(self):
        self.assert_clean_passes()
        self.write("crates/cli/tests/removed.rs", "fn t() {}\n")
        self.assert_one_finding(
            f"contents: allowlist record no longer matches: crates/cli/tests/removed.rs: {ALLOWED_LINE.strip()}"
        )

    def test_a_removed_name_in_a_file_name_fails(self):
        self.assert_clean_passes()
        self.write("scripts/move-to-system-vm/run", "#!/bin/sh\n")
        self.assert_one_finding("paths: removed name in a tracked path: scripts/move-to-system-vm/run")

    def test_a_removed_id_in_a_descriptor_fails(self):
        self.assert_clean_passes()
        clean = self.repo.parent / f"{self.repo.name}-clean.txt"
        dirty = self.repo.parent / f"{self.repo.name}-dirty.txt"
        self.addCleanup(clean.unlink)
        self.addCleanup(dirty.unlink)
        clean.write_text('"ssh.up"\n"ssh.status"\n')
        dirty.write_text('"ssh.up"\n"ssh.start"\n')
        code, lines = self.run_checker("--descriptors", str(clean))
        self.assertEqual(code, 0, lines)
        self.assert_one_finding(f'descriptors: {dirty}:2: "ssh.start"', "--descriptors", str(dirty))

    def test_an_empty_descriptor_fails(self):
        empty = self.repo.parent / f"{self.repo.name}-empty.txt"
        self.addCleanup(empty.unlink)
        empty.write_text("")
        self.assert_one_finding(
            f"descriptors: {empty} is empty, so it proves nothing", "--descriptors", str(empty)
        )

    def test_a_git_grep_error_fails_instead_of_passing(self):
        self.assert_clean_passes()
        patterns = self.repo / "scripts/check-b78-removed.patterns"
        self.write(
            "scripts/check-b78-removed.patterns", patterns.read_text() + "unbalanced(\n"
        )
        code, lines = self.run_checker()
        self.assertEqual(code, 1, lines)
        self.assertTrue(any(line.startswith("data: pattern does not compile (128): unbalanced(") for line in lines), lines)
        self.assertTrue(any(line.startswith("contents: git grep failed (128)") for line in lines), lines)

    def test_a_dropped_required_pattern_fails(self):
        self.assert_clean_passes()
        patterns = self.repo / "scripts/check-b78-removed.patterns"
        kept = [line for line in patterns.read_text().splitlines() if line != "PromotionApproval"]
        self.write("scripts/check-b78-removed.patterns", "\n".join(kept) + "\n")
        self.assert_one_finding("data: no pattern matches the required symbol PromotionApproval")

    def test_a_duplicate_allowlist_record_fails(self):
        self.assert_clean_passes()
        record = ("crates/cli/tests/removed.rs", "negative test", ALLOWED_LINE)
        self.allow([record, record])
        code, lines = self.run_checker()
        self.assertEqual(code, 1, lines)
        self.assertIn(
            f"data: allowlist record is listed twice: crates/cli/tests/removed.rs: {ALLOWED_LINE}", lines
        )

    def test_decisions_and_research_are_outside_the_check(self):
        self.assert_clean_passes()
        self.write("DECISIONS.md", "D376: move-to-system\n")
        self.write("research/old.md", "HostUpgrading\n")
        self.assert_clean_passes()


if __name__ == "__main__":
    unittest.main()
