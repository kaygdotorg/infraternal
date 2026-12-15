#!/usr/bin/env python3
"""Check the merge train's queue, batching, bisecting and `dev` rules (D481, #790).

Each case builds a throwaway bare "origin", a seed clone that makes the job branches and their
`ready/*` tags, and the train's own clone (the CI workspace). The train drives them for real with
git; only Forgejo and the gate are stand-ins: `FakeForge` answers the branch-gate status and keeps
comments, and `FakeGate` is red when the candidate tree contains a file named `BAD`, like a
failing test in that branch. No network, no build host, no forge.
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import posixpath
import re
import subprocess
import tempfile
import unittest
import urllib.error

SCRIPT = Path(__file__).resolve().parent / "merge-train"
_loader = importlib.machinery.SourceFileLoader("merge_train", str(SCRIPT))
_spec = importlib.util.spec_from_loader("merge_train", _loader)
mt = importlib.util.module_from_spec(_spec)
_loader.exec_module(mt)
mt.log = lambda event, **fields: None  # keep the test output to unittest's own lines


class FakeForge:
    """Stands in for Forgejo: per-commit branch-gate states (default green) and kept comments."""

    run_url = "https://forge.invalid/run/1"

    def __init__(self):
        self.states, self.comments, self.statuses = {}, [], []

    def gate_state(self, sha):
        """The branch gate's state for `sha`, green unless a case set another."""
        return self.states.get(sha, "success")

    def comment(self, issue, body):
        """Keep the comment instead of posting it."""
        self.comments.append((issue, body))

    def set_status(self, sha, description):
        """Keep the status instead of posting it."""
        self.statuses.append((sha, description))


class Clock:
    """A clock the fake gate moves forward, so budget cases need no real waiting."""

    def __init__(self):
        """Start at zero seconds."""
        self.now = 0.0

    def __call__(self):
        """The current fake time, in seconds."""
        return self.now


class FakeGate:
    """Stands in for `scripts/verify fast`: red when the candidate has a `BAD` file.

    With `costs` (seconds per gate, in order) and a `clock`, each gate advances the clock by its
    cost and records it in `durations`, as the real gate records its measured time.
    """

    def __init__(self, git):
        """A gate over the train's clone that costs no time until a case sets `costs`."""
        self.git, self.gated, self.during = git, [], None
        self.durations, self.costs, self.clock = [], [], None

    def __call__(self, sha):
        """Gate `sha`; runs the case's `during` hook once, as if `dev` moved mid-gate."""
        self.gated.append(sha)
        if self.costs:
            cost = self.costs.pop(0)
            self.clock.now += cost
            self.durations.append(cost)
        if self.during:
            hook, self.during = self.during, None
            hook()
        return not self.git.ok("cat-file", "-e", f"{sha}:BAD")


class TrainTests(unittest.TestCase):
    """The train against real git repositories and stand-in forge and gate."""

    def setUp(self):
        """Create origin, a seed clone with one commit on dev, and the train's clone."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name)
        # Keep the developer's git configuration out of every git call, including the train's.
        for key, value in {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}.items():
            previous = os.environ.get(key)
            os.environ[key] = value
            self.addCleanup(lambda k=key, v=previous: os.environ.pop(k) if v is None else os.environ.update({k: v}))
        self.origin, self.seed_dir, self.ws = self.tmp / "origin.git", self.tmp / "seed", self.tmp / "ws"
        sh("git", "init", "-q", "--bare", "-b", "dev", str(self.origin))
        sh("git", "init", "-q", "-b", "dev", str(self.seed_dir))
        self.seed = mt.Git(self.seed_dir)
        self.seed("remote", "add", "origin", str(self.origin))
        self.write("src/lib.rs", "one\n")
        self.write("docs/design/notes.md", "notes\n")
        self.commit("start")
        self.seed("push", "-q", "origin", "dev")
        sh("git", "init", "-q", str(self.ws))
        self.git = mt.Git(self.ws)
        self.git("remote", "add", "origin", str(self.origin))
        self.forge, self.gate = FakeForge(), FakeGate(self.git)

    # Helpers -----------------------------------------------------------------------------------

    def write(self, path, text):
        """Write a file in the seed clone."""
        target = self.seed_dir / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def commit(self, message):
        """Commit everything in the seed clone and return the SHA."""
        self.seed("add", "-A")
        self.seed("commit", "-q", "-m", message)
        return self.seed("rev-parse", "HEAD")

    def branch(self, name, files, issue=100, ready=True):
        """Make job branch `name` off origin's dev with `files`, push it, and mark it ready."""
        self.seed("fetch", "-q", "origin", "dev")
        self.seed("checkout", "-q", "-B", name, "origin/dev")
        for path, text in files.items():
            self.write(path, text)
        sha = self.commit(f"work on {name}")
        self.seed("push", "-q", "-f", "origin", name)
        if ready:
            self.ready(name, issue=issue)
        return sha

    def ready(self, name, issue=100, sha=None):
        """Mark `name` ready the way a job does, through the script's own command."""
        with contextlib.redirect_stdout(io.StringIO()):
            mt.mark_ready(self.seed, name, f"Merge {name} (#{issue})\n\nWhy it matters.\n", sha)

    def dev_commit(self, files, message="dev moves"):
        """Move origin's dev directly, as another merge would."""
        self.seed("fetch", "-q", "origin", "dev")
        self.seed("checkout", "-q", "-B", "dev", "origin/dev")
        for path, text in files.items():
            self.write(path, text)
        sha = self.commit(message)
        self.seed("push", "-q", "origin", "dev")
        return sha

    def remote(self, ref):
        """A ref's value on origin, or None."""
        done = subprocess.run(["git", "-C", str(self.origin), "rev-parse", "-q", "--verify", ref],
                              capture_output=True, text=True)
        return done.stdout.strip() or None

    def dev_has(self, path):
        """True when origin's dev contains `path`."""
        return subprocess.run(["git", "-C", str(self.origin), "cat-file", "-e", f"dev:{path}"]).returncode == 0

    def train(self, **options):
        """A train over the train's clone with the stand-ins."""
        return mt.Train(self.git, self.forge, self.gate, **options)

    # Cases -------------------------------------------------------------------------------------

    def test_green_batch_lands_once_and_tags_green(self):
        """Two ready branches merge in one batch, one gate, and `dev` gets `green/1`."""
        self.branch("j1-a", {"a.rs": "a\n"}, issue=11)
        self.branch("j2-b", {"b.rs": "b\n"}, issue=12)
        summary = self.train().run()
        self.assertEqual(len(self.gate.gated), 1)
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a", "j2-b"])
        self.assertTrue(self.dev_has("a.rs") and self.dev_has("b.rs"))
        self.assertEqual(self.remote("refs/tags/green/1^{commit}"), self.remote("refs/heads/dev"))
        self.assertIsNone(self.remote("refs/tags/ready/j1-a"))
        self.assertEqual(sorted(issue for issue, _ in self.forge.comments), [11, 12])
        self.assertIn("green/1", self.forge.comments[0][1])
        # Each branch is its own --no-ff merge with its ready message.
        subjects = self.git("log", "--format=%s", "--first-parent", "refs/remotes/origin/dev").splitlines()
        self.assertEqual(subjects[:2], ["Merge j2-b (#12)", "Merge j1-a (#11)"])

    def test_red_batch_bisects_to_the_culprit(self):
        """Four branches, the third breaks the gate: halves are gated, only the culprit drops."""
        for index, name in enumerate(["j1-a", "j2-b", "j3-bad", "j4-d"]):
            files = {f"{name}.rs": "x\n"} | ({"BAD": "1\n"} if "bad" in name else {})
            self.branch(name, files, issue=20 + index)
        summary = self.train().run()
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a", "j2-b", "j4-d"])
        self.assertEqual([e["name"] for e in summary["dropped"]], ["j3-bad"])
        # all four (red), then [a,b] (green), [bad,d] (red), [bad] (red), [d] (green)
        self.assertEqual(len(self.gate.gated), 5)
        self.assertFalse(self.dev_has("BAD"))
        self.assertIsNone(self.remote("refs/tags/ready/j3-bad"))
        self.assertEqual(self.remote("refs/tags/green/2^{commit}"), self.remote("refs/heads/dev"))
        dropped = [body for issue, body in self.forge.comments if issue == 22]
        self.assertEqual(len(dropped), 1)
        self.assertIn("full gate failed", dropped[0])

    def test_conflict_drops_only_that_branch(self):
        """A branch that does not merge onto dev plus the earlier ones is dropped, the rest land."""
        self.branch("j1-a", {"src/lib.rs": "from a\n"})
        self.branch("j2-clash", {"src/lib.rs": "from clash\n"}, issue=31)
        self.branch("j3-c", {"c.rs": "c\n"})
        summary = self.train().run()
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a", "j3-c"])
        self.assertEqual([e["name"] for e in summary["dropped"]], ["j2-clash"])
        self.assertEqual(len(self.gate.gated), 1)
        self.assertIn("does not merge cleanly", [b for i, b in self.forge.comments if i == 31][0])

    def test_branch_gate_states(self):
        """A failed branch gate drops the branch; a running one keeps its mark for a later train."""
        failed = self.branch("j1-failed", {"a.rs": "a\n"}, issue=41)
        running = self.branch("j2-running", {"b.rs": "b\n"})
        self.forge.states = {failed: "failure", running: "pending"}
        summary = self.train().run()
        self.assertEqual(summary["landed"], [])
        self.assertEqual([e["name"] for e in summary["dropped"]], ["j1-failed"])
        self.assertEqual(self.gate.gated, [])
        self.assertIsNone(self.remote("refs/tags/ready/j1-failed"))
        self.assertIsNotNone(self.remote("refs/tags/ready/j2-running"))
        self.assertIn("branch gate failed", self.forge.comments[0][1])

    def test_more_than_a_batch_runs_several_batches(self):
        """Six ready branches go in two batches (4 + 2): two gates, `green/1` and `green/2`."""
        for index in range(6):
            self.branch(f"j{index}-x", {f"f{index}.rs": "x\n"})
        summary = self.train(batch=4).run()
        self.assertEqual(len(summary["landed"]), 6)
        self.assertEqual(len(self.gate.gated), 2)
        self.assertEqual({e["green"] for e in summary["landed"][:4]}, {1})
        self.assertEqual({e["green"] for e in summary["landed"][4:]}, {2})
        # Oldest mark first.
        self.assertEqual([e["name"] for e in summary["landed"][:4]], [f"j{i}-x" for i in range(4)])

    def test_docs_only_dev_move_lands_without_a_second_gate(self):
        """`dev` gains a Markdown change during the gate: the batch is merged again and lands."""
        self.branch("j1-a", {"a.rs": "a\n"})
        self.gate.during = lambda: self.dev_commit({"docs/design/notes.md": "newer notes\n"})
        summary = self.train().run()
        self.assertEqual(len(self.gate.gated), 1)
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a"])
        self.assertTrue(self.dev_has("a.rs"))
        text = subprocess.run(["git", "-C", str(self.origin), "show", "dev:docs/design/notes.md"],
                              capture_output=True, text=True).stdout
        self.assertEqual(text, "newer notes\n")

    def test_code_dev_move_gates_again(self):
        """`dev` gains a code change during the gate: the batch is gated again on the new dev."""
        self.branch("j1-a", {"a.rs": "a\n"})
        moved = {}
        self.gate.during = lambda: moved.setdefault("sha", self.dev_commit({"src/other.rs": "o\n"}))
        summary = self.train().run()
        self.assertEqual(len(self.gate.gated), 2)
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a"])
        self.assertTrue(self.git.ok("merge-base", "--is-ancestor", moved["sha"], summary["dev"]))

    def test_rename_into_docs_gates_again(self):
        """`dev` renames code into a docs folder: the deleted source counts, so the batch is gated again."""
        self.branch("j1-a", {"a.rs": "a\n"})

        def rename():
            self.seed("fetch", "-q", "origin", "dev")
            self.seed("checkout", "-q", "-B", "dev", "origin/dev")
            self.seed("mv", "src/lib.rs", "docs/design/lib.md")
            self.commit("move")
            self.seed("push", "-q", "origin", "dev")

        self.gate.during = rename
        summary = self.train().run()
        self.assertEqual(len(self.gate.gated), 2)
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a"])

    def test_build_input_markdown_move_gates_again(self):
        """`dev` changes Markdown that a build reads (user docs): the batch is gated again."""
        self.branch("j1-a", {"a.rs": "a\n"})
        self.gate.during = lambda: self.dev_commit({"docs/user/index.md": "# Hi\n"})
        self.train().run()
        self.assertEqual(len(self.gate.gated), 2)

    def test_new_mark_during_the_train_is_kept(self):
        """A job marks a newer commit while its old mark is in the train: the old mark's landing
        does not delete the new one (the deletion is leased), so the same run lands it next."""
        self.branch("j1-a", {"a.rs": "a\n"})

        def remark():
            self.seed("checkout", "-q", "j1-a")
            self.write("a.rs", "a2\n")
            self.commit("more work")
            self.seed("push", "-q", "origin", "j1-a")
            self.ready("j1-a")

        self.gate.during = remark
        summary = self.train().run()
        self.assertEqual(len(self.gate.gated), 2)
        self.assertEqual([e["green"] for e in summary["landed"]], [1, 2])
        text = subprocess.run(["git", "-C", str(self.origin), "show", "dev:a.rs"], capture_output=True, text=True)
        self.assertEqual(text.stdout, "a2\n")

    def test_already_merged_mark_is_removed(self):
        """A ready mark whose commit is already in dev is cleaned up without a gate."""
        sha = self.branch("j1-a", {"a.rs": "a\n"}, ready=False)
        self.seed("checkout", "-q", "dev")
        self.seed("merge", "-q", "--ff-only", sha)
        self.seed("push", "-q", "origin", "dev")
        self.ready("j1-a", sha=sha)
        summary = self.train().run()
        self.assertEqual(self.gate.gated, [])
        self.assertEqual(summary["landed"], [])
        self.assertIsNone(self.remote("refs/tags/ready/j1-a"))

    def test_dry_run_moves_nothing(self):
        """A dry run gates for real but leaves origin's dev, tags and issues alone."""
        before = self.remote("refs/heads/dev")
        self.branch("j1-a", {"a.rs": "a\n"})
        summary = self.train(dry_run=True).run()
        self.assertEqual(len(summary["landed"]), 1)
        self.assertEqual(self.remote("refs/heads/dev"), before)
        self.assertIsNotNone(self.remote("refs/tags/ready/j1-a"))
        self.assertIsNone(self.remote("refs/tags/green/1"))
        self.assertEqual(self.forge.comments, [])
        self.assertEqual(self.forge.statuses, [])

    def test_dry_run_drops_a_branch_once(self):
        """A dry run keeps the ready tags, so a dropped branch must not be dropped on every pass."""
        failed = self.branch("j1-failed", {"a.rs": "a\n"})
        self.branch("j2-ok", {"b.rs": "b\n"})
        self.forge.states = {failed: "failure"}
        summary = self.train(dry_run=True).run()
        self.assertEqual([e["name"] for e in summary["dropped"]], ["j1-failed"])
        self.assertEqual([e["name"] for e in summary["landed"]], ["j2-ok"])

    def test_each_dry_run_starts_from_origin_dev(self):
        """A second dry run in the same clone gates the same branch again on origin's dev, not
        on the private ref the first one advanced (where the branch looks merged already)."""
        self.branch("j1-a", {"a.rs": "a\n"})
        first = self.train(dry_run=True).run()
        second = self.train(dry_run=True).run()
        self.assertEqual(len(self.gate.gated), 2)
        self.assertEqual([e["name"] for e in second["landed"]], ["j1-a"])
        origin_dev = self.remote("refs/heads/dev")
        for summary in (first, second):
            self.assertEqual(self.git("rev-parse", f"{summary['dev']}^1"), origin_dev)

    def test_lightweight_tag_is_ignored(self):
        """A plain `git tag ready/x` has no merge message, so the train leaves it alone."""
        sha = self.branch("j1-a", {"a.rs": "a\n"}, ready=False)
        self.seed("tag", "ready/j1-a", sha)
        self.seed("push", "-q", "origin", "refs/tags/ready/j1-a")
        summary = self.train().run()
        self.assertEqual(self.gate.gated, [])
        self.assertEqual(summary["landed"], [])

    def test_tag_on_a_tree_is_ignored(self):
        """An annotated ready tag on a tree (not a commit) is skipped; the other branch lands."""
        self.branch("j1-a", {"a.rs": "a\n"})
        tree = self.seed("rev-parse", "dev^{tree}")
        self.seed("tag", "-a", "-m", "Merge (#5)", "ready/j0-tree", tree)
        self.seed("push", "-q", "origin", "refs/tags/ready/j0-tree")
        summary = self.train().run()
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a"])
        self.assertEqual(summary["dropped"], [])

    def test_odd_bytes_in_a_message_do_not_break_the_queue(self):
        """A merge message holding the old record separator (\\x01) still parses, whole."""
        self.branch("j1-a", {"a.rs": "a\n"}, ready=False)
        with contextlib.redirect_stdout(io.StringIO()):
            mt.mark_ready(self.seed, "j1-a", "Merge j1-a (#7)\n\nodd \x01 byte\x01\n")
        self.branch("j2-b", {"b.rs": "b\n"})
        self.git.fetch()
        entries = mt.ready_entries(self.git)
        self.assertEqual([e["name"] for e in entries], ["j1-a", "j2-b"])
        self.assertIn("odd \x01 byte", entries[0]["message"])
        self.assertEqual(entries[0]["issue"], 7)
        summary = self.train().run()
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a", "j2-b"])

    def test_ready_needs_an_issue_and_a_plain_name(self):
        """The ready command refuses a message without `#N` and a name with a slash."""
        self.branch("j1-a", {"a.rs": "a\n"}, ready=False)
        with self.assertRaises(mt.TrainError):
            mt.mark_ready(self.seed, "j1-a", "no issue here\n")
        with self.assertRaises(mt.TrainError):
            mt.mark_ready(self.seed, "wip/j1-a", "Merge (#1)\n")
        self.assertIsNone(self.remote("refs/tags/ready/j1-a"))

    def test_unready_removes_a_mark_and_refuses_odd_names(self):
        """`unready` deletes the tag; a name `ready` would refuse is refused here too."""
        self.branch("j1-a", {"a.rs": "a\n"})
        with contextlib.redirect_stdout(io.StringIO()):
            for bad in ("wip/j1-a", "*", "-x", ""):
                with self.assertRaises(mt.TrainError):
                    mt.unmark_ready(self.seed, bad)
            self.assertIsNotNone(self.remote("refs/tags/ready/j1-a"))
            mt.unmark_ready(self.seed, "j1-a")
        self.assertIsNone(self.remote("refs/tags/ready/j1-a"))

    def test_budget_stops_before_a_gate_that_cannot_finish(self):
        """With no time left for another gate, the train starts none, keeps the marks and says
        it stalled (the CLI exits non-zero for that)."""
        self.branch("j1-a", {"a.rs": "a\n"})
        clock = Clock()
        train = self.train(budget=3600, clock=clock)
        clock.now = 10_000
        summary = train.run()
        self.assertEqual(self.gate.gated, [])
        self.assertEqual(summary["landed"], [])
        self.assertTrue(summary["stalled"])
        self.assertIsNotNone(self.remote("refs/tags/ready/j1-a"))

    def test_cold_first_gate_does_not_stall_the_bisection(self):
        """A red batch after a slow cold gate still bisects: later gates are estimated warm.

        Budget 120 min, first (cold) gate 62 min, warm gates 25 min. Estimating every gate at
        62 min would stop right after the red batch with nothing landed, forever.
        """
        self.branch("j1-a", {"a.rs": "a\n"})
        self.branch("j2-bad", {"BAD": "1\n"})
        clock = Clock()
        self.gate.clock, self.gate.costs = clock, [62 * 60, 25 * 60, 25 * 60]
        summary = self.train(budget=120 * 60, clock=clock).run()
        self.assertEqual([e["name"] for e in summary["landed"]], ["j1-a"])
        self.assertEqual([e["name"] for e in summary["dropped"]], ["j2-bad"])
        self.assertFalse(summary["stalled"])

    def test_no_progress_inside_the_budget_is_a_stall(self):
        """The budget ends after a red batch with nothing landed or dropped: `stalled`."""
        self.branch("j1-a", {"a.rs": "a\n"})
        self.branch("j2-bad", {"BAD": "1\n"})
        clock = Clock()
        self.gate.clock, self.gate.costs = clock, [62 * 60]
        summary = self.train(budget=80 * 60, clock=clock).run()
        self.assertEqual(len(self.gate.gated), 1)
        self.assertEqual((summary["landed"], summary["dropped"]), ([], []))
        self.assertTrue(summary["stalled"])
        self.assertIsNotNone(self.remote("refs/tags/ready/j1-a"))

    def test_lost_race_for_dev_does_not_move_it(self):
        """If dev moves by code between the gate and the push, the lease refuses the push."""
        self.branch("j1-a", {"a.rs": "a\n"})
        train = self.train()
        base = train.dev()
        candidate, merged, _ = self.git.merge(base, mt.ready_entries(self.git))
        moved = self.dev_commit({"src/race.rs": "r\n"})
        self.assertIsNone(train.push(candidate, base, merged))
        self.assertEqual(self.remote("refs/heads/dev"), moved)
        self.assertIsNone(self.remote("refs/tags/green/1"))

    def test_refused_push_with_dev_unchanged_stops_the_train(self):
        """A push the server refuses (a hook, auth, a 5xx) while dev stayed put is an error with
        git's message, not a dev move to merge again: one gate, then TrainError."""
        self.branch("j1-a", {"a.rs": "a\n"})
        hook = self.origin / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\necho 'refused by the test hook' >&2\nexit 1\n")
        hook.chmod(0o755)
        before = self.remote("refs/heads/dev")
        with self.assertRaisesRegex(mt.TrainError, "refused by the test hook"):
            self.train().run()
        self.assertEqual(len(self.gate.gated), 1)
        self.assertEqual(self.remote("refs/heads/dev"), before)
        self.assertIsNotNone(self.remote("refs/tags/ready/j1-a"))

    def test_taken_green_number_is_retried_once(self):
        """Another train took green/1 between our read and our push: retry with green/2."""
        self.branch("j1-a", {"a.rs": "a\n"})
        self.seed("tag", "-a", "-m", "other train", "green/1", "dev")
        self.seed("push", "-q", "origin", "refs/tags/green/1")
        train = self.train()
        stale, fresh = iter([1]), train.next_green
        train.next_green = lambda: next(stale, None) or fresh()
        summary = train.run()
        self.assertEqual([e["green"] for e in summary["landed"]], [2])
        self.assertEqual(self.remote("refs/tags/green/2^{commit}"), self.remote("refs/heads/dev"))


class ForgeStatusTests(unittest.TestCase):
    """How the branch gate's result is read from Forgejo's combined commit status."""

    def state(self, statuses):
        """The gate state the train reads from these statuses, with the API call stubbed."""
        forge = mt.Forge("https://forge.invalid", "o/r", "unused")
        forge.call = lambda method, path, body=None: {"statuses": statuses}
        return forge.gate_state("0" * 40)

    def test_only_the_branch_gate_counts(self):
        """The train's own status on the same commit (a tag push) is ignored."""
        gate = {"context": "Gate / verify scripts (push)", "status": "success"}
        train = {"context": "Merge train / train (push)", "status": "failure"}
        self.assertEqual(self.state([gate, train]), "success")
        self.assertEqual(self.state([train]), "missing")
        self.assertEqual(self.state([]), "missing")

    def test_context_is_exact(self):
        """Only `Gate / verify scripts (push)` counts: not an event, lane, job or caller status."""
        other_event = {"context": "Gate / verify scripts (pull_request)", "status": "failure"}
        longer = {"context": "Gate / verify scripts-nightly (push)", "status": "failure"}
        caller = {"context": "Gate / scripts (push)", "status": "failure"}
        other_lanes = [{"context": name, "status": "failure"}
                       for name in ("Gate / verify tests (push)", "Gate / verify host (push)",
                                    "Gate / verify cross (push)")]
        gate = {"context": "Gate / verify scripts (push)", "status": "success"}
        self.assertEqual(self.state([other_event, longer, caller, *other_lanes, gate]), "success")
        self.assertEqual(self.state([other_event, longer, caller, *other_lanes]), "missing")
        # The reusable workflow's caller status is not the lane gate even when it succeeds.
        self.assertEqual(self.state([{"context": "Gate / scripts (push)", "status": "success"}]), "missing")

    def test_unreachable_forge_or_empty_answer_is_pending_or_missing(self):
        """An API error keeps the branch waiting; an empty or odd answer means no status yet."""
        forge = mt.Forge("https://forge.invalid", "o/r", "unused")
        for error in (urllib.error.URLError("down"), urllib.error.HTTPError("u", 502, "bad", {}, None),
                      TimeoutError("slow"), ValueError("not json")):
            def fail(method, path, body=None, error=error):
                raise error
            forge.call = fail
            self.assertEqual(forge.gate_state("0" * 40), "pending", error)
        for answer in (None, [], {"statuses": None}, {"statuses": "x"}):
            forge.call = lambda method, path, body=None, answer=answer: answer
            self.assertEqual(forge.gate_state("0" * 40), "missing", answer)

    def test_comment_and_status_failures_are_not_fatal(self):
        """A comment or status call that fails, or whose answer is not JSON, is logged and the
        train goes on: dev already moved, so one bad API answer must not fail the run."""
        forge = mt.Forge("https://forge.invalid", "o/r", "unused")
        for error in (urllib.error.URLError("down"), urllib.error.HTTPError("u", 502, "bad", {}, None),
                      TimeoutError("slow"), ValueError("not json")):
            def fail(method, path, body=None, error=error):
                raise error
            forge.call = fail
            forge.comment(7, "landed")
            forge.set_status("0" * 40, "green")

    def test_running_and_failed(self):
        """A running gate is pending; a failed or errored one is failure."""
        self.assertEqual(self.state([{"context": "Gate / verify scripts (push)", "status": "pending"}]), "pending")
        self.assertEqual(self.state([{"context": "Gate / verify scripts (push)", "status": "error"}]), "failure")


class GateEnvTests(unittest.TestCase):
    """The gate runs branch code, so it must never see the run's credentials."""

    def test_gate_sees_no_token_and_no_git_config(self):
        """FORGEJO_TOKEN and every GIT_CONFIG_* variable (the token as an HTTP header) stay out."""
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            seen = scratch / "env"
            secrets = {"FORGEJO_TOKEN": "t0ken", "GIT_CONFIG_COUNT": "1",
                       "GIT_CONFIG_KEY_0": "http.https://forge.invalid/.extraheader",
                       "GIT_CONFIG_VALUE_0": "Authorization: token t0ken",
                       "GIT_CONFIG_PARAMETERS": "'http.extraheader=Authorization: token t0ken'",
                       "MERGE_TRAIN_GATE": f"env -0 > {seen}", "KEEP_ME": "yes"}
            previous = {key: os.environ.get(key) for key in secrets}
            os.environ.update(secrets)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertTrue(mt.Gate(str(scratch), scratch / "t", scratch / "target")("0" * 40))
            finally:
                for key, value in previous.items():
                    os.environ.pop(key) if value is None else os.environ.update({key: value})
            env = dict(item.split("=", 1) for item in seen.read_text().split("\0") if "=" in item)
        self.assertNotIn("FORGEJO_TOKEN", env)
        self.assertEqual([key for key in env if key.startswith("GIT_CONFIG_")], [])
        self.assertNotIn("t0ken", "".join(env.values()))
        self.assertEqual(env["KEEP_ME"], "yes")
        self.assertEqual(env["MERGE_TRAIN_TMP"], str(Path(scratch) / "t"))


class DocsOnlyTests(unittest.TestCase):
    """Which `dev` moves keep a green gate valid. The list fails closed."""

    def test_allowlist(self):
        """Design and operations notes, research papers and the top-level AI agent instructions are docs;
        build inputs, unknown Markdown and same-named files deeper in the tree are not."""
        for path in ["DECISIONS.md", "docs/design/TASTE.md", "docs/operations/merge-train.md",
                     "docs/verification/x/notes.md", "CLAUDE.md", "AGENTS.md", "research/x/REPORT.md",
                     "research/unlock-presets.md"]:
            self.assertTrue(mt.docs_only(path), path)
        for path in ["README.md", "docs/user/index.md", "docs/user/20-terminal/10-multiplexer.md",
                     "docs/CLI.md", "docs/ARCHITECTURE.md", "docs/ENGINEERING.md", "docs/PROCESS.md",
                     "docs/operations/deploy.md", "docs/operations/nix-package.md", "contracts/wire.md",
                     "crates/infraternal-mesh/README.md", "THIRD_PARTY_NOTICES.md", "src/lib.rs",
                     "docs/design/logo.svg", "vendor/russh/README.md", "research/foo.py", "research/x.md.rs",
                     "research.md", "research/", "apps/CLAUDE.md", "docs/AGENTS.md", "CLAUDE.md.bak",
                     "apps/tracer/src/main.ts", "research/x/src/lib.rs"]:
            self.assertFalse(mt.docs_only(path), path)

    def test_no_code_reads_an_allowed_markdown_file(self):
        """Scan the repository: a file that names a Markdown path in a string (include_str!, a
        copy list, a test that reads it) makes that path a build input, so it must not be docs."""
        root = SCRIPT.parent.parent
        listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, text=True)
        if listed.returncode:
            self.skipTest("not in a git checkout")
        tracked = set(listed.stdout.split("\0")) - {""}
        literal = re.compile(r"""["'`]([^"'`\s]*\.md)["'`]""")
        # A comment that points a reader at a design note reads nothing; `#!`/`#[` are code.
        comment = re.compile(r"\s*(//|\*|/\*|<!--|--|#(?![!\[]))")
        # The size gate names DECISIONS.md only to exempt it, so no edit to it can fail the gate.
        exempt = {("scripts/verify.d/evidence-size.py", "DECISIONS.md")}
        offenders = []
        for name in sorted(tracked):
            if name.endswith(".md") or name in ("scripts/merge-train", "scripts/test-merge-train.py"):
                continue
            try:
                text = (root / name).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            code = "\n".join(line for line in text.splitlines() if not comment.match(line))
            for found in literal.finditer(code):
                value = found.group(1)
                for path in (posixpath.normpath(value.lstrip("/")),
                             posixpath.normpath(posixpath.join(posixpath.dirname(name), value))):
                    if path in tracked and mt.docs_only(path) and (name, path) not in exempt:
                        offenders.append(f"{name} reads {path}")
        self.assertEqual(offenders, [])


def sh(*args):
    """Run a command and fail the test on a non-zero exit."""
    subprocess.run(args, check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
