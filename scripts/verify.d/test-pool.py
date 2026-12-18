#!/usr/bin/env python3
"""Run the workspace test binaries side by side instead of one after another (D481, #789).

Why this exists
---------------
`cargo test --workspace` builds every test binary, then runs them strictly one
at a time. Most of our binaries spend their time waiting (real servers, PTYs,
timers), so on dev-02 the gate's `test` row spent 19 of its 23 minutes running
binaries in series while the cores sat idle (#789, j1935e log: 214 binaries,
the longest 105 s).

How it stays the same test run
------------------------------
Cargo, not this script, decides what runs and how. The `test` row asks Cargo
to run the whole workspace as usual, but points Cargo's test runner setting
(`CARGO_TARGET_<host>_RUNNER`) at `record`. Cargo then starts `record` once per
test binary, with exactly the command line, working directory and environment
it would give the binary itself (its package variables, build-script
variables, `OUT_DIR`, library path and `[env]` table). `record` writes those
down and exits 0 without running anything. `run` then starts every recorded
binary as a separate process group, a few at a time, and fails when any of them
fails. So the binaries, their features (one unified workspace build), their
environment and their arguments are Cargo's own; only the order and the
overlap differ. Only binaries inside the Cargo target directory are recorded.
Doc tests are compiled by rustdoc into its own temporary folder (and, since Rust
1.89, also started through the runner); `record` runs those at once, so doc
tests still run inside the recording pass, as before.

Usage (see `rust_test_workspace` in rust.sh):

    VERIFY_TEST_RECORD_DIR=<private dir> CARGO_TARGET_<HOST>_RUNNER=<this> record \
        (set by Cargo; never called by hand)
    test-pool.py run <record dir>       # VERIFY_TEST_JOBS sets the overlap

Invariants:
- A recorded environment never carries the recording runner or the record
  directory. A test that starts Cargo itself must get a real run, not a
  recording, so the caller's own runner (if any) is restored instead.
- Output of one binary is printed in one piece when it ends, with a header that
  names it, so logs do not interleave. `test ... FAILED` lines and libtest's
  "has been running for over 60 seconds" lines pass through unchanged; the
  row's failure list and hang report read those.
- On SIGTERM (the row's hang bound) every running binary's process group is
  stopped and its partial output is printed, so the hang report can still name
  the tests that never finished. The signal handler only marks the stop and
  kills groups; reaping and printing stay in the main loop (see `Pool.stop`).
- Each binary runs at most MAX_TEST_THREADS test threads unless its recorded
  environment already sets `RUST_TEST_THREADS` (#1156): several binaries share
  the host, so one thread per CPU in each of them oversubscribes it.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# The variables that wire the recording; they never reach a recorded binary.
RECORD_DIR_VARIABLE = "VERIFY_TEST_RECORD_DIR"
RUNNER_VARIABLE_VARIABLE = "VERIFY_TEST_RUNNER_VARIABLE"
PRIOR_RUNNER_VARIABLE = "VERIFY_TEST_PRIOR_RUNNER"
# Cargo's exit code for failing tests; the row keeps the same meaning.
TEST_FAILURE_EXIT = 101


def record(arguments: list[str]) -> int:
    """Write down one binary's command, cwd and environment as Cargo gives them; run nothing."""
    directory = Path(os.environ[RECORD_DIR_VARIABLE])
    environment = dict(os.environ)
    runner_variable = environment.pop(RUNNER_VARIABLE_VARIABLE, "")
    prior_runner = environment.pop(PRIOR_RUNNER_VARIABLE, "")
    environment.pop(RECORD_DIR_VARIABLE, None)
    command = list(arguments)
    if runner_variable:
        environment.pop(runner_variable, None)
        if prior_runner:
            # A caller's own runner still wraps the binary, and nested Cargo calls see it again.
            environment[runner_variable] = prior_runner
            command = prior_runner.split() + command
    target = environment.get("CARGO_TARGET_DIR", "")
    binary = os.path.realpath(arguments[0])
    if not target or not binary.startswith(os.path.realpath(target) + os.sep):
        # Not one of the workspace's test binaries: since Rust 1.89 rustdoc also starts
        # doc-test programs through Cargo's runner, from its own temporary folder that it
        # deletes afterwards. Those run here and now, exactly as without the recording.
        os.execvpe(command[0], command, environment)
    entry = {"seq": time.monotonic_ns(), "cwd": os.getcwd(), "argv": command, "binary": arguments[0],
             "env": environment}
    # A unique name per binary; the sequence number keeps Cargo's order for `run`.
    descriptor, path = tempfile.mkstemp(prefix=f"{entry['seq']:020d}-", suffix=".json", dir=directory)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(entry, handle)
    return 0


# Where the pool keeps each binary's last wall time, inside the Cargo target so a warm CI slot
# keeps it between gates. Only an ordering hint: a missing or broken file just means Cargo's order.
TIMES_FILE = "verify-test-times.json"


def binary_key(path: str) -> str:
    """A test binary's name without Cargo's `-<hash>` suffix, so it survives a rebuild."""
    name = os.path.basename(path)
    stem, dash, suffix = name.rpartition("-")
    return stem if dash and len(suffix) == 16 and all(c in "0123456789abcdef" for c in suffix) else name


def load_times(target: str) -> dict[str, float]:
    """The last recorded wall time per binary, or nothing when there is no usable record."""
    try:
        data = json.loads((Path(target) / TIMES_FILE).read_text())
        return {str(k): float(v) for k, v in data.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def save_times(target: str, times: dict[str, float]) -> None:
    """Write the wall times atomically; a failure only costs the next run its ordering."""
    path = Path(target) / TIMES_FILE
    try:
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(times, sort_keys=True))
        temporary.replace(path)
    except OSError:
        pass


def default_jobs() -> int:
    """Half the cores, at least 2 and at most 8: the binaries mostly wait, but share a busy host."""
    return max(2, min(8, (os.cpu_count() or 4) // 2))


# The most test threads one binary may run when nobody chose a count (#1156).
MAX_TEST_THREADS = 4


def default_test_threads() -> int:
    """Test threads for each binary: the CPUs this process may use, at most MAX_TEST_THREADS.

    Without a bound, libtest runs one thread per CPU in every binary, and the pool runs several
    binaries at once, so a 6-CPU runner had up to 18 test threads. The server library suite opens
    a fresh WAL SQLite file in most of its ~2100 tests; with 6 threads beside two other binaries
    on a loaded runner (load 20 to 128, a 14G memory cap) the first open of a pool waited past
    SQLx's 30 s acquire timeout, and 11 tests failed with `PoolTimedOut` (#1156, dev run 74351).
    The same suite with 4 threads passed 2094 of 2094, twice, on the same runner, at 10.4G
    instead of 15.0G. A binary that is given fewer CPUs keeps the smaller count.
    """
    try:
        cpus = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cpus = os.cpu_count() or 1
    return max(1, min(MAX_TEST_THREADS, cpus))


def bound_test_threads(entries: list[dict], threads: int) -> None:
    """Give each recorded binary `threads` test threads, unless its environment already names a count.

    Cargo passes the caller's environment through, so a `RUST_TEST_THREADS` set by a person or a
    runner reaches the recorded entry and wins; an explicit `--test-threads` argument wins over
    both inside libtest.
    """
    for entry in entries:
        entry["env"].setdefault("RUST_TEST_THREADS", str(threads))


class Pool:
    """Starts recorded binaries a few at a time and prints each one's output when it ends."""

    def __init__(self, entries: list[dict], jobs: int, scratch: Path) -> None:
        self.entries = entries
        self.jobs = jobs
        self.scratch = scratch
        self.running: dict[int, tuple[subprocess.Popen, Path, float, dict]] = {}
        self.durations: list[tuple[float, str, int]] = []
        self.failed: list[str] = []
        # The signal that stopped the pool (the row's hang bound), or 0 while it runs.
        self.stop_signal = 0

    def start(self, index: int, entry: dict) -> None:
        """Launch one binary in its own process group with its output going to a private file.

        A process group, not a session (#798): the pool needs the group to stop a binary and
        everything it started, but a session leader gains a controlling terminal when it opens
        a terminal without O_NOCTTY. The shim's library tests open ptys, so as session leaders
        they took one, and its hangup killed the test binary itself with SIGHUP (exit -1,
        gate #6132 and #6180). Under Cargo a test binary is never a session leader either.
        """
        output = self.scratch / f"{index:04d}.out"
        handle = open(output, "wb")
        try:
            process = subprocess.Popen(
                entry["argv"], cwd=entry["cwd"], env=entry["env"], stdin=subprocess.DEVNULL,
                stdout=handle, stderr=subprocess.STDOUT, process_group=0,
            )
        except OSError as error:
            handle.write(f"test pool: could not start {entry['argv'][0]}: {error}\n".encode())
            handle.close()
            self.finish(entry, output, 0.0, 127)
            return
        handle.close()
        self.running[process.pid] = (process, output, time.monotonic(), entry)

    def finish(self, entry: dict, output: Path, started: float, code: int, note: str = "") -> None:
        """Print one binary's whole output under a header and record its result."""
        binary = entry["binary"]
        elapsed = time.monotonic() - started if started else 0.0
        sys.stdout.write(f"     Running {binary} (cwd {entry['cwd']}; {elapsed:.1f}s; exit {code})\n")
        sys.stdout.flush()
        with open(output, "rb") as handle:
            sys.stdout.buffer.write(handle.read())
        if note:
            sys.stdout.write(note)
        sys.stdout.flush()
        output.unlink(missing_ok=True)
        self.durations.append((elapsed, binary, code))
        if code != 0:
            self.failed.append(binary)
            print(f"error: test failed: {binary} exited with {code}", flush=True)

    def stop(self, signum, _frame) -> None:
        """The hang bound fired: mark the stop and kill every running binary's process group.

        Only that, because this is a signal handler and it runs again, nested, when a second
        signal arrives while it runs. `timeout` always sends two: SIGTERM to the pool, then
        SIGTERM to its whole process group, which includes the pool again. The handler used to
        reap and print the binaries itself; under load the second signal landed while the first
        handler was still inside `Popen.wait` or the print lock, and the nested handler blocked
        on the lock its own outer frame held. The pool then hung until `timeout` killed it 30 s
        later: exit 137 with nothing printed, so the hang report named no test (#798, gate #6249,
        9 of 72 loaded runs on build-std). Killing a group twice is harmless, so nesting is safe.
        The main loop reaps the killed binaries and prints their output, then exits 124.
        Later stop signals are ignored from here on: the stop is under way, and Python puts the
        default action back while it shuts down, so one arriving then would turn 124 into a
        death by signal.
        """
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        self.stop_signal = self.stop_signal or signum
        self.kill_running()

    def kill_running(self) -> None:
        """Send SIGKILL to the process group of every binary still running."""
        for pid in list(self.running):
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def run(self) -> int:
        """Run every entry with at most `jobs` at once; return 0, or 101 when any binary failed."""
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        began = time.monotonic()
        pending = list(enumerate(self.entries))
        while (pending and not self.stop_signal) or self.running:
            while pending and len(self.running) < self.jobs and not self.stop_signal:
                index, entry = pending.pop(0)
                self.start(index, entry)
            if not self.running:
                continue
            if self.stop_signal:
                # A binary that the handler could not see yet (the signal arrived while it was
                # being started) is killed here, before the wait that would otherwise last forever.
                self.kill_running()
            pid, status = os.wait()
            if pid not in self.running:
                continue
            process, output, started, entry = self.running.pop(pid)
            process.returncode = os.waitstatus_to_exitcode(status)
            if self.stop_signal and os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL:
                # Ours: reported with the bound's signal, as the hang report expects.
                self.finish(entry, output, started, -self.stop_signal, "(stopped by the test row's hang bound)\n")
            else:
                self.finish(entry, output, started, process.returncode)
        if self.stop_signal:
            sys.exit(124)
        wall = time.monotonic() - began
        serial = sum(duration for duration, _, _ in self.durations)
        print(f"\ntest pool: {len(self.durations)} binaries, {len(self.failed)} failed, "
              f"{self.jobs} at a time, wall {wall:.0f}s, one-after-another sum {serial:.0f}s")
        for duration, binary, code in sorted(self.durations, reverse=True)[:10]:
            print(f"  {duration:7.1f}s exit {code:4d} {binary}")
        return TEST_FAILURE_EXIT if self.failed else 0


def run(directory: str) -> int:
    """Load the records in Cargo's order and run them in a pool."""
    paths = sorted(Path(directory).glob("*.json"))
    entries = [json.loads(path.read_text()) for path in paths]
    entries.sort(key=lambda entry: entry["seq"])
    # Longest first (by the last run's times): with a pool, the binary that starts last bounds the
    # wall time, so a 100-second binary must not start after the short ones. Unknown binaries count
    # as long, so a new test file never ends up last; ties keep Cargo's order.
    target = entries[0]["env"].get("CARGO_TARGET_DIR", "") if entries else ""
    times = load_times(target) if target else {}
    entries.sort(key=lambda entry: -times.get(binary_key(entry["binary"]), float("inf")))
    jobs = int(os.environ.get("VERIFY_TEST_JOBS") or default_jobs())
    if jobs < 1:
        print("VERIFY_TEST_JOBS must be at least 1", file=sys.stderr)
        return 2
    if not entries:
        # Cargo recorded nothing: the build or the selection is wrong, never a pass.
        print("test pool: Cargo recorded no test binaries", file=sys.stderr)
        return 1
    threads = default_test_threads()
    bound_test_threads(entries, threads)
    print(f"test pool: {threads} test threads per binary unless RUST_TEST_THREADS is set", flush=True)
    with tempfile.TemporaryDirectory(prefix="pool.") as scratch:
        pool = Pool(entries, jobs, Path(scratch))
        code = pool.run()
    if target:
        times.update({binary_key(binary): round(duration, 1) for duration, binary, _ in pool.durations})
        save_times(target, times)
    return code


def main() -> int:
    """Dispatch: Cargo calls `record <binary> [args]` as the runner; the row calls `run <dir>`."""
    if len(sys.argv) >= 2 and RECORD_DIR_VARIABLE in os.environ and sys.argv[1] != "run":
        return record(sys.argv[1:])
    if len(sys.argv) == 3 and sys.argv[1] == "run":
        return run(sys.argv[2])
    print("usage: test-pool.py run <record dir>  (Cargo calls it as the recording runner)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
