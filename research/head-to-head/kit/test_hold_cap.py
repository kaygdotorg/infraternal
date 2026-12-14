#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hold cap: a capped hold leaves nothing running when perf-run releases the lock (#260, J676)."""

from __future__ import annotations

import os
import select
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parent

# A tree that mimics a hold: a runner that starts a load, a load that ignores TERM (like a
# stuck engine), and one grandchild in its own process group (like a root part started with
# setpriv). Every pid is written to $PIDS so the test can look for survivors. Once the file is
# complete the tree writes one byte to the inherited pipe fd in argv[2], so the test waits for that
# event instead of polling the file against a clock (#960). Its own children do not inherit the fd.
TREE = r"""
import os, signal, subprocess, sys, time
pids, ready = sys.argv[1], int(sys.argv[2])
sleeper = "import time; time.sleep(600)"
stubborn = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(600)"
kids = [
    subprocess.Popen([sys.executable, "-c", sleeper]),
    subprocess.Popen([sys.executable, "-c", stubborn]),
    subprocess.Popen([sys.executable, "-c", sleeper], process_group=0),
    # Its own session and group: only the parent chain or the hold's environment tag finds it.
    subprocess.Popen([sys.executable, "-c", sleeper], start_new_session=True),
    # Same, but its parent exits at once, so it is re-parented to init before the stop.
    subprocess.Popen(["bash", "-c", f"setsid {sys.executable} -c '{sleeper}' >/dev/null 2>&1 & echo $! > {pids}.orphan"]),
]
kids[-1].wait()
time.sleep(0.5)
kids.append(type("P", (), {"pid": int(open(pids + ".orphan").read())}))
with open(pids, "w") as out:
    out.write("\n".join(str(k.pid) for k in kids) + "\n")
os.write(ready, b"r")
os.close(ready)
time.sleep(600)
"""

# Hang guard for the tree's report, not a speed bound: a healthy tree reports as soon as it has
# started its five children, however loaded the host. Under a parallel build that took over the
# old 10 s poll (#960). If the tree dies first, every holder of the pipe's write end exits and the
# read sees end-of-file at once, so the guard only ends a test that is truly stuck.
TREE_REPORT_HANG_S = 300

# Caps tried in turn by the cap-expiry test, in seconds. That test needs the tree fully started
# (its report sent) when the cap fires, or there are no pids to check for survivors. The cap clock
# starts with the cap, so on a loaded host 2 s can pass before the tree has started its children
# (#960). An attempt where the cap fired first proves nothing either way and is tried again with
# a doubled cap. Not a speed bound: the test never fails because startup was slow.
CAP_ATTEMPTS_S = (2, 4, 8, 16, 32, 64, 128)


def alive(pid: int) -> bool:
    """True when `pid` is a live process; a zombie waiting to be reaped does not count."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state != "Z"


def children(pid: int) -> list[int]:
    """The live direct children of `pid`, read from every thread's children list."""
    found = []
    for task in Path(f"/proc/{pid}/task").iterdir():
        found += [int(child) for child in (task / "children").read_text().split()]
    return [child for child in found if alive(child)]


def reported(ready: int, wait_s: float) -> bool:
    """True once the tree has reported on the `ready` pipe that its pid file is complete.

    Waits up to `wait_s` seconds. False on end-of-file (every holder of the write end is gone and
    the tree never reported) or when the wait passes with neither."""
    readable, _, _ = select.select([ready], [], [], wait_s)
    return bool(readable) and os.read(ready, 1) == b"r"


def wait_for_file(ready: int, path: Path) -> None:
    """Block until the tree reports on the `ready` pipe that `path` holds every pid.

    Fails when the pipe reaches end-of-file without the report (the tree died before it finished
    writing) or when TREE_REPORT_HANG_S passes with neither."""
    if not reported(ready, TREE_REPORT_HANG_S):
        raise AssertionError(f"{path} was never written")


class HoldCapTest(unittest.TestCase):
    def cap(self, seconds: str, *command: str, env: dict[str, str] | None = None,
            pass_fds: tuple[int, ...] = ()) -> subprocess.Popen[str]:
        environment = dict(os.environ, H2H_CAP_GRACE_S="2", **(env or {}))
        return subprocess.Popen(["bash", str(KIT / "hold-cap.sh"), seconds, "--", *command],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=environment,
                                pass_fds=pass_fds)

    def cap_tree(self, seconds: str, pids: Path) -> tuple[subprocess.Popen[str], int]:
        """Start TREE under a cap of `seconds`; returns the cap and the read end of its report pipe.

        Only the cap's processes hold the write end, so the read end sees end-of-file once they are
        all gone. The read end is closed when the test ends."""
        ready, report = os.pipe()
        self.addCleanup(os.close, ready)
        try:
            process = self.cap(seconds, "python3", "-c", TREE, str(pids), str(report), pass_fds=(report,))
        finally:
            os.close(report)
        return process, ready

    def test_cap_stops_the_whole_tree_before_returning(self) -> None:
        for seconds in CAP_ATTEMPTS_S:
            with tempfile.TemporaryDirectory(prefix="j676-cap-") as temporary:
                pids = Path(temporary) / "pids"
                process, ready = self.cap_tree(f"{seconds}s", pids)
                try:
                    # Hang guard: the cap itself ends at `seconds` plus its stop grace.
                    _, stderr = process.communicate(timeout=seconds + 60)
                finally:
                    if process.poll() is None:
                        process.kill()
                self.assertEqual(process.returncode, 124, stderr)
                # The cap has returned, so a report sent before it fired is already in the pipe.
                if not reported(ready, 0):
                    continue  # the cap fired before the tree was fully started: try a longer cap
                survivors = [int(p) for p in pids.read_text().split() if alive(int(p))]
                for pid in survivors:
                    os.kill(pid, 9)
                self.assertEqual(survivors, [], "the cap returned while hold processes were still running")
                return
        self.fail(f"the tree never finished starting before a cap of up to {CAP_ATTEMPTS_S[-1]} s")

    def test_real_exit_status_passes_through(self) -> None:
        process = self.cap("30s", "bash", "-c", "exit 7")
        process.communicate(timeout=30)
        self.assertEqual(process.returncode, 7)

    def test_leftover_after_a_normal_exit_is_killed_and_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="j676-cap-") as temporary:
            pid_file = Path(temporary) / "pid"
            script = f"python3 -c 'import time; time.sleep(600)' & echo $! > {pid_file}; exit 0"
            process = self.cap("30s", "bash", "-c", script)
            _, stderr = process.communicate(timeout=30)
            leftover = int(pid_file.read_text())
            if alive(leftover):
                os.kill(leftover, 9)
                self.fail("a background process outlived the hold")
            self.assertEqual(process.returncode, 125, stderr)
            self.assertIn("left running", stderr)

    def test_outer_term_stops_the_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="j676-cap-") as temporary:
            pids = Path(temporary) / "pids"
            process, ready = self.cap_tree("300s", pids)
            wait_for_file(ready, pids)
            process.terminate()
            process.communicate(timeout=60)
            survivors = [int(p) for p in pids.read_text().split() if alive(int(p))]
            for pid in survivors:
                os.kill(pid, 9)
            self.assertEqual(survivors, [])
            self.assertEqual(process.returncode, 143)

    def test_killing_the_cap_itself_still_stops_the_hold(self) -> None:
        # SIGKILL cannot be trapped, so the hold side must notice the cap is gone (#260, J688).
        with tempfile.TemporaryDirectory(prefix="j688-cap-") as temporary:
            pids = Path(temporary) / "pids"
            process, ready = self.cap_tree("300s", pids)
            wait_for_file(ready, pids)
            members = [int(p) for p in pids.read_text().split()]
            # The cap's own children: the hold, its timer and its watchdog. None may outlive it
            # (#798: an orphaned timer kept running for the whole cap after the test returned).
            family = children(process.pid)
            self.assertGreaterEqual(len(family), 3, f"expected hold, timer and watchdog: {family}")
            os.kill(process.pid, 9)
            # wait(), not communicate(): a surviving hold would keep the output pipes open.
            process.wait(timeout=30)
            for _ in range(150):
                if not any(alive(pid) for pid in members + family):
                    break
                time.sleep(0.2)  # sleep: the watchdog stops the hold a moment after the cap dies
            survivors = [pid for pid in members if alive(pid)]
            orphans = [pid for pid in family if alive(pid)]
            for pid in survivors + orphans:
                os.kill(pid, 9)
            self.assertEqual(survivors, [], "the hold outlived a SIGKILLed cap")
            self.assertEqual(orphans, [], "the cap's timer or watchdog outlived the SIGKILLed cap")

    def test_unrelated_process_in_its_own_session_survives_a_cap_stop(self) -> None:
        bystander = subprocess.Popen(["python3", "-c", "import time; time.sleep(600)"], start_new_session=True)
        try:
            process = self.cap("1s", "bash", "-c", "sleep 600")
            _, stderr = process.communicate(timeout=60)
            self.assertEqual(process.returncode, 124, stderr)
            self.assertTrue(alive(bystander.pid), "the cap killed a process that is not part of the hold")
        finally:
            bystander.kill()
            bystander.wait()

    def test_rejects_a_bad_cap(self) -> None:
        process = self.cap("soon", "true")
        process.communicate(timeout=10)
        self.assertEqual(process.returncode, 2)


if __name__ == "__main__":
    unittest.main()
