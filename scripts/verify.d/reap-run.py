#!/usr/bin/env python3
"""Find, stop and report every process a gate run left behind (#798).

SPDX-License-Identifier: AGPL-3.0-only

`scripts/verify` exports INFRATERNAL_GATE_RUN=<id> once per run, and every
process it starts inherits it. That includes processes that leave the run's
process group or session: Playwright starts its `webServer` command detached,
so when Playwright dies without tearing it down, the server (and the test
double under it) is reparented to init and keeps running. On a CI runner such
a survivor held the job's cgroup open for 8 h and blocked a drain. A process
group cannot catch it; the inherited marker can.

Usage: reap-run.py <run id> [grace seconds]

Prints one line per leftover process, sends each SIGTERM, then SIGKILL to any
still running after the grace period. Exits 1 if anything was left, else 0.
Never touches this script itself or its ancestors (the gate shell that calls
it carries the same marker), and only reads processes of the current user.
"""

# Annotations stay unevaluated, so `X | None` and `set[int]` parse on the
# Python 3.9 that macOS ships; otherwise the script dies before its /proc check.
from __future__ import annotations

import os
import signal
import sys
import time
from pathlib import Path

# Shared daemons a run may start on purpose and must leave running: the opt-in
# compiler cache server (flake.nix, RUSTC_WRAPPER) outlives the run by design
# and serves every job on the host, so stopping it would break other jobs.
SHARED_DAEMONS = {"sccache"}


def ancestors() -> set[int]:
    """This process and every parent up to init: they are the caller, not leftovers.

    PID 1 is always in the set: when the gate itself runs as PID 1 (a container
    or a PID namespace), the walk would otherwise stop before adding it.
    """
    chain = {1}
    pid = os.getpid()
    while pid > 1 and pid not in chain:
        chain.add(pid)
        try:
            status = Path(f"/proc/{pid}/status").read_text()
        except OSError:
            break
        pid = int(next(line.split()[1] for line in status.splitlines() if line.startswith("PPid:")))
    return chain


def started(pid: int) -> tuple[str, int] | None:
    """The process state letter and start time (clock ticks after boot), or None once it is gone.

    The start time tells a process apart from a later one that reused its pid,
    so a signal only ever reaches the process that was reported.
    """
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[0], int(fields[19])
    except (OSError, IndexError, ValueError):
        return None


def marked(run: str) -> dict[int, tuple[int, str]]:
    """Every process of this user whose environment carries this run's marker, with its start time and command line."""
    needle = f"INFRATERNAL_GATE_RUN={run}".encode()
    skip = ancestors()
    uid = os.getuid()
    found = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) in skip:
            continue
        pid = int(entry.name)
        # Read the start time first and again after the other reads: if the pid
        # was recycled in between, the two differ and the entry is skipped.
        before = started(pid)
        if before is None:
            continue
        try:
            if entry.stat().st_uid != uid:
                continue
            if needle not in (entry / "environ").read_bytes().split(b"\0"):
                continue
            # A daemon whose binary was replaced on disk reads "<path> (deleted)".
            if Path(os.readlink(entry / "exe").removesuffix(" (deleted)")).name in SHARED_DAEMONS:
                continue
            command = (entry / "cmdline").read_bytes().replace(b"\0", b" ").strip()
        except OSError:
            continue  # It exited while we looked, or is not ours to read.
        after = started(pid)
        if after is None or after[1] != before[1]:
            continue  # Gone, or the pid now names a different process.
        found[pid] = (before[1], command.decode(errors="replace")[:200] or "?")
    return found


def alive(pid: int, start: int) -> bool:
    """True while this exact process (same pid and start time) exists and is not a zombie."""
    state = started(pid)
    return state is not None and state[1] == start and state[0] != "Z"


def stop(pid: int, start: int, sig: signal.Signals) -> None:
    """Send `sig` only if the pid still names the process that was found."""
    if not alive(pid, start):
        return
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass  # It exited, or the pid now belongs to someone else.


def main() -> int:
    """Report and stop the run's leftovers; see the module docs."""
    if len(sys.argv) not in (2, 3) or not sys.argv[1]:
        print("usage: reap-run.py <run id> [grace seconds]", file=sys.stderr)
        return 2
    if not Path("/proc").is_dir():
        # Hosts without /proc (macOS) cannot be scanned; the gate must not fail there.
        return 0
    grace = float(sys.argv[2]) if len(sys.argv) == 3 else 5.0
    leftovers = marked(sys.argv[1])
    if not leftovers:
        return 0
    seen: set[int] = set()
    # A leftover may start more processes while it is being stopped, so look
    # again after each round until nothing marked is left (bounded).
    for _ in range(5):
        for pid, (start, command) in sorted(leftovers.items()):
            if pid not in seen:
                print(f"left running after the gate: pid {pid}: {command}", flush=True)
                seen.add(pid)
            stop(pid, start, signal.SIGTERM)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline and any(alive(pid, start) for pid, (start, _) in leftovers.items()):
            # sleep: polling /proc for exits of processes that are not our children.
            time.sleep(0.05)
        for pid, (start, _) in leftovers.items():
            stop(pid, start, signal.SIGKILL)
        leftovers = {pid: found for pid, found in marked(sys.argv[1]).items() if alive(pid, found[0])}
        if not leftovers:
            break
    return 1


if __name__ == "__main__":
    sys.exit(main())
