#!/usr/bin/env python3
"""Check static gate dispatch and native runtime probes on both build hosts (#296)."""

from pathlib import Path
import ast
import json
import os
import re
import runpy
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]


# Every row of `scripts/verify iterate` (GATE_ROWS) and the rows only `fast` adds. A row moved,
# renamed or dropped must change this list in the same commit, so a lost check is visible.
GATE_ROWS = [
    "artifact size gate", "release deployment checks", "Nix Cargo vendoring", "Nix release inputs", "fmt", "migration names", "migration tooling tests",
    "migration fixture", "VT native fmt", "CLI plugin compile-out", "session payload", "clippy", "release feature sets",
    "macOS compile", "iOS compile", "iOS dependency guard", "native and fuzz crypto providers",
    "test-only features absent", "stand-in browser oracles", "terminal relay guard",
    "terminal relay guard tests",
    "Windows compile", "browser core", "browser wasm32 clippy",
    "SSH runtime test helper", "real-binary fixture paths", "latency report (D375)",
    "latency fixture (D375)", "nightly latency run", "head-to-head kit tests",
    "Traefik component manifest", "release component publication", "release signer",
    "staged Mac signing", "test", "VNC Apple account probe", "tracer unit suite",
    "tracer unrowed-test self-check",
    "browser extension tests", "SSH inode reuse fixture", "shim process-per-user",
    "shim process-per-user clippy", "server default clippy",
    "shim feature sets", "cargo-deny", "server feature-gated tests compile", "gate architecture", "doc coverage ratchet",
    "shape lints off (D351)", "doc comments on diff", "fixed test waits", "no middle dots", "TypeScript gate",
    "first-anchor vectors", "write-proof signature vector", "server no-mesh clippy",
    "release web build and offline shell budget",
]
FINAL_ONLY_ROWS = [
    "privileged integration", "mesh carrier recovery", "probe release exclusion",
    "nightly fuzz reporter", "strict umask fixtures", "nightly browser suite reporter",
    "nightly up-approval run", "static builds", "hidden browser app work",
    "browser extension end to end",
]


def verify_resolves_cargo():
    """Reject a failed Cargo command despite a stale adapter override in the parent."""
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        scripts = root / "scripts"
        adapter = scripts / "verify.d/bin"
        adapter.mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/verify", scripts)
        shutil.copy2(ROOT / "scripts/verify.d/bin/cargo", adapter)
        toolchain = root / "toolchain"
        toolchain.mkdir()
        fake = toolchain / "cargo"
        fake.write_text("#!/bin/sh\nexit 37\n")
        fake.chmod(0o700)
        setup = scripts / "auth-toolchain"
        setup.write_text("#!/bin/sh\nexit 0\n")
        setup.chmod(0o700)
        for file in ("rust.sh", "ts.sh"):
            (adapter.parent / file).touch()
        (adapter.parent / "quick.sh").write_text("verify_quick() { cargo fmt --check; }\n")
        result = subprocess.run(
            [str(scripts / "verify"), "quick"], cwd=root, capture_output=True, text=True,
            env=dict(os.environ, PATH=f"{adapter}:{toolchain}:{os.environ['PATH']}", VERIFY_CARGO_BIN="/bin/true",
                     CARGO_TARGET_DIR=str(root / "target")),
        )
        assert result.returncode == 37, (result.returncode, result.stdout, result.stderr)
    print("verify resolves Cargo on PATH despite an inherited adapter override PASS")


def verify_rows_start_with_clean_shell_options():
    """A caller's exported SHELLOPTS never reaches the rows (#960).

    Job launchers ran `set -eo pipefail; export SHELLOPTS` before the gate. Every bash below then
    started with errexit (and nounset, from verify's own `set -u`), and the hold-cap, pin-check,
    test-pool and browser-reporter rows failed on every run that used such a launcher. The row
    here is a stand-in that records the options a child bash starts with.
    """
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        scripts = root / "scripts"
        (scripts / "verify.d").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/verify", scripts)
        # The gate's exit reaper runs for real, so the stand-in proves nothing leaks either.
        shutil.copy2(ROOT / "scripts/verify.d/reap-run.py", scripts / "verify.d")
        setup = scripts / "auth-toolchain"
        setup.write_text("#!/bin/sh\nexit 0\n")
        setup.chmod(0o700)
        for file in ("rust.sh", "ts.sh"):
            (scripts / "verify.d" / file).touch()
        (scripts / "verify.d/quick.sh").write_text(
            "verify_quick() { bash -c 'printf \"child-options=%s\\n\" \"$-\"; env | grep \"^SHELLOPTS=\" || true'; }\n"
        )
        result = subprocess.run(
            [str(scripts / "verify"), "quick"], cwd=root, capture_output=True, text=True,
            env=dict(os.environ, SHELLOPTS="errexit:pipefail", BASHOPTS="nullglob",
                     CARGO_TARGET_DIR=str(root / "target")),
        )
        assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
        options = re.search(r"child-options=(\S*)", result.stdout)
        assert options, result.stdout + result.stderr
        assert not set("eu") & set(options[1]), (options[1], result.stdout)
        assert "SHELLOPTS=" not in result.stdout, result.stdout
    print("verify rows start without the caller's exported shell options PASS")


def cargo_target_dispatch():
    """Use the explicit path, caller path and gate default in order of precedence."""
    cargo = ROOT / "scripts/verify.d/bin/cargo"
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        default, caller, explicit = (str(root / name) for name in ("default", "caller", "explicit path"))
        recorder = root / "recorder"
        recorder.write_text(
            '#!/bin/sh\n[ "${CARGO_TARGET_DIR+x}" != x ] || exit 1\n'
            'printf "%s\n" "$INFRATERNAL_BUILD_TARGET_DIR" "$@"\n'
        )
        recorder.chmod(0o700)
        env = dict(os.environ, VERIFY_CARGO_BIN=str(recorder), VERIFY_TARGET_DIR=default)
        env.pop("CARGO_TARGET_DIR", None)
        config = ["--config", "build.jobs=1", "build"]
        for target, args, overrides in (
            (default, [], {}),
            (caller, [], {"CARGO_TARGET_DIR": caller}),
            (explicit, ["--target-dir", explicit], {"CARGO_TARGET_DIR": caller}),
        ):
            result = subprocess.run(
                [str(cargo), *config, *args], env={**env, **overrides}, capture_output=True,
                text=True, check=True,
            )
            assert result.stdout.splitlines() == [target, *config, "--target-dir", target], result.stdout
        no_run = ["test", "--target-dir", explicit, "--no-run"]
        result = subprocess.run(
            [str(cargo), *no_run], env={**env, "CARGO_TARGET_DIR": caller},
            capture_output=True, text=True, check=True,
        )
        assert result.stdout.splitlines() == [explicit, *no_run], result.stdout
    print("Cargo target precedence and compiler environment PASS")


def cargo_preserves_runner():
    """Run a native test through Cargo's configured cfg runner with its artifact path."""
    cargo = ROOT / "scripts/verify.d/bin/cargo"
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / "src").mkdir()
        (root / ".cargo").mkdir()
        (root / ".cargo/config.toml").write_text("[target.'cfg(unix)']\nrunner = [\"./runner\"]\n")
        (root / "Cargo.toml").write_text('[package]\nname = "verify-runner-fixture"\nversion = "0.0.0"\n')
        (root / "src/lib.rs").write_text(
            '#[test] fn runner_and_target() {\n'
            '    assert_eq!(std::env::var("VERIFY_RUNNER_WITNESS").as_deref(), Ok("ran"));\n'
            '    assert_eq!(std::env::var("CARGO_TARGET_DIR"), std::env::var("EXPECTED_TARGET"));\n'
            '}\n'
        )
        runner = root / "runner"
        runner.write_text('#!/bin/sh\nexport VERIFY_RUNNER_WITNESS=ran\nexec "$@"\n')
        runner.chmod(0o700)
        target = str(root / "actual target")
        toolchain = os.environ.get("VERIFY_CARGO_BIN") or shutil.which("cargo")
        host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ", 1)[1].splitlines()[0]
        env = dict(os.environ, VERIFY_CARGO_BIN=toolchain, VERIFY_CARGO_HOST=host,
                   VERIFY_TARGET_DIR=str(root / "default"), CARGO_TARGET_DIR=str(root / "caller"),
                   EXPECTED_TARGET=target, CARGO_HOME=str(root / "cargo-home"))
        env.pop("RUSTC_WRAPPER", None)
        env.pop("RUSTC_WORKSPACE_WRAPPER", None)
        env.pop("VERIFY_RUNNER_WITNESS", None)
        env.pop(f"CARGO_TARGET_{host.upper().replace('-', '_')}_RUNNER", None)
        result = subprocess.run(
            [str(cargo), "test", "--offline", "--target-dir", target], cwd=root, env=env,
            capture_output=True, text=True,
        )
        assert result.returncode == 0, result.stdout + result.stderr
    print("Cargo uses its configured native runner and the explicit target path PASS")


def info_rows_report_without_failing():
    """An information-only row shows its failure but never fails the gate (#1025).

    rust_run_gate_info marks exactly one rust_run_gate call: the next plain row that fails
    must still fail the gate, and a passing information row reads PASS like any other.
    """
    result = subprocess.run(
        [
            "bash", "-c",
            'source "$1"; '
            'rust_run_gate_info "info red" bash -c "exit 3"; echo "after-info=$RUST_GATE_FAILED"; '
            'rust_run_gate_info "info green" true; '
            'rust_run_gate "plain red" bash -c "exit 4"; echo "after-plain=$RUST_GATE_FAILED"; '
            'printf "row=%s\\n" "${RUST_GATE_ROWS[@]}"',
            "verify-architecture", str(ROOT / "scripts/verify.d/rust.sh"),
        ],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    assert "after-info=0\n" in result.stdout, result.stdout
    assert "after-plain=1\n" in result.stdout, result.stdout
    rows = [line[4:] for line in result.stdout.splitlines() if line.startswith("row=")]
    assert rows == ["info red|INFO FAIL (3)", "info green|PASS", "plain red|FAIL (4)"], rows
    print("information-only rows report a failure without failing the gate PASS")


def main():
    """Exercise dispatch without compiling or executing foreign artifacts."""
    verify_resolves_cargo()
    info_rows_report_without_failing()
    verify_rows_start_with_clean_shell_options()
    cargo_target_dispatch()
    cargo_preserves_runner()
    test_row_pool()
    reaper_stops_detached_leftovers()
    reaper_loads_on_old_python_and_spares_pid1()
    for host in ("x86_64", "aarch64"):
        for mode in ("final", "iterate"):
            result = subprocess.run(
                [
                    "bash", "-c",
                    'source "$1"; test_host=$2; uname() { echo "$test_host"; }; '
                    'rust_run_gate() { printf "RUN %s\\n" "$1"; }; '
                    'rust_verify_fast "$3"',
                    "verify-architecture", str(ROOT / "scripts/verify.d/rust.sh"),
                    host, mode,
                ],
                cwd=ROOT, capture_output=True, text=True, check=True,
            )
            # No row may be lost when rows move between lanes (#789): every row of the serial
            # gate it replaced runs exactly once, plus the TypeScript gate and the hidden browser
            # row, which used to run outside the table.
            ran = sorted(line[4:] for line in result.stdout.splitlines() if line.startswith("RUN "))
            expected = sorted(GATE_ROWS + (FINAL_ONLY_ROWS if mode == "final" else []))
            assert ran == expected, (sorted(set(ran) ^ set(expected)), result.stdout)
            runs_static = "RUN static builds\n" in result.stdout
            assert runs_static == (mode == "final"), result.stdout
            assert "RUN test\n" in result.stdout, result.stdout
            # Cheap enough for iterate; the release feature sets must never go unchecked (#530).
            assert "RUN release feature sets\n" in result.stdout, result.stdout
            assert "RUN Windows compile\n" in result.stdout, result.stdout
            print(f"{host} {mode}: native tests run; static dispatch PASS")

    ci_lanes_cover_gate()
    free_space_guard()
    cold_wipe_clears_read_only_folders()

    # Exercise runtime selection without executing a foreign image. The real
    # key-memory dispatcher must call prlimit only for the host's shipping target.
    static_probes()


def free_space_guard():
    """A lane or full gate refuses to start below VERIFY_MIN_FREE_GIB, naming both numbers (#798).

    `df` is replaced by a function that answers with a fixed amount, so the check runs
    the real helper against any disk state without filling one.
    """
    def guard(free_kib, **env):
        return subprocess.run(
            ["bash", "-c", 'source "$1"; free=$2; df() { printf "Filesystem 1024-blocks Used Available Capacity Mounted on\\n'
             '/dev/vda1 1 1 %s 99%% /\\n" "$free"; }; rust_require_free_space "lane tests" /nonexistent/target',
             "free-space", str(ROOT / "scripts/verify.d/rust.sh"), str(free_kib)],
            cwd=ROOT, capture_output=True, text=True, env=dict(os.environ, **env),
        )
    gib = 1024 * 1024
    low = guard(39 * gib)
    assert low.returncode == 75, (low.returncode, low.stderr)
    assert "NOT STARTING lane tests: 39 GiB free on /" in low.stderr, low.stderr
    assert "at least 40 GiB (VERIFY_MIN_FREE_GIB)" in low.stderr, low.stderr
    assert guard(40 * gib).returncode == 0
    lowered = guard(39 * gib, VERIFY_MIN_FREE_GIB="30")
    assert lowered.returncode == 0, lowered.stderr
    assert guard(1, VERIFY_MIN_FREE_GIB="0").returncode == 0
    assert guard(100 * gib, VERIFY_MIN_FREE_GIB="lots").returncode == 2
    # An unreadable df answer warns and starts: the check must never block every gate.
    unreadable = guard("n/a")
    assert unreadable.returncode == 0 and "could not read free space" in unreadable.stderr, unreadable.stderr
    # Both entry points call it before any work.
    verify = (ROOT / "scripts/verify").read_text()
    assert verify.count("rust_require_free_space ") == 2, "lane and fast/iterate must both check free space"
    print("free-space guard: refuses below the threshold, names both numbers, overridable PASS")


def cold_wipe_clears_read_only_folders():
    """The CI cold wipe empties a target that holds read-only folders (#1047).

    A Zig staging copy of a read-only Nix store path once survived in a warm target, and the
    cold start's bare `rm -rf` failed on it, so the lane died before any row. This runs the
    workflow's own wipe lines (the chmod line and the `rm -rf` after it) against such a tree,
    and against a target that is a link, which must be unlinked without making the folder it
    points at writable.
    """
    lines = (ROOT / ".forgejo/workflows/gate-lane.yml").read_text().splitlines()
    wipe_at = [i for i, line in enumerate(lines) if line.strip() == 'rm -rf -- "$target"']
    assert len(wipe_at) == 1, wipe_at
    wipe = "\n".join(line.strip() for line in lines[wipe_at[0] - 1:wipe_at[0] + 1])
    assert "chmod -R u+w" in wipe, f"the cold wipe no longer makes the target writable first:\n{wipe}"

    def read_only_tree(top):
        folder = top / "auth-tools/download.TEST/lib/deep"
        folder.mkdir(parents=True)
        (folder / "file.zig").write_text("x")
        for path in (folder, folder.parent, folder.parent.parent):
            path.chmod(0o555)
        return folder

    def run(script, target):
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + script, "wipe"],
                              env=dict(os.environ, target=str(target)), capture_output=True, text=True)

    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        try:
            target = root / "target"
            read_only_tree(target)
            if os.geteuid() != 0:
                # Without the chmod line the same tree defeats `rm -rf`, so this fixture
                # would catch the old wipe. (root deletes read-only folders anyway.)
                bare = run('rm -rf -- "$target"', target)
                assert bare.returncode != 0 and target.exists(), bare.stderr
            result = run(wipe, target)
            assert result.returncode == 0, result.stderr
            assert not target.exists(), "the cold wipe left the target behind"

            outside = root / "elsewhere"
            kept = read_only_tree(outside)
            link = root / "linked-target"
            link.symlink_to(outside)
            result = run(wipe, link)
            assert result.returncode == 0, result.stderr
            assert not os.path.lexists(link), "the linked target was not removed"
            assert kept.exists() and (kept.stat().st_mode & 0o777) == 0o555, \
                "the wipe followed the target link and changed the folder behind it"
        finally:
            subprocess.run(["chmod", "-R", "u+w", scratch], check=False)
    print("CI cold wipe: clears read-only folders, never chmods through a linked target PASS")


def reaper_stops_detached_leftovers():
    """verify.d/reap-run.py stops a run's leftover even after it left the session (#798).

    The leftover stands in for Playwright's detached webServer: it carries the run's marker
    but sits in its own session, out of reach of any process-group kill. A process without
    the marker, and one with another run's marker, must survive; a second pass finds nothing.
    """
    if not Path("/proc").is_dir():
        print("gate leftover reaper: no /proc on this host, skipped")
        return
    run = f"arch-test-{os.getpid()}-{time.monotonic_ns()}"
    # sleep: the holders only need to stay alive until the reaper looks; nothing is awaited.
    hold = [sys.executable, "-c", "import time; time.sleep(600)"]
    leftover = subprocess.Popen(hold, env=dict(os.environ, INFRATERNAL_GATE_RUN=run), start_new_session=True)
    other_run = subprocess.Popen(hold, env=dict(os.environ, INFRATERNAL_GATE_RUN=run + "-other"))
    bystander_env = dict(os.environ)
    bystander_env.pop("INFRATERNAL_GATE_RUN", None)
    bystander = subprocess.Popen(hold, env=bystander_env)
    try:
        reaper = [sys.executable, str(ROOT / "scripts/verify.d/reap-run.py"), run, "30"]
        # The marker sits in the reaper's own environment too, as in the gate: it must skip itself.
        first = subprocess.run(reaper, env=dict(os.environ, INFRATERNAL_GATE_RUN=run),
                               capture_output=True, text=True, timeout=120)
        assert first.returncode == 1, first
        assert f"pid {leftover.pid}:" in first.stdout, first.stdout
        assert leftover.wait(timeout=120) is not None
        assert other_run.poll() is None and bystander.poll() is None, "the reaper stopped a process it did not own"
        second = subprocess.run(reaper, capture_output=True, text=True, timeout=120)
        assert (second.returncode, second.stdout) == (0, ""), second
        print("gate leftover reaper: detached leftover stopped, others untouched PASS")
    finally:
        for process in (leftover, other_run, bystander):
            if process.poll() is None:
                process.kill()
            process.wait()


def reaper_loads_on_old_python_and_spares_pid1():
    """verify.d/reap-run.py loads on macOS's Python 3.9 and never reaps PID 1 (#798).

    macOS ships Python 3.9, where an annotation such as `tuple[str, int] | None` raises
    when the function is defined, before the script reaches its no-/proc check, so a
    passing gate would turn red. Postponed annotations avoid that; this checks the import
    is in place, and runs the script under any `python3.9` on PATH. Separately, a gate
    running as PID 1 (a container or PID namespace) must not count itself as a leftover.
    """
    script = ROOT / "scripts/verify.d/reap-run.py"
    body = ast.parse(script.read_text()).body
    first = body[1] if isinstance(body[0], ast.Expr) else body[0]
    assert isinstance(first, ast.ImportFrom) and first.module == "__future__" \
        and [alias.name for alias in first.names] == ["annotations"], \
        "reap-run.py must start with `from __future__ import annotations` (macOS Python 3.9)"
    for python in filter(None, (sys.executable, shutil.which("python3.9"))):
        # With no arguments the script defines everything, then refuses with usage (2).
        usage = subprocess.run([python, str(script)], capture_output=True, text=True, timeout=60)
        assert usage.returncode == 2, (python, usage)
    if not Path("/proc").is_dir():
        print("gate leftover reaper: no /proc on this host, PID 1 check skipped")
        return
    reaper = runpy.run_path(str(script), run_name="reap_run")
    assert 1 in reaper["ancestors"](), "PID 1 must always count as the caller"
    unshare = shutil.which("unshare")
    namespaced = unshare and subprocess.run([unshare, "-rpf", "--mount-proc", "true"],
                                            capture_output=True, timeout=60).returncode == 0
    if namespaced:
        # bash is PID 1 in a fresh PID namespace and carries the marker, as a containerised gate would.
        run = f"arch-test-pid1-{os.getpid()}"
        inner = f'{shlex.quote(sys.executable)} {shlex.quote(str(script))} {run} 1; exit $?'
        as_pid1 = subprocess.run([unshare, "-rpf", "--mount-proc", "env", f"INFRATERNAL_GATE_RUN={run}",
                                  "bash", "-c", inner], capture_output=True, text=True, timeout=120)
        assert (as_pid1.returncode, as_pid1.stdout) == (0, ""), as_pid1
    print("gate leftover reaper: loads on Python 3.9 syntax, spares PID 1"
          + ("" if namespaced else " (no user namespaces: in-process check only)") + " PASS")


def ci_lanes_cover_gate():
    """CI's one-lane jobs together run exactly the rows of `scripts/verify fast` (#798).

    CI runs `scripts/verify lane <name>` once per lane job. A lane missing from a workflow,
    a job that is not a lane, or a row that no lane (or two lanes) runs would quietly change
    what a green push means, so each one fails here. A push to a gate ref runs every lane;
    a push to any other branch runs nothing, and gate-branch.yml runs only scripts when
    started by hand (#1046, #1173). The selection is a case-sensitive push filter because
    Forgejo folds case for expression equality and startsWith, so it is tested with
    mixed-case refs too.
    """
    lanes = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "%s\\n" "${RUST_LANES[@]}"', "verify-lanes",
         str(ROOT / "scripts/verify.d/rust.sh")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split()
    gate = (ROOT / ".forgejo/workflows/gate.yml").read_text()
    branch = (ROOT / ".forgejo/workflows/gate-branch.yml").read_text()
    lane_workflow = (ROOT / ".forgejo/workflows/gate-lane.yml").read_text()

    def branch_patterns(workflow):
        """Read the one `branches: [...]` push filter, preserving pattern case."""
        lines = [line.strip() for line in workflow.splitlines()
                 if line.strip().startswith("branches:")]
        assert len(lines) == 1, lines
        value = lines[0].split(":", 1)[1].strip()
        assert value.startswith("[") and value.endswith("]"), value
        return [item.strip().strip("'\"") for item in value[1:-1].split(",")]

    def pattern_matches(pattern, ref):
        """Match one Forgejo workflow pattern: case-sensitive, anchored, ** crosses
        slashes and a single * or ? stays inside one path segment."""
        parts = ["\\A"]
        i = 0
        while i < len(pattern):
            char = pattern[i]
            if char == "*":
                if i + 1 < len(pattern) and pattern[i + 1] == "*":
                    parts.append(".*")
                    i += 2
                    while i < len(pattern) and pattern[i] == "*":
                        i += 1
                    continue
                parts.append("[^/]*")
            elif char == "?":
                parts.append("[^/]")
            else:
                parts.append(re.escape(char))
            i += 1
        parts.append("\\Z")
        return re.match("".join(parts), ref) is not None

    def selected(patterns, ref):
        """Apply the ordered include/exclude patterns with last-match-wins semantics."""
        chosen = False
        for pattern in patterns:
            exclude = pattern.startswith("!")
            if pattern_matches(pattern[1:] if exclude else pattern, ref):
                chosen = not exclude
        return chosen

    assert selected(["train/**"], "train/a/b") and not selected(["train/*"], "train/a/b")
    def triggers(workflow):
        """The event names under the top-level `on:` mapping, in file order."""
        lines = workflow.splitlines()
        start = lines.index("on:")
        events = []
        for line in lines[start + 1:]:
            if line and not line.startswith(" "):
                break
            if re.match(r"  [a-z_]+:", line):
                events.append(line.strip().split(":", 1)[0])
        return events

    # Only gate refs run on push; the scripts-only workflow runs only when started by hand
    # (owner decision 2026-12-20, #1173), so no other branch push queues a CI job.
    assert triggers(gate) == ["push"], triggers(gate)
    assert triggers(branch) == ["workflow_dispatch"], triggers(branch)
    assert "branches:" not in branch, "gate-branch.yml has a push branch filter again"
    gate_patterns = branch_patterns(gate)
    for ref in ("dev", "main", "train/t1", "train/a/b"):
        assert selected(gate_patterns, ref), (ref, gate_patterns)
    for ref in ("jci1046", "feature/x", "Dev", "MAIN", "Train/a/b", "WIP/x", "train", "mainline",
                "wip/x", "wip/a/b"):
        assert not selected(gate_patterns, ref), (ref, gate_patterns)

    def concurrency_group(workflow):
        """Read the one concurrency `group:` expression verbatim."""
        lines = [line.strip() for line in workflow.splitlines()
                 if line.strip().startswith("group:")]
        assert len(lines) == 1, lines
        return lines[0].split(":", 1)[1].strip()

    gate_group = concurrency_group(gate)
    branch_group = concurrency_group(branch)
    assert "${{ forgejo.ref }}" in gate_group and "${{ forgejo.ref }}" in branch_group
    assert gate_group != branch_group, (gate_group, branch_group)
    assert gate_group.split("${{ forgejo.ref }}")[0] != branch_group.split("${{ forgejo.ref }}")[0]
    # Forgejo lowercases concurrency group names and cancels across workflows: a
    # hand-started run on a case-only twin of a gate ref must not land in its group.
    for ref in ("refs/heads/dev", "refs/heads/Dev", "refs/heads/MAIN", "refs/heads/Train/x"):
        gate_key = gate_group.replace("${{ forgejo.ref }}", ref).lower()
        branch_key = branch_group.replace("${{ forgejo.ref }}", ref).lower()
        assert gate_key != branch_key, (ref, gate_group, branch_group)

    def lane_inputs(workflow):
        """The lane inputs of the reusable workflow calls in this workflow."""
        return re.findall(
            r"uses:\s*\./\.forgejo/workflows/gate-lane\.yml\s*\n\s*with:\s*\n\s*lane:\s*([a-z]+)",
            workflow)

    assert sorted(lane_inputs(gate)) == sorted(lanes), (lanes, lane_inputs(gate))
    assert lane_inputs(branch) == ["scripts"], lane_inputs(branch)
    assert "name: verify ${{ inputs.lane }}" in lane_workflow, "the lane job display name changed"
    assert "scripts/verify lane \"$LANE\"" in lane_workflow, "the lane job no longer runs one lane"
    # The lanes that build or test shipped x86_64 binaries take the x86 gate label; scripts
    # takes any runner. A different host label would skip the x86-only probes.
    runs_on = [line.strip() for line in lane_workflow.splitlines()
               if line.strip().startswith("runs-on:")]
    assert runs_on == ["runs-on: ${{ inputs.lane == 'scripts' && 'gate-any' || 'x86-gate' }}"], runs_on
    ran = []
    for lane in lanes:
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; uname() { echo x86_64; }; '
             'rust_run_gate() { printf "RUN %s\\n" "$1"; }; rust_verify_lane "$2"',
             "verify-lane", str(ROOT / "scripts/verify.d/rust.sh"), lane],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        rows = [line[4:] for line in result.stdout.splitlines() if line.startswith("RUN ")]
        assert rows, (lane, result.stdout)
        ran += rows
    expected = sorted(GATE_ROWS + FINAL_ONLY_ROWS)
    assert sorted(ran) == expected, (sorted(set(ran) ^ set(expected)), sorted(ran))
    unknown = subprocess.run(
        ["bash", "-c", 'source "$1"; rust_verify_lane nonsense', "verify-lane",
         str(ROOT / "scripts/verify.d/rust.sh")], cwd=ROOT, capture_output=True, text=True,
    )
    assert unknown.returncode == 2, unknown.stdout + unknown.stderr
    print(f"CI lanes {' '.join(lanes)}: every fast row exactly once, matrix matches PASS")


def openssl_output_selection():
    """Use the current x86 build record even when the target has a newer stale archive."""
    select = runpy.run_path(str(ROOT / "scripts/test-openssl-avx512-gcm.py"))["openssl_install"]
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch).resolve()
        messages = root / "cargo.jsonl"
        x86 = root / "x86_64-unknown-linux-musl/release/build/openssl-sys"
        current = x86 / "current/out"
        stale = x86 / "stale/out"
        foreign = root / "aarch64-unknown-linux-musl/release/build/openssl-sys/current/out"
        for directory in (current, stale):
            archive = directory / "openssl-build/install/lib/libcrypto.a"
            archive.parent.mkdir(parents=True)
            archive.touch()
            timestamp = 200 if directory == stale else 100
            os.utime(archive, (timestamp, timestamp))

        def record(directory):
            """Make a Cargo record for the given target and build fingerprint."""
            return json.dumps({
                "reason": "build-script-executed",
                "package_id": "registry+https://github.com/rust-lang/crates.io-index#openssl-sys@0.9.118",
                "out_dir": str(directory),
            }) + "\n"

        messages.write_text(record(foreign) + record(current))
        assert select(messages, root) == current / "openssl-build/install"
        for records, count in ((record(foreign), 0), (record(current) + record(stale), 2)):
            messages.write_text(records)
            try:
                select(messages, root)
            except SystemExit as error:
                assert str(error).endswith(f"found {count}"), error
            else:
                raise AssertionError(f"accepted {count} x86 OpenSSL build-script outputs")
    print("current Cargo OpenSSL record selected; missing and ambiguous records rejected PASS")


def static_probes():
    """Require both linkage checks and propagate a failure from either binary."""
    openssl_output_selection()
    for host, native in (("x86_64", "x86_64"), ("aarch64", "aarch64")):
        for fail in ("", "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"):
            result = subprocess.run(
                ["bash", "-c",
                 'source "$1"; CARGO_TARGET_DIR=target; test_host=$2; fail=$3; uname() { echo "$test_host"; }; '
                 'scripts/auth-toolchain() { :; }; '
                 'scripts/static-cargo() { printf "BUILD %s\\n" "$*" >&2; echo current-build; }; '
                 'python3() { printf "PY %s\\n" "$1"; '
                 'if [[ "$1" == scripts/test-openssl-avx512-gcm.py ]]; then cat "$2"; fi; }; bun() { :; }; '
                 'rust_check_static_binary() { printf "LINK %s\\n" "$1"; [[ "$1" != "$fail" ]]; }; '
                 'prlimit() { printf "EXEC %s\\n" "$*"; }; '
                 'rust_check_cli_stub() { printf "CLI %s\\n" "$1"; }; '
                 'rust_check_cli_group() { printf "CLI %s\\n" "$1"; }; '
                 'rust_static_build_check',
                 "verify-native-runtime", str(ROOT / "scripts/verify.d/rust.sh"), host, fail],
                cwd=ROOT, capture_output=True, text=True,
            )
            assert result.returncode == bool(fail), (result.returncode, result.stdout, result.stderr)
            links = [line for line in result.stdout.splitlines() if line.startswith("LINK ")]
            assert links == ["LINK x86_64-unknown-linux-musl", "LINK aarch64-unknown-linux-musl"], result.stdout
            binary = f"target/{native}-unknown-linux-musl/release/infraternal"
            builds = [line for line in result.stderr.splitlines() if line.startswith("BUILD ")]
            assert builds == [
                "BUILD build --locked --release --package infraternal "
                "--target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl "
                "--message-format=json-render-diagnostics"
            ], result.stdout
            assert result.stdout.count(f"CLI {binary}\n") == 2, result.stdout
            assert result.stdout.count("EXEC ") == 1, result.stdout
            assert f"-- {binary} __key-memory-check" in result.stdout, result.stdout
            assert "SKIP key memory:" in result.stdout, result.stdout
            runs_x86_vector = "PY scripts/test-openssl-avx512-gcm.py\n" in result.stdout
            assert runs_x86_vector == (host == "x86_64"), result.stdout
            assert ("current-build\n" in result.stdout) == runs_x86_vector, result.stdout
            if host == "aarch64":
                assert "SKIP x86 AES-GCM runtime vector:" in result.stdout, result.stdout
        print(f"{host}: native CLI/key-memory execution; foreign runtime skips PASS")

    # Size reporting must not turn an unsuccessful build into a successful row.
    result = subprocess.run(
        ["bash", "-c",
         'source "$1"; scripts/auth-toolchain() { :; }; '
         'python3() { :; }; scripts/static-cargo() { return 37; }; '
         'rust_check_static_binary() { echo UNEXPECTED_ARTIFACT_CHECK; }; '
         'rust_static_build_check',
         "verify-build-failure", str(ROOT / "scripts/verify.d/rust.sh")],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 37, result.stdout + result.stderr
    assert "UNEXPECTED_ARTIFACT_CHECK" not in result.stdout, result.stdout
    print("static build failure: rejected before artifact reporting PASS")


def test_row_pool():
    """The `test` row runs every binary Cargo recorded, side by side, and keeps its failure reports (#509, #596, #789).

    A shell stand-in for Cargo answers `-vV`, accepts the untimed `--no-run` build, and in the
    recording pass calls the runner it was given once per fake binary under CARGO_TARGET_DIR,
    the way Cargo starts test binaries. The fake binaries print libtest-style lines.
    """
    fake_cargo = (
        '#!/bin/bash\nprintf "ARGS %s\\n" "$*"\ncase " $* " in\n'
        '  *" -vV "*) echo "host: x86_64-unknown-linux-gnu" ;;\n  *" --no-run "*) ;;\n'
        '  *) for b in "$CARGO_TARGET_DIR"/debug/*; do\n'
        '       "$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER" "$b" || exit; done ;;\nesac\n'
    )

    def with_fake_cargo(root, env):
        """Put the Cargo stand-in first on PATH: `timeout` starts programs, not shell functions."""
        tools = root / "tools"
        tools.mkdir()
        (tools / "cargo").write_text(fake_cargo)
        (tools / "cargo").chmod(0o700)
        env["PATH"] = f"{tools}:{env['PATH']}"
        env.pop("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", None)
        return env

    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        binaries = root / "target/debug"
        binaries.mkdir(parents=True)
        for name, body in (
            ("a-pass", 'echo "test a::fine ... ok"; [ "$PWD" = "$EXPECTED_CWD" ] || echo "test a::cwd ... FAILED"'),
            ("b-fail", 'echo "test b::broken ... FAILED"; exit 101'),
            ("c-pass", '[ -z "${VERIFY_TEST_RECORD_DIR:-}${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER:-}" ] '
                       '&& echo "test c::clean_env ... ok" || echo "test c::clean_env ... FAILED"'),
        ):
            (binaries / name).write_text(f"#!/bin/sh\n{body}\n")
            (binaries / name).chmod(0o700)
        env = with_fake_cargo(root, dict(os.environ, CARGO_TARGET_DIR=str(root / "target"),
                                         EXPECTED_CWD=str(ROOT), VERIFY_TEST_JOBS="2"))
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; rust_test_workspace',
             "verify-test-row", str(ROOT / "scripts/verify.d/rust.sh")],
            cwd=ROOT, capture_output=True, text=True, env=env,
        )
        assert result.returncode == 101, result.stdout + result.stderr
        assert result.stdout.count("--no-fail-fast") == 2, result.stdout
        for line in ("test a::fine ... ok", "test c::clean_env ... ok"):
            assert line in result.stdout, result.stdout
        assert "a::cwd" not in result.stdout, result.stdout
        summary = result.stdout.split("--- failing tests", 1)[-1]
        assert "test b::broken ... FAILED" in summary and "b-fail exited with 101" in summary, result.stdout
        assert "test pool: 3 binaries, 1 failed, 2 at a time" in result.stdout, result.stdout
    print("test row: every recorded binary runs in the pool, failures kept and summarised PASS")

    # The pool starts the binaries that took longest last time first, and records this run's
    # times in the target for the next one (#798). One at a time, start order is output order.
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        binaries = root / "target/debug"
        binaries.mkdir(parents=True)
        for name in ("a-quick", "b-slow", "c-new"):
            (binaries / name).write_text(f'#!/bin/sh\necho "test {name}::t ... ok"\n')
            (binaries / name).chmod(0o700)
        (root / "target/verify-test-times.json").write_text(json.dumps({"a-quick": 1.0, "b-slow": 90.0}))
        env = with_fake_cargo(root, dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), VERIFY_TEST_JOBS="1"))
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; rust_test_workspace',
             "verify-test-order", str(ROOT / "scripts/verify.d/rust.sh")],
            cwd=ROOT, capture_output=True, text=True, env=env,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        order = [line.split("::")[0].split()[-1] for line in result.stdout.splitlines() if line.startswith("test ") and "::" in line]
        assert order == ["c-new", "b-slow", "a-quick"], result.stdout
        saved = json.loads((root / "target/verify-test-times.json").read_text())
        assert set(saved) == {"a-quick", "b-slow", "c-new"}, saved
    print("test row: unknown and slowest binaries start first; times kept for the next run PASS")

    # Each binary runs in a process group of its own, but never as a session leader: a session
    # leader that opens a pty takes it as its controlling terminal and dies of its hangup (#798).
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        binaries = root / "target/debug"
        binaries.mkdir(parents=True)
        (binaries / "a-session").write_text(
            "#!/bin/sh\nexec python3 -c 'import os; leader = os.getsid(0) == os.getpid(); "
            "grouped = os.getpgid(0) == os.getpid(); "
            "print(\"test a::own_group_no_session ... \" + (\"ok\" if grouped and not leader else \"FAILED\")); "
            "raise SystemExit(0 if grouped and not leader else 101)'\n"
        )
        (binaries / "a-session").chmod(0o700)
        env = with_fake_cargo(root, dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), VERIFY_TEST_JOBS="1"))
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; rust_test_workspace',
             "verify-test-session", str(ROOT / "scripts/verify.d/rust.sh")],
            cwd=ROOT, capture_output=True, text=True, env=env,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "test a::own_group_no_session ... ok" in result.stdout, result.stdout
    print("test row: each binary leads its own process group, never a session PASS")

    # Each binary gets a bounded number of test threads, because several share the host and
    # one thread per CPU in each starved the server suite's SQLite opens (#1156). A count the
    # caller set reaches the binary unchanged.
    for caller, expected in ((None, None), ("3", "3")):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            binaries = root / "target/debug"
            binaries.mkdir(parents=True)
            (binaries / "a-threads").write_text('#!/bin/sh\necho "test a::threads=${RUST_TEST_THREADS:-unset} ... ok"\n')
            (binaries / "a-threads").chmod(0o700)
            env = with_fake_cargo(root, dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), VERIFY_TEST_JOBS="1"))
            env.pop("RUST_TEST_THREADS", None)
            if caller is not None:
                env["RUST_TEST_THREADS"] = caller
            result = subprocess.run(
                ["bash", "-c", 'source "$1"; rust_test_workspace',
                 "verify-test-threads", str(ROOT / "scripts/verify.d/rust.sh")],
                cwd=ROOT, capture_output=True, text=True, env=env,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            seen = [line for line in result.stdout.splitlines() if line.startswith("test a::threads=")]
            assert len(seen) == 1, result.stdout
            value = seen[0].split("=", 1)[1].split()[0]
            if expected is None:
                assert value.isdigit() and 1 <= int(value) <= 4, result.stdout
            else:
                assert value == expected, result.stdout
    print("test row: each binary runs at most 4 test threads unless the caller set a count PASS")

    # Several selections (the shim feature sets) build first, then run as one pool (#798).
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        binaries = root / "target/debug"
        binaries.mkdir(parents=True)
        for name, body in (("p-pass", 'echo "test p::ok ... ok"'), ("q-fail", 'echo "test q::bad ... FAILED"; exit 101')):
            (binaries / name).write_text(f"#!/bin/sh\n{body}\n")
            (binaries / name).chmod(0o700)
        env = with_fake_cargo(root, dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), VERIFY_TEST_JOBS="4"))
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; rust_test_pooled "--lib -p one" "--lib -p one --features x"',
             "verify-test-sets", str(ROOT / "scripts/verify.d/rust.sh")],
            cwd=ROOT, capture_output=True, text=True, env=env,
        )
        assert result.returncode == 101, result.stdout + result.stderr
        calls = [line for line in result.stdout.splitlines() if line.startswith("ARGS test")]
        assert calls == ["ARGS test --lib -p one --no-run", "ARGS test --lib -p one --features x --no-run",
                         "ARGS test --lib -p one", "ARGS test --lib -p one --features x"], calls
        assert "test pool: 4 binaries, 2 failed" in result.stdout, result.stdout
    print("test row: several selections build first, then share one pool PASS")

    # A binary that never ends must fail the row and be named (#596). The bound covers the
    # recording pass and the pool, never the `--no-run` build.
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        binaries = root / "target/debug"
        binaries.mkdir(parents=True)
        (binaries / "stuck").write_text(
            '#!/bin/sh\necho "test s::done has been running for over 60 seconds"\necho "test s::done ... ok"\n'
            'echo "test s::stuck has been running for over 60 seconds"\nexec sleep 600\n'
        )
        (binaries / "stuck").chmod(0o700)
        env = with_fake_cargo(root, dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), VERIFY_TEST_TIMEOUT="3"))
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; rust_test_workspace',
             "verify-test-timeout", str(ROOT / "scripts/verify.d/rust.sh")],
            cwd=ROOT, capture_output=True, text=True, env=env, timeout=120,
        )
        assert result.returncode == 124, result.stdout + result.stderr
        # Check for the section first, so a run without it shows the output it did print (#960).
        assert "Slow tests with no result:" in result.stdout, result.stdout + result.stderr
        unfinished = result.stdout.split("Slow tests with no result:", 1)[1]
        assert "s::stuck" in unfinished and "s::done" not in unfinished, result.stdout
        assert "stopped by the test row's hang bound" in result.stdout, result.stdout
    print("test row: hang bound stops the pool, stuck test named PASS")

    # `timeout` sends the pool SIGTERM twice (to the pool, then to its group). Under load the
    # second one used to land inside the first one's handler, which then blocked on its own lock
    # until the 30 s SIGKILL: exit 137, no test named (#798, gate #6249). A stream of SIGTERMs
    # until the pool exits hit that every time before the fix; now every stop must still end in
    # 124 with the stuck test's output printed.
    pool = ROOT / "scripts/verify.d/test-pool.py"
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        records = root / "records"
        records.mkdir()
        started = root / "started"
        stuck = root / "target/debug/stuck"
        stuck.parent.mkdir(parents=True)
        stuck.write_text(f'#!/bin/sh\necho "test s::stuck has been running for over 60 seconds"\n'
                         f': > "{started}"\nexec sleep 600\n')
        stuck.chmod(0o700)
        (records / "0.json").write_text(json.dumps(
            {"seq": 0, "cwd": scratch, "argv": [str(stuck)], "binary": str(stuck), "env": dict(os.environ)}))
        for attempt in range(5):
            started.unlink(missing_ok=True)
            process = subprocess.Popen([sys.executable, str(pool), "run", str(records)], stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True)
            try:
                while not started.exists():
                    assert process.poll() is None, process.communicate()[0]
                    time.sleep(0.01)
                # Generous: the fixed pool exits within milliseconds; the old one never did.
                storm_end = time.monotonic() + 30
                while process.poll() is None and time.monotonic() < storm_end:
                    process.send_signal(signal.SIGTERM)
                output = process.communicate(timeout=30)[0]
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
                subprocess.run(["pkill", "-KILL", "-f", str(stuck)], check=False)
            assert process.returncode == 124, (attempt, process.returncode, output)
            assert "s::stuck" in output and "stopped by the test row's hang bound" in output, (attempt, output)
    print("test row: repeated stop signals never deadlock the pool PASS")

    # Recording keeps a caller's own runner and never leaks the recording into the binary's
    # environment; a program outside the target (rustdoc's doc tests) runs at once.
    pool = ROOT / "scripts/verify.d/test-pool.py"
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        records = root / "records"
        records.mkdir()
        target = root / "target"
        target.mkdir()
        variable = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), VERIFY_TEST_RECORD_DIR=str(records),
                   VERIFY_TEST_RUNNER_VARIABLE=variable, VERIFY_TEST_PRIOR_RUNNER="/usr/bin/env", **{variable: str(pool)})
        subprocess.run([str(pool), str(target / "t-1"), "--flag"], cwd=root, env=env, check=True)
        [entry] = [json.loads(path.read_text()) for path in records.glob("*.json")]
        assert entry["argv"] == ["/usr/bin/env", str(target / "t-1"), "--flag"], entry["argv"]
        assert entry["env"][variable] == "/usr/bin/env", entry["env"].get(variable)
        assert "VERIFY_TEST_RECORD_DIR" not in entry["env"] and "VERIFY_TEST_PRIOR_RUNNER" not in entry["env"]
        assert entry["cwd"] == str(root), entry["cwd"]
        doc_test = root / "rustdoctest"
        doc_test.write_text("#!/bin/sh\necho doc-test-ran\n")
        doc_test.chmod(0o700)
        env.pop("VERIFY_TEST_PRIOR_RUNNER")
        ran = subprocess.run([str(pool), str(doc_test)], cwd=root, env=env, capture_output=True, text=True, check=True)
        assert ran.stdout == "doc-test-ran\n", ran.stdout
        assert len(list(records.glob("*.json"))) == 1
    print("test pool: recording keeps the caller's runner and runs doc tests at once PASS")


if __name__ == "__main__":
    main()
