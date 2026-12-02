#!/usr/bin/env python3
"""Check static gate dispatch and native runtime probes on both build hosts (#296)."""

from pathlib import Path
import os
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def cargo_target_dispatch():
    """Cargo receives the CLI path. Only the native runner receives the legacy variable."""
    cargo = ROOT / "scripts/verify.d/bin/cargo"
    with tempfile.TemporaryDirectory() as scratch:
        target = str(Path(scratch) / "path with spaces")
        env = dict(os.environ, VERIFY_CARGO_BIN="/bin/bash", VERIFY_TARGET_DIR=target,
                   VERIFY_CARGO_HOST="x86_64-unknown-linux-gnu", CARGO_TARGET_DIR=target)
        result = subprocess.run(
            [str(cargo), "test", "--locked", "--", "--exact"],
            env={**env, "VERIFY_CARGO_BIN": "/bin/echo"}, capture_output=True, text=True, check=True,
        )
        assert f"test --target-dir {target} " in result.stdout, result.stdout
        assert f'"CARGO_TARGET_DIR={target}"' in result.stdout, result.stdout
        assert result.stdout.rstrip().endswith("--locked -- --exact"), result.stdout
        # A replacement executable records the environment passed to real Cargo.
        recorder = Path(scratch) / "recorder"
        recorder.write_text('#!/bin/sh\n[ "${CARGO_TARGET_DIR+x}" != x ] && printf "%s\\n" "$INFRATERNAL_BUILD_TARGET_DIR"\n')
        recorder.chmod(0o700)
        result = subprocess.run(
            [str(cargo), "--config", "build.jobs=1", "build", "--target-dir", target],
            env={**env, "VERIFY_CARGO_BIN": str(recorder)}, capture_output=True, text=True, check=True,
        )
        assert result.stdout.strip() == target, result.stdout
    print("Cargo target path and compiler environment PASS")


def main():
    """Exercise dispatch without compiling or executing foreign artifacts."""
    cargo_target_dispatch()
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
            runs_static = "RUN static builds\n" in result.stdout
            assert runs_static == (mode == "final"), result.stdout
            assert "RUN test\n" in result.stdout, result.stdout
            # Cheap enough for iterate; the release feature sets must never go unchecked (#530).
            assert "RUN release feature sets\n" in result.stdout, result.stdout
            assert "RUN Windows compile\n" in result.stdout, result.stdout
            print(f"{host} {mode}: native tests run; static dispatch PASS")

    # Exercise runtime selection without executing a foreign image. The real
    # key-memory dispatcher must call prlimit only for the host's shipping target.
    for host, native in (("x86_64", "x86_64"), ("aarch64", "aarch64")):
        result = subprocess.run(
            ["bash", "-c",
             'source "$1"; CARGO_TARGET_DIR=target; test_host=$2; uname() { echo "$test_host"; }; '
             'scripts/auth-toolchain() { :; }; scripts/static-cargo() { printf "BUILD %s\\n" "$*"; }; '
             'python3() { printf "PY %s\\n" "$*"; }; bun() { :; }; '
             'rust_check_static_binary() { :; }; '
             'prlimit() { printf "EXEC %s\\n" "$*"; }; '
             'rust_check_cli_stub() { printf "CLI %s\\n" "$1"; }; '
             'rust_check_cli_group() { printf "CLI %s\\n" "$1"; }; '
             'rust_static_build_check',
             "verify-native-runtime", str(ROOT / "scripts/verify.d/rust.sh"), host],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        binary = f"target/{native}-unknown-linux-musl/release/infraternal"
        builds = [line for line in result.stdout.splitlines() if line.startswith("BUILD ")]
        assert builds == [
            "BUILD build --locked --release --package infraternal "
            "--target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl"
        ], result.stdout
        assert result.stdout.count(f"CLI {binary}\n") == 2, result.stdout
        assert result.stdout.count("EXEC ") == 1, result.stdout
        assert f"-- {binary} __key-memory-check" in result.stdout, result.stdout
        assert "SKIP key memory:" in result.stdout, result.stdout
        runs_x86_vector = "PY scripts/test-openssl-avx512-gcm.py\n" in result.stdout
        assert runs_x86_vector == (host == "x86_64"), result.stdout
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

    # The `test` row must not stop at the first failing test binary (#509): it has to pass
    # --no-fail-fast, keep cargo's exit code, and list the failing tests at the end.
    result = subprocess.run(
        ["bash", "-c",
         'source "$1"; timeout() { shift 2; "$@"; }; cargo() { printf "ARGS %s\\n" "$*"; '
         '[[ " $* " != *" --no-run "* ]] || return 0; '
         'printf "test a::b ... FAILED\\nerror: test failed, to rerun pass `-p x`\\n"; return 101; }; '
         'rust_test_workspace',
         "verify-test-row", str(ROOT / "scripts/verify.d/rust.sh")],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert "--no-fail-fast" in result.stdout, result.stdout
    assert result.returncode == 101, result.stdout + result.stderr
    summary = result.stdout.split("--- failing tests", 1)[-1]
    assert "test a::b ... FAILED" in summary, result.stdout
    print("test row: --no-fail-fast, exit code kept, failures summarised PASS")

    # A test run that never ends must fail the row and name what was still running (#596).
    # The build stays outside the bound; only the run is given to `timeout`.
    result = subprocess.run(
        ["bash", "-c",
         'source "$1"; cargo() { printf "ARGS %s\\n" "$*"; }; '
         'timeout() { printf "BOUND %s\\n" "$*"; '
         'printf "test s::done has been running for over 60 seconds\\ntest s::done ... ok\\n'
         'test s::stuck has been running for over 60 seconds\\n"; return 124; }; '
         'VERIFY_TEST_TIMEOUT=7 rust_test_workspace',
         "verify-test-timeout", str(ROOT / "scripts/verify.d/rust.sh")],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 124, result.stdout + result.stderr
    build, run = result.stdout.split("BOUND ", 1)
    assert "--no-run" in build, result.stdout
    assert run.startswith("--kill-after=30 7 cargo test --workspace"), result.stdout
    unfinished = result.stdout.split("Slow tests with no result:", 1)[1]
    assert "s::stuck" in unfinished and "s::done" not in unfinished, result.stdout
    print("test row: hang bound on the run only, stuck test named PASS")


if __name__ == "__main__":
    main()
