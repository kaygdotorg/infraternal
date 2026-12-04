#!/usr/bin/env python3
"""Check static gate dispatch and native runtime probes on both build hosts (#296)."""

from pathlib import Path
import json
import os
import runpy
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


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


def main():
    """Exercise dispatch without compiling or executing foreign artifacts."""
    verify_resolves_cargo()
    cargo_target_dispatch()
    cargo_preserves_runner()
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
    static_probes()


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
