#!/usr/bin/env python3
"""Run a known AES-GCM vector against the patched static x86_64 crypto archive [D264]."""

import json
import os
from pathlib import Path
import subprocess
import sys


TARGET = "x86_64-unknown-linux-musl"
ZIG_TARGET = "x86_64-linux-musl"
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/test-openssl-avx512-gcm.c"


def openssl_install(messages: Path, target_root: Path) -> Path:
    """Select the single x86-64 OpenSSL build-script output reported by Cargo."""
    target_release = target_root / TARGET / "release"
    outputs = []
    with messages.open() as records:
        for record in map(json.loads, records):
            if record["reason"] != "build-script-executed":
                continue
            package = record["package_id"].rpartition("#")[2].partition("@")[0]
            if package != "openssl-sys":
                continue
            out_dir = Path(record["out_dir"]).resolve()
            if out_dir.is_relative_to(target_release):
                outputs.append(out_dir)
    if len(outputs) != 1:
        raise SystemExit(f"expected one {TARGET} openssl-sys build-script output, found {len(outputs)}")
    return outputs[0] / "openssl-build/install"


def main(messages: Path) -> int:
    """Compile and run the AES-GCM known-vector check using the shipping archive."""
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    install = openssl_install(messages, target_root)
    archive = install / "lib/libcrypto.a"
    include = install / "include"
    if not archive.is_file() or not include.is_dir():
        raise SystemExit(f"static OpenSSL archive or headers are missing under {install}")
    zig = target_root / "auth-tools/zig/zig"
    executable = target_root / "infraternal-openssl-avx512-gcm-test"
    environment = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(target_root / "auth-tools/cache"))
    command = [
        str(zig),
        "cc",
        "-target",
        ZIG_TARGET,
        "-static",
        "-I",
        str(include),
        str(SOURCE),
        str(archive),
        "-pthread",
        "-ldl",
        "-o",
        str(executable),
    ]
    subprocess.run(command, cwd=ROOT, env=environment, check=True)
    subprocess.run([str(executable)], check=True)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} CARGO_MESSAGES")
    sys.exit(main(Path(sys.argv[1])))
