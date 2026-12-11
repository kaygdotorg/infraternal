#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Source-path remaps that make git dependencies look the same in every build of a browser module (#830).

A WebAssembly module keeps the source path of every panic location it can report. Registry
crates already read `/cargo/registry/src/index.crates.io-…/<name>-<version>/…` everywhere:
.cargo/rustc.sh maps CARGO_HOME to /cargo, and nix/package.nix maps its vendor tree to that
same root. Git dependencies did not: Cargo checks them out under
`$CARGO_HOME/git/checkouts/<repo>-<url hash>/<short rev>/`, while the Nix vendor tree holds them
as plain `<name>-<version>/`. So the Secrets vault module built by the release script and the
one built by Nix differed by those strings alone (keepass, 42 strings, 359 bytes, measured
2026-12-10 on aarch64), and a digest of one would refuse the other.

This prints one `from=to` line per git package, mapping its checkout to the vendored name.
scripts/build-secrets-wasm passes the lines to .cargo/rustc.sh as
INFRATERNAL_LATE_PATH_REMAPS, which applies them after its own remaps: rustc uses the last
matching remap, and the wrapper's CARGO_HOME mapping would otherwise win. The target names
come from `cargo metadata`, not from Cargo's internal checkout hash, so they do not change
with the Cargo version.

The order matters for the same reason: a git workspace can hold one package at the checkout's
root and another in a folder below it, and both prefixes match the nested package's files. The
lines are sorted shortest source first, so the longer, more specific remap comes later and wins.
Two packages that would share one vendored name are refused instead of silently merging.

    cargo metadata --locked --format-version 1 | scripts/release/git_source_remaps.py
"""
import json
from pathlib import Path
import sys

#: The registry root nix/package.nix remaps its vendor tree to for the browser modules.
VENDORED_ROOT = "/cargo/registry/src/index.crates.io-1949cf8c6b5b557f"


def remaps(metadata):
    """Returns the `checkout dir=vendored dir` remaps for every git package in `metadata`.

    The list is ordered shortest source first, so a nested package's remap follows (and beats)
    the remap of a package whose folder contains it. Raises ValueError for a path that holds "="
    or a newline, which rustc's flag syntax cannot carry, and for two packages that map to the
    same vendored folder.
    """
    pairs, targets = [], {}
    for package in metadata["packages"]:
        if not (package.get("source") or "").startswith("git+"):
            continue
        source = str(Path(package["manifest_path"]).parent)
        target = f"{VENDORED_ROOT}/{package['name']}-{package['version']}"
        if "=" in source or "=" in target or "\n" in source:
            raise ValueError(f"cannot remap a path holding '=' or a newline: {source}")
        if target in targets and targets[target] != source:
            raise ValueError(f"{targets[target]} and {source} would both map to {target}")
        targets[target] = source
        pairs.append((source, target))
    return [f"{source}={target}" for source, target in sorted(set(pairs), key=lambda pair: (len(pair[0]), pair))]


if __name__ == "__main__":
    print("\n".join(remaps(json.load(sys.stdin))))
