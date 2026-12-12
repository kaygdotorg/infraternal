#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Checks that a release web build carries the Secrets vault module it is expected to ship (#830).

The vault module is the Secrets core compiled to WebAssembly with the `vault` feature
(`scripts/build-secrets-wasm`). The web build only copies a prebuilt one, from the folder named
by `TRACER_SECRETS_WASM_DIR` (apps/tracer/secrets-assets.ts); without that folder it quietly
builds an app with no Secrets section. That is right for local and dev builds, and wrong for a
release. So the release steps (`scripts/release/web-archive`, `scripts/release/dev_builder.py`)
ask this module twice:

- before the web build, `check-source`: the folder is named and holds both non-empty files;
- after it, `check-web DIR`: the built app has `secrets/infraternal_secrets_wasm.<10hex>.js`
  and `secrets/infraternal_secrets_wasm_bg.<10hex>.wasm`, each name's hash matches its bytes,
  and a script outside `secrets/` names both paths (the `__SECRETS_MODULE__` define), so the
  page actually loads them. That script must also carry `loaderSha256` and `wasmSha256`, the
  full SHA-256 the page checks the fetched files against, and they must be the SHA-256 of the
  files shipped beside it: otherwise every page would refuse the module it is served.
  The server sends the precompressed `.br` and `.gz` copies (apps/tracer/precompress.ts) ahead
  of the raw file whenever the browser accepts them, so each copy of these files and of the
  scripts that bake in the digests must decode to exactly the raw bytes.

Whether a release expects the module lives in `scripts/release/feature-sets`, beside the other
release feature selections: `release_secrets_wasm_features` names the crate features to build it
with, and an empty value means the release ships no Secrets section.

Command line (exit 1 with the reason on stderr when a check fails):

    secrets_module.py features          prints the expected features, empty when none
    secrets_module.py check-source      checks $TRACER_SECRETS_WASM_DIR
    secrets_module.py check-web DIR     checks a built web app folder
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zlib

FEATURE_SETS = Path(__file__).resolve().with_name("feature-sets")
#: The loader `wasm-bindgen --target web` writes, as scripts/build-secrets-wasm leaves it.
LOADER_FILE = "infraternal_secrets_wasm.js"
#: The compiled module the loader instantiates.
WASM_FILE = "infraternal_secrets_wasm_bg.wasm"
#: The two files in the built app, content-hashed by apps/tracer/fingerprint.ts (10 hex digits).
#: The define's digest field for each file in PLACED, in the same order (apps/tracer/secrets-assets.ts).
DIGEST_KEYS = ("loaderSha256", "wasmSha256")
PLACED = {
    LOADER_FILE: re.compile(r"infraternal_secrets_wasm\.([0-9a-f]{10})\.js"),
    WASM_FILE: re.compile(r"infraternal_secrets_wasm_bg\.([0-9a-f]{10})\.wasm"),
}
#: How a script bakes in each digest: the define's key, optionally quoted, a colon, and a quoted
#: 64-digit hex value. Whitespace and line breaks around the colon are allowed, so minified and
#: formatted output both match. A form this misses makes the build fail closed ("bake in no digest").
BAKED = {key: re.compile(r'\b%s["\']?\s*:\s*["\']([0-9a-f]{64})["\']' % key) for key in DIGEST_KEYS}
#: The precompressed copies apps/tracer/precompress.ts may write beside a file. The server
#: (crates/infraternal-server/src/web_assets.rs) prefers them to the raw bytes.
SIDECARS = (".br", ".gz")
#: Prints the SHA-256 of each Brotli file's decoded bytes (null when it does not decode), for
#: the JSON list of paths on stdin. Python's standard library has no Brotli; bun, which runs
#: the web build that wrote these files, has it in node:zlib.
BROTLI_DIGESTS_JS = (
    'const z=require("node:zlib"),c=require("node:crypto"),f=require("node:fs");'
    'const r=JSON.parse(f.readFileSync(0,"utf8")).map(p=>{try{return c.createHash("sha256")'
    '.update(z.brotliDecompressSync(f.readFileSync(p))).digest("hex")}catch(e){return null}});'
    'process.stdout.write(JSON.stringify(r))')


class SecretsModuleError(ValueError):
    """A release web build that would ship without (part of) its Secrets vault module."""


def expected_features(feature_sets=FEATURE_SETS):
    """The crate features the release builds the vault module with; empty when it ships none.

    The value is read by sourcing the bash file, so bash and Python share one definition. An
    explicitly empty setting turns the module off; a missing one raises SecretsModuleError, so
    a lost line can never quietly ship a release without Secrets. The variable is unset before
    sourcing, so a value exported by the caller can't stand in for a line the file lost.
    """
    result = subprocess.run(
        ["bash", "-c",
         'unset release_secrets_wasm_features; source "$1" && printf %s "${release_secrets_wasm_features?}"',
         "feature-sets",
         str(feature_sets)], capture_output=True, text=True)
    if result.returncode != 0:
        raise SecretsModuleError(f"{feature_sets} does not set release_secrets_wasm_features")
    return result.stdout


def check_source(source, features):
    """Refuses a missing or incomplete prebuilt module folder when the release expects one.

    `source` is the value of TRACER_SECRETS_WASM_DIR (None or empty when unset).
    """
    if not features:
        return
    if not source:
        raise SecretsModuleError(
            "this release expects the Secrets vault module, but TRACER_SECRETS_WASM_DIR is not set")
    for name in (LOADER_FILE, WASM_FILE):
        path = Path(source) / name
        if not path.is_file() or path.stat().st_size == 0:
            raise SecretsModuleError(f"TRACER_SECRETS_WASM_DIR has no {name} ({path})")


def brotli_digests(paths):
    """The SHA-256 of each Brotli file's decoded bytes, None for one that does not decode.

    Fails closed: a missing or failing bun raises SecretsModuleError, because a `.br` copy
    nobody verified may be the only bytes most browsers receive.
    """
    if not paths:
        return []
    try:
        result = subprocess.run(["bun", "-e", BROTLI_DIGESTS_JS], input=json.dumps([str(p) for p in paths]),
                                capture_output=True, text=True, check=True)
        digests = json.loads(result.stdout)
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        raise SecretsModuleError(f"cannot verify the Brotli copies of the Secrets vault module: {error}") from None
    if not isinstance(digests, list) or len(digests) != len(paths):
        raise SecretsModuleError("cannot verify the Brotli copies of the Secrets vault module: bun gave no answer")
    return digests


def check_sidecars(dist, files):
    """Refuses a `.gz` or `.br` copy of any of `files` that does not decode to the file's own bytes.

    The server serves these copies first (`Accept-Encoding: br`, then `gzip`), so a stale or
    damaged one would reach the browser while the raw file passed every other check.
    """
    brotli = []
    for path in files:
        full = hashlib.sha256(path.read_bytes()).hexdigest()
        copy = path.with_name(path.name + ".gz")
        if copy.exists():
            try:
                decoded = hashlib.sha256(gzip.decompress(copy.read_bytes())).hexdigest()
            except (OSError, EOFError, zlib.error):
                decoded = None
            if decoded != full:
                raise SecretsModuleError(f"{copy.relative_to(dist)} does not decode to {path.relative_to(dist)}")
        copy = path.with_name(path.name + ".br")
        if copy.exists():
            brotli.append((copy, path, full))
    for (copy, path, full), decoded in zip(brotli, brotli_digests([copy for copy, _, _ in brotli])):
        if decoded != full:
            raise SecretsModuleError(f"{copy.relative_to(dist)} does not decode to {path.relative_to(dist)}")


def check_web(dist, features):
    """Refuses a built web app that lacks the module the release expects.

    Returns the two placed paths relative to `dist` (loader first), or [] when none is expected.
    """
    if not features:
        return []
    dist = Path(dist)
    folder = dist / "secrets"
    present = sorted(p.name for p in folder.iterdir() if p.is_file()) if folder.is_dir() else []
    if not present:
        raise SecretsModuleError(f"the web build has no Secrets vault module ({folder} is missing or empty)")
    placed, shipped = [], {}
    for (name, pattern), key in zip(PLACED.items(), DIGEST_KEYS):
        matches = [entry for entry in present if pattern.fullmatch(entry)]
        if len(matches) != 1:
            raise SecretsModuleError(
                f"the web build has {len(matches)} content-hashed copies of {name} in secrets/, not one")
        full = hashlib.sha256((folder / matches[0]).read_bytes()).hexdigest()
        if pattern.fullmatch(matches[0]).group(1) != full[:10]:
            raise SecretsModuleError(f"secrets/{matches[0]} does not carry its content hash ({full[:10]})")
        placed.append("secrets/" + matches[0])
        shipped[key] = full
    # The page learns the paths and the full SHA-256 of both files from the `__SECRETS_MODULE__`
    # define inlined into its scripts, and runs the module only when the fetched bytes match
    # those digests (#830 S4). Files it never names would ship as dead weight; digests that name
    # other bytes would make every page refuse the module it is served.
    # Other scripts may list the paths without digests (the offline worker's precache list
    # does), so: every digest any script bakes in must be the shipped file's, and at least one
    # script that names both paths must bake in both.
    named, baking = False, []
    for script in sorted(dist.rglob("*.js")):
        if folder in script.parents:
            continue
        text = script.read_text(errors="replace")
        baked = {key: set(BAKED[key].findall(text)) for key in shipped}
        for key, full in shipped.items():
            if baked[key] - {full}:
                raise SecretsModuleError(
                    f"{script.relative_to(dist)} bakes in {key} {', '.join(sorted(baked[key]))}, but the shipped "
                    f"file's SHA-256 is {full}")
        if any(baked.values()):
            baking.append(script)
        if all(path in text for path in placed):
            named = named or "paths"
            if all(baked.values()):
                named = "digests"
    if named == "digests":
        check_sidecars(dist, [dist / path for path in placed] + baking)
        return placed
    if named:
        raise SecretsModuleError("the scripts that name the Secrets vault module bake in no loaderSha256/wasmSha256 digest")
    raise SecretsModuleError("no script of the web build names the Secrets vault module it carries")


def main(argv):
    """Runs one command line check; see the module doc."""
    try:
        features = expected_features()
        if argv == ["features"]:
            print(features)
        elif argv == ["check-source"]:
            check_source(os.environ.get("TRACER_SECRETS_WASM_DIR"), features)
        elif len(argv) == 2 and argv[0] == "check-web":
            for path in check_web(argv[1], features):
                print(f"Secrets vault module: {path}")
        else:
            print("usage: secrets_module.py features | check-source | check-web DIR", file=sys.stderr)
            return 2
    except SecretsModuleError as error:
        print(f"release refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
