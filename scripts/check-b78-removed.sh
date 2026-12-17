#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Proves that the B7/B8 deletion (#1140, #1141) left nothing of the removed flows behind: the SSH
# add-host installer, the root upgrade and its privilege relay, and the commands that served only
# them.
#
#   scripts/check-b78-removed.sh [-C <repo>] [--descriptors <file>]...
#
# It runs four checks and prints one line for each finding:
#   - data:        every pattern in check-b78-removed.patterns compiles under `git grep -E`, the
#                  patterns cover every symbol this script requires, and the allowlist has no
#                  duplicate record;
#   - paths:       no tracked file under the checked folders has a removed name in its path;
#   - contents:    the matches of the patterns in tracked files equal the allowlist exactly. A
#                  match that is not listed fails, and so does a listed record that no longer
#                  matches, so the list never goes stale;
#   - descriptors: each `--descriptors` file (an action listing written by a real build) matches
#                  no pattern at all. Generated listings have no allowlist.
# A `git grep` error (a bad pattern, exit 2 or more) fails the run instead of passing as "no match".
#
# The allowlist holds one record per line: `path<TAB>reason<TAB>line text`. The line text comes
# last because it may contain tabs. Line numbers are not part of a record, so an edit above an
# allowed line does not fail the check; the text itself must not change.
#
# Exit 0 when every check passes, 1 when any finding is printed, 2 on a usage error.
set -euo pipefail
exec python3 -I -B - "$@" <<'PY'
import collections
import pathlib
import re
import subprocess
import sys

# The folders the deletion touched. DECISIONS.md and research/ keep their history and are outside
# this list on purpose.
CHECKED = ["crates", "apps", "packages", "scripts", "fuzz", "contracts", "docs", "examples"]
# The checker, its data and its tests spell every removed name, so they are left out by name.
OWN = [
    "scripts/check-b78-removed.sh",
    "scripts/check-b78-removed.patterns",
    "scripts/check-b78-removed.allow",
    "scripts/check-b78-removed_test.py",
]
# Symbols the review asked for by name (plan r3 §5.1). Each must be matched by some pattern, so a
# pattern cannot be dropped quietly from the data file.
REQUIRED = [
    "HostUpgrading", "PromotionApproval", "Installation::Bootstrap", "block_terminal_opens",
    "bootstrap_person", "unavailable during host provisioning", "move-to-system", "move_to_system",
    "nixos-module", "prepare-join-key", "__privilege-relay", "__privilege-channel",
    "--promotion-retire", "--promotion-abandon", "privilege_relay", "relay_session",
    "bootstrap_remote", "host_promotion", '"ssh.start"', '"ssh.start-fresh"', '"ssh.batch"',
    '"ssh.retry"', '"ssh.confirm-host-key"', '"ssh.confirmed"', '"ssh.replay"', '"ssh.events"',
    '"ssh.setup-watch"', '"ssh.setup-event"', '"ssh.setup-retry"', '"ssh.progress"', '"ssh.event"',
    '"ssh.setup"',
]


def usage(message):
    print(f"check-b78-removed: {message}", file=sys.stderr)
    sys.exit(2)


args = sys.argv[1:]
repo = None
descriptors = []
while args:
    flag = args.pop(0)
    if flag == "-C" and args:
        repo = args.pop(0)
    elif flag == "--descriptors" and args:
        descriptors.append(pathlib.Path(args.pop(0)))
    else:
        usage(f"unknown argument {flag!r}")


def git(*argv):
    """Runs git in the checked repository and returns (exit code, stdout, stderr)."""
    base = ["git", "-c", "core.quotePath=false"] + (["-C", repo] if repo else [])
    done = subprocess.run(base + list(argv), capture_output=True, text=True)
    return done.returncode, done.stdout, done.stderr


code, top, err = git("rev-parse", "--show-toplevel")
if code != 0:
    usage(f"not a git repository: {err.strip()}")
root = pathlib.Path(top.strip())
patterns_file = root / "scripts/check-b78-removed.patterns"
allow_file = root / "scripts/check-b78-removed.allow"
findings = []

patterns = [
    line for line in patterns_file.read_text().splitlines() if line and not line.startswith("#")
]
if not patterns:
    findings.append("data: the patterns file has no pattern")
for pattern in patterns:
    # A pattern that git cannot compile exits 128; no match in an empty pathspec exits 1.
    code, _, err = git("grep", "-qE", "-e", pattern, "--", ":(glob)no-such-dir-b78/**")
    if code != 1:
        findings.append(f"data: pattern does not compile ({code}): {pattern} {err.strip()}")
compiled = []
for pattern in patterns:
    try:
        compiled.append(re.compile(pattern))
    except re.error as error:
        findings.append(f"data: pattern is not portable ({error}): {pattern}")
for symbol in REQUIRED:
    if not any(c.search(symbol) for c in compiled):
        findings.append(f"data: no pattern matches the required symbol {symbol}")

allowed = collections.Counter()
for number, line in enumerate(allow_file.read_text().splitlines(), 1):
    if not line or line.startswith("#"):
        continue
    parts = line.split("\t", 2)
    if len(parts) != 3 or not parts[1].strip():
        findings.append(f"data: allowlist line {number} is not path<TAB>reason<TAB>text")
        continue
    record = (parts[0], parts[2])
    if allowed[record]:
        findings.append(f"data: allowlist record is listed twice: {parts[0]}: {parts[2]}")
    allowed[record] += 1

excludes = [f":(exclude){path}" for path in OWN] + [":(exclude)DECISIONS.md"]
code, listed, err = git("ls-files", "-z", "--", *CHECKED)
if code != 0:
    findings.append(f"paths: git ls-files failed ({code}): {err.strip()}")
for path in filter(None, listed.split("\0")):
    if path in OWN:
        continue
    if any(c.search(path) for c in compiled):
        findings.append(f"paths: removed name in a tracked path: {path}")

code, out, err = git(
    "grep", "-nIE", "--no-color", "-z", "-f", str(patterns_file), "--", *CHECKED, *excludes
)
if code > 1:
    findings.append(f"contents: git grep failed ({code}): {err.strip()}")
found = collections.Counter()
# With -z every match is `path\0line\0text\n`, so a colon in a path or text cannot split it.
for match in filter(None, out.split("\n")):
    path, _, text = match.split("\0", 2)
    found[(path, text)] += 1
for (path, text), count in sorted((found - allowed).items()):
    findings.append(f"contents: not in the allowlist ({count}x): {path}: {text.strip()}")
for (path, text), count in sorted((allowed - found).items()):
    findings.append(f"contents: allowlist record no longer matches: {path}: {text.strip()}")

for descriptor in descriptors:
    try:
        lines = descriptor.read_text().splitlines()
    except OSError as error:
        findings.append(f"descriptors: cannot read {descriptor}: {error}")
        continue
    if not lines:
        findings.append(f"descriptors: {descriptor} is empty, so it proves nothing")
    for number, line in enumerate(lines, 1):
        if any(c.search(line) for c in compiled):
            findings.append(f"descriptors: {descriptor}:{number}: {line.strip()}")

for finding in findings:
    print(finding)
matched = sum(found.values())
print(
    f"check-b78-removed: {len(patterns)} patterns, {matched} content matches, "
    f"{len(descriptors)} descriptor files, {len(findings)} findings"
)
sys.exit(1 if findings else 0)
PY
