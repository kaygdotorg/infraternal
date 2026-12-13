#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Seed the `anchor_record_decode` fuzz corpus from the first-anchor vectors (#897 FA2).

Writes every byte vector in `contracts/vectors/first-anchor/vectors.txt` (the anchor
record, both IXP1 positives, every refused record and payload, the answer, the link and
each refused link) and the sealed vectors from `sealed.txt`, one file each, into the
corpus folder given as the only argument. Standard library only.
"""

import hashlib
import sys
from pathlib import Path

VECTORS = Path(__file__).resolve().parent.parent / "contracts/vectors/first-anchor"


def seeds() -> list[bytes]:
    """Every seed, in file order, without duplicates."""
    text = (VECTORS / "vectors.txt").read_text()
    sealed = (VECTORS / "sealed.txt").read_text()
    out: list[bytes] = []
    record = tag = b""
    for line in text.splitlines() + sealed.splitlines():
        if line.startswith("#") or line.startswith("["):
            continue
        if line.startswith(("link=", "refuse=https", "refuse=http")):
            out.append(line.split("=", 1)[1].encode())
            continue
        key, _, value = line.partition("=")
        if key in ("anchor_record", "ixp1", "sealed", "sealed_other_request"):
            out.append(bytes.fromhex(value))
        if key == "anchor_record":
            record = bytes.fromhex(value)
        if key == "tag_browser":
            tag = bytes.fromhex(value)
        if " bytes=" in line:
            out.append(bytes.fromhex(line.rsplit(" bytes=", 1)[1]))
    out.append(record + tag)
    unique: list[bytes] = []
    for seed in out:
        if seed not in unique:
            unique.append(seed)
    return unique


def main() -> int:
    """Write the seeds into the corpus folder named on the command line."""
    if len(sys.argv) != 2:
        print("usage: seed_first_anchor.py <corpus-dir>", file=sys.stderr)
        return 2
    corpus = Path(sys.argv[1])
    corpus.mkdir(parents=True, exist_ok=True)
    found = seeds()
    for seed in found:
        (corpus / hashlib.sha256(seed).hexdigest()[:16]).write_bytes(seed)
    print(f"{len(found)} first-anchor seeds in {corpus}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
