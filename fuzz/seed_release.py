#!/usr/bin/env python3
"""Seeds the release verifier's fuzz corpus without any signing secret [224].

Since #823 (D434) a release list is signed with one raw composite ML-DSA-65 + Ed25519
signature of exactly 3,373 bytes. The seed is a SHA256SUMS line followed by a signature of
that length (all zero, so it never verifies), plus truncations that walk the length check.
"""
from pathlib import Path
import struct

root = Path(__file__).resolve().parents[1]
corpus = root / "fuzz/corpus/release_verify"
corpus.mkdir(parents=True, exist_ok=True)
manifest = b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  payload\n"
# The composite signature size: ML-DSA-65 (3,309 bytes) then Ed25519 (64 bytes).
signature = bytes(3373)
seed = struct.pack(">H", len(manifest)) + manifest + signature
(corpus / "composite-size-envelope").write_bytes(seed)
for length in (0, 1, 2, 3, len(seed) - 1):
    (corpus / f"truncated-{length}").write_bytes(seed[:length])
