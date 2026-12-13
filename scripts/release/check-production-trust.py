#!/usr/bin/env python3
"""Reject per-run staging authority and test-only switches in every production static image.

Staging trust and the test trust anchor come from #188 D1. The stand-in browser
switch (`test-only-fd-browser-peers`, #893) lets a debug build serve browser peers
on an embedded link; its build refuses to compile when optimized, and this check
refuses its marker in shipped bytes as well. The test genesis helpers
(`test-only-roster-genesis`, #801 U5) sign rosters with throwaway keys for proofs;
they are refused the same way.
"""
import mmap
from pathlib import Path
import sys


def check(binary):
    with Path(binary).open("rb") as stream:
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
            if image.find(b"infraternal-staging-trust-v1") >= 0:
                raise ValueError("production binary contains staging-trust authority")
            if image.find(b"INFRATERNAL_TEST_TRUST_ANCHOR") >= 0:
                raise ValueError("production binary contains the test trust anchor switch")
            if image.find(b"infraternal-test-only-fd-browser-peers-v1") >= 0:
                raise ValueError("production binary contains the test-only browser peer switch")
            if image.find(b"infraternal-test-only-roster-genesis-v1") >= 0:
                raise ValueError("production binary contains a test-only roster genesis helper")


if __name__ == "__main__":
    try:
        check(sys.argv[1])
    except (OSError, ValueError, IndexError):
        print("production trust: FAIL (missing image, staging authority or a test-only switch or helper)", file=sys.stderr)
        raise SystemExit(1) from None
    print("production trust: PASS (staging-trust authority, test trust anchor, test-only browser peer switch and roster genesis helpers absent)")
