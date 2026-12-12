#!/usr/bin/env python3
"""Writes the U5 contract golden vectors (contracts/u5-roles.md, #801).

This is a second, independent implementation of the byte layouts, written
from the contract text and not from the Rust or TS code. The Rust tests
(crates/infraternal-roster/tests/u5_contract.rs) and the TS mirror test
(packages/protocol/src/u5-roles.test.ts) must produce exactly these bytes.

Output: vectors.txt beside this file, one `name hex` pair per line, sorted.
Signatures are randomized (hedged ML-DSA) and are not vectors; the Rust
tests sign and verify each statement kind instead.

Run: python3 -I contracts/vectors/u5/generate.py
"""

import hashlib
import pathlib
import struct

ROLE_TAG_DOMAIN = b"infraternal role tag v1"
ROLES = ["backup", "credential-proxy", "logs", "publish", "relay", "secrets", "ui"]

DEPLOYMENT = bytes([0x11]) * 32
HOST = bytes([0x22]) * 16
GENERATION = bytes([0x33]) * 64
ISSUED_AT = 1_765_400_000
KEY = bytes(i % 251 for i in range(1984))
WIREGUARD = bytes([0x55]) * 32
PLAIN_TAG = bytes([0x44]) * 16


def role_tag(name: str) -> bytes:
    return hashlib.sha512(ROLE_TAG_DOMAIN + b"\x00" + name.encode()).digest()[:16]


def u16(value: int) -> bytes:
    return struct.pack(">H", value)


def u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def option(value) -> bytes:
    return b"\x00" if value is None else b"\x01" + value


def tags(values) -> bytes:
    return u16(len(values)) + b"".join(sorted(values))


def head(marker: bytes) -> bytes:
    return marker + DEPLOYMENT + HOST + GENERATION + u64(ISSUED_AT)


def digest_of(domain: bytes, parts) -> bytes:
    """Digest::of: SHA-512 over a one-byte domain length, the domain, the parts."""
    return hashlib.sha512(bytes([len(domain)]) + domain + b"".join(parts)).digest()


def main() -> None:
    out = {}
    for name in ROLES:
        out[f"role_tag.{name}"] = role_tag(name)
    out["key"] = KEY
    out["key_sha256"] = hashlib.sha256(KEY).digest()

    reasons = {"relay": 5, "ui": 3}
    lines = sorted((role_tag(name), reasons.get(name, 0)) for name in ROLES)
    out["statement.capability"] = head(b"IHC1") + u16(len(lines)) + b"".join(
        tag + u16(code) for tag, code in lines
    )
    out["statement.status_applied"] = head(b"IHS1") + role_tag("secrets") + b"\x01" + u16(0)
    out["statement.status_refused"] = head(b"IHS1") + role_tag("relay") + b"\x02" + u16(5)
    out["statement.status_released"] = head(b"IHS1") + role_tag("backup") + b"\x03" + u16(0)

    vault = bytes.fromhex("00112233445566778899aabbccddeeff")
    out["statement.save_receipt"] = (
        head(b"ISR1")
        + vault
        + u64(6)
        + u64(7)
        + hashlib.sha256(b"write message").digest()
        + hashlib.sha256(KEY).digest()
        + hashlib.sha256(b"ciphertext").digest()
    )

    set_tags = HOST + tags([role_tag("secrets"), PLAIN_TAG]) + option(hashlib.sha256(b"report").digest())
    out["op.set_host_tags"] = set_tags
    out["op.set_host_tags_plain"] = HOST + tags([PLAIN_TAG]) + option(None)

    rotation = HOST + KEY + option(WIREGUARD) + u64(ISSUED_AT)
    out["op.rotate_host_key"] = rotation
    out["op.rotate_host_key.possession"] = digest_of(
        b"infraternal roster host rotation v1", [DEPLOYMENT, rotation]
    )

    path = pathlib.Path(__file__).with_name("vectors.txt")
    text = "".join(f"{name} {value.hex()}\n" for name, value in sorted(out.items()))
    path.write_text(text)


if __name__ == "__main__":
    main()
