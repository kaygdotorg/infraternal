#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Checks the write-proof signature vector (#830, D434) without cargo.

Run it with `python3 contracts/vectors/secrets/test_signature_vector.py`.
`write-proof-v2-signature.json` was written by the Rust test
`write_the_signature_vector`. This script checks it a second time, with the
repo's stdlib composite reference (`contracts/vectors/signed-open/composite_ref.py`,
which first checks itself against the LAMPS vectors), so that a change to the
Rust code and a change to the file cannot hide each other. It:
- derives the 64 seed bytes from `vault_key_hex` with HKDF-SHA256 (empty salt,
  `key_info` of the chain vector) and requires the composite public key to
  equal the file's key byte for byte, along with its short form (the SHA-256 of
  the raw key);
- verifies the write proof and the delete proof under full composite rules
  (both the ML-DSA-65 and the Ed25519 half), and requires each one to be refused
  under the other context and after a one-byte flip in either half;
- requires each Ed25519 half to equal a fresh deterministic signature. The
  ML-DSA half is hedged with fresh randomness at signing time, so it can only be
  verified, never compared.

`scripts/verify` runs it in the scripts lane. It takes under a second.
"""

import base64
import hashlib
import hmac
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]

# Offsets of the two flips: the first byte of the ML-DSA-65 half, and the first byte of the
# Ed25519 half (R), which follows the 3,309-byte ML-DSA-65 signature.
FLIPS = (0, 3309)
PROOF_BYTES = 3373


def b64(text):
    """Decodes unpadded base64url, the encoding every key and proof in the vectors uses."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hkdf_sha256(ikm, info, length):
    """HKDF-SHA256 with an empty salt (RFC 5869), as the write key's seeds are derived."""
    prk = hmac.new(b"\0" * 32, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def load_reference():
    """Loads the stdlib composite reference from the signed-open vectors."""
    path = ROOT / "contracts" / "vectors" / "signed-open" / "composite_ref.py"
    spec = importlib.util.spec_from_file_location("composite_ref", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    """Runs every check and exits non-zero with the first one that fails."""
    ref = load_reference()
    ref.self_test(str(ROOT))
    vector = json.loads((HERE / "write-proof-v2-signature.json").read_text())
    chain = json.loads((HERE / "write-proof-v2-chain.json").read_text())

    assert vector["vault_id"] == chain["vault_id"], "the two vectors name different vaults"
    info = chain["key_info"].encode()
    assert info.endswith(vector["vault_id"].encode()), "key_info does not end with the vault id"
    key = ref.CompositeKey(hkdf_sha256(bytes.fromhex(vector["vault_key_hex"]), info, 64))
    public = b64(vector["write_key_b64"])
    assert key.public == public, "the derived write key differs from the vector's"
    assert hashlib.sha256(public).hexdigest() == vector["write_key_sha256"], "the short form differs"

    contexts = (chain["write_context"].encode(), chain["delete_context"].encode())
    for name, context, message_hex in (
        ("proof_b64", contexts[0], chain["message_hex"]),
        ("delete_proof_b64", contexts[1], chain["delete_message_hex"]),
    ):
        proof = b64(vector[name])
        message = bytes.fromhex(message_hex)
        assert len(proof) == PROOF_BYTES, f"{name} is {len(proof)} bytes"
        assert ref.composite_verify(public, context, message, proof), f"{name} does not verify"
        other = contexts[1] if context == contexts[0] else contexts[0]
        assert not ref.composite_verify(public, other, message, proof), f"{name} verifies under the other context"
        for at in FLIPS:
            flipped = bytearray(proof)
            flipped[at] ^= 1
            assert not ref.composite_verify(public, context, message, bytes(flipped)), f"{name} survives a flip at {at}"
        fresh = ref.ed_sign(key._ed, key.ed_public, ref.representative(context, message))
        assert fresh == proof[-64:], f"{name}'s Ed25519 half differs from a fresh signature"

    print("write-proof signature vector: key, short form and both composite proofs ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
