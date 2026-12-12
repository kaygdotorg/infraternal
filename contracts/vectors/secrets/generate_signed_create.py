#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Write, or check, the signed vault create vectors of contracts/secrets-create.md (#830 signed creates, slice S0).

How to use it.
- `python3 -I contracts/vectors/secrets/generate_signed_create.py` rewrites the three JSON files next to this
  script.
- `python3 -I contracts/vectors/secrets/generate_signed_create.py --check` re-derives every value in memory,
  compares it byte for byte with the files on disk, re-checks every signature claim, and exits non-zero on any
  difference. It needs only the Python standard library, so it runs where cargo must not.

What the files hold.
- signed-create-key-v1.json: the account create key derived from a fixed test AccountDek (HKDF-SHA256, then the
  composite ML-DSA-65 + Ed25519 key of the 64 seed bytes), and the vault write key the statement names.
- signed-create-statement-v1.json: one valid ISC1 statement, field by field, its exact bytes, one signature that
  verifies, the time rules, an example owner_create request, and the size bound of the largest request.
- signed-create-refusals-v1.json: statements, signatures and keys a host must refuse, each for one named reason,
  plus the boundary cases it must accept, and builder outputs a correct statement builder never produces.

Invariants.
- Every input is a fixed public test value (`label_bytes`). None is, or may become, a real key.
- The derivation is deterministic, so a Rust port must reproduce the seeds and the public key byte for byte.
- The reference signs ML-DSA with all-zero randomness so that this script reproduces its own files. The product
  hedges ML-DSA signing with fresh randomness (FIPS 204), so a port compares only the Ed25519 half byte for byte
  and only verifies the ML-DSA half. Each signature says so in its `compare` field.
- The composite code is `contracts/vectors/signed-open/composite_ref.py`, which first pins itself to the LAMPS,
  ACVP and RFC 8032 known answers (`self_test`). Verification in the product is Rust only.
"""

import argparse
import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "contracts" / "vectors" / "signed-open"))
sys.dont_write_bytecode = True  # keep the checkout clean of __pycache__

import composite_ref as cr  # noqa: E402  (shared reference, path set above)

# The fixed strings of the format (contracts/secrets-create.md sections 2 and 3).
CREATE_CONTEXT = b"infraternal/secrets/create/v1"
CREATE_KEY_INFO = b"infraternal/secrets/create-key/v1|"
WRITE_KEY_INFO = b"infraternal/secrets/write-key/v2|"
WRITE_CONTEXT = b"infraternal/secrets/write/v2"
MARKER = b"ISC1"

# Field widths of the statement, in order. The sum is the statement length.
LAYOUT = (
    ("marker", 4),
    ("genesis_digest", 64),
    ("account", 16),
    ("host", 16),
    ("vault", 16),
    ("write_key_sha256", 32),
    ("not_after", 8),
)
STATEMENT_BYTES = sum(width for _, width in LAYOUT)

# Time rules: a device signs now + DEVICE_LIFETIME; a host refuses a not_after further ahead than MAX_AHEAD.
DEVICE_LIFETIME = 600
MAX_AHEAD = 3600
# The admission's own lifetime on the host is min(not_after, now + ADMISSION_SECS).
ADMISSION_SECS = 120
MAX_ACTION_BYTES = 8192

# Fixed test inputs.
NOT_AFTER = 1_800_000_000
NOW = NOT_AFTER - DEVICE_LIFETIME
VAULT_ID = "vault_0123456789abcdef0123456789abcdef"
OTHER_VAULT_ID = "vault_fedcba9876543210fedcba9876543210"
VAULT_KEY = bytes([0x5A]) * 32
# The short form of the write key of VAULT_ID under VAULT_KEY, as the PQFIX write proof vector
# (contracts/vectors/secrets/write-proof-v2-signature.json) fixes it. Deriving it here a second time ties the two
# vector sets together: a drift in either shows up as a failed assertion.
PQFIX_WRITE_KEY_SHA256 = "2b000db6fbe6d0359a496ad1e16bd6b08b4f8d56df84cfbfda381af1993e2da2"


def label_bytes(label, length):
    """A fixed test value: the first `length` bytes of SHA-512 over a public label."""
    return hashlib.sha512(b"infraternal signed-create v1 vector " + label.encode()).digest()[:length]


def b64url(data):
    """Unpadded base64url, the encoding keys and signatures travel in (contracts/secrets.md section 4a)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def hkdf_sha256(ikm, info, length):
    """HKDF-SHA256 (RFC 5869) with an empty salt, which the RFC defines as 32 zero bytes."""
    prk = hmac.new(b"\0" * 32, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def uuid_text(raw):
    """The canonical text of a 16-byte account ID: lowercase hex in 8-4-4-4-12 groups, the product's user_id."""
    h = raw.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def vault_bytes(vault_id):
    """The 16 raw bytes of `vault_<32 lowercase hex>`, as write_proof::vault_bytes signs them."""
    assert vault_id.startswith("vault_") and len(vault_id) == 38
    return bytes.fromhex(vault_id[6:])


def create_key_seeds(account_dek, account):
    """The 64 seed bytes of the account create key: ML-DSA-65 seed (32), then Ed25519 seed (32)."""
    return hkdf_sha256(account_dek, CREATE_KEY_INFO + account, 64)


def write_key_seeds(vault_key, vault_id):
    """The 64 seed bytes of a vault's write key (PQFIX `write-key/v2`), for the key the statement names."""
    return hkdf_sha256(vault_key, WRITE_KEY_INFO + vault_id.encode(), 64)


def statement(genesis, account, host, vault, write_key_sha256, not_after):
    """The ISC1 statement bytes, every field fixed width, integers big-endian."""
    fields = (MARKER, genesis, account, host, vault, write_key_sha256, not_after.to_bytes(8, "big"))
    for (name, width), value in zip(LAYOUT, fields):
        assert len(value) == width, name
    return b"".join(fields)


def layout_doc(message):
    """Each field's name, offset, width and hex value in `message`, for a reader porting the builder."""
    out, offset = [], 0
    for name, width in LAYOUT:
        out.append({"field": name, "offset": offset, "width": width, "hex": message[offset:offset + width].hex()})
        offset += width
    return out


def admit_request(vault_id, account_text, not_after, write_public_key, signature):
    """The owner_create request JSON, compact, fields in contract order."""
    doc = {
        "vault_id": vault_id,
        "account": account_text,
        "not_after": not_after,
        "write_public_key": b64url(write_public_key),
        "create_signature": b64url(signature),
    }
    return json.dumps(doc, separators=(",", ":"))


def sig_doc(signature):
    """A signature as it travels, with its Ed25519 half split out for the byte-exact comparison."""
    return {
        "signature_b64url": b64url(signature),
        "ed25519_half_hex": signature[-64:].hex(),
        "compare": "verify the whole signature; compare only ed25519_half_hex byte for byte (ML-DSA is hedged)",
    }


def build():
    """Derive every value and return ({file name: JSON text}, claims), where claims are signature facts to re-check."""
    account_dek = label_bytes("account dek", 32)
    account = label_bytes("account", 16)
    other_account = label_bytes("other account", 16)
    host = label_bytes("host", 16)
    other_host = label_bytes("other host", 16)
    genesis = label_bytes("genesis", 64)
    other_genesis = label_bytes("other genesis", 64)

    seeds = create_key_seeds(account_dek, account)
    create_key = cr.CompositeKey(seeds)
    other_seeds = create_key_seeds(account_dek, other_account)
    other_create_key = cr.CompositeKey(other_seeds)

    write_key = cr.CompositeKey(write_key_seeds(VAULT_KEY, VAULT_ID))
    write_sha = hashlib.sha256(write_key.public).digest()
    assert write_sha.hex() == PQFIX_WRITE_KEY_SHA256, "write key drifted from the PQFIX write proof vector"
    other_write_key = cr.CompositeKey(write_key_seeds(VAULT_KEY, OTHER_VAULT_ID))
    other_write_sha = hashlib.sha256(other_write_key.public).digest()

    vault = vault_bytes(VAULT_ID)
    message = statement(genesis, account, host, vault, write_sha, NOT_AFTER)
    assert len(message) == STATEMENT_BYTES == 156
    signature = create_key.sign(CREATE_CONTEXT, message)
    assert len(signature) == cr.SIGNATURE_BYTES

    # claims: (name, public key, context, message, signature, expected verify result)
    claims = [("valid", create_key.public, CREATE_CONTEXT, message, signature, True)]

    key_doc = {
        "about": "Signed vault creates (#830, D434, D491): the account create key derived from AccountDek, and the "
                 "vault write key an ISC1 statement names. contracts/secrets-create.md section 2. Test keys only.",
        "generator": "contracts/vectors/secrets/generate_signed_create.py",
        "create_key": {
            "account_dek_hex": account_dek.hex(),
            "account_hex": account.hex(),
            "account_text": uuid_text(account),
            "hkdf": {
                "hash": "SHA-256",
                "salt": "empty (RFC 5869: 32 zero bytes)",
                "ikm": "AccountDek, 32 bytes",
                "info_prefix": CREATE_KEY_INFO.decode(),
                "info_hex": (CREATE_KEY_INFO + account).hex(),
                "length": 64,
            },
            "seeds_hex": seeds.hex(),
            "mldsa65_seed_hex": seeds[:32].hex(),
            "ed25519_seed_hex": seeds[32:].hex(),
            "public_key_bytes": len(create_key.public),
            "public_key_b64url": b64url(create_key.public),
            "ed25519_public_hex": create_key.ed_public.hex(),
            "public_key_sha256": hashlib.sha256(create_key.public).hexdigest(),
        },
        "other_account_create_key": {
            "account_hex": other_account.hex(),
            "account_text": uuid_text(other_account),
            "info_hex": (CREATE_KEY_INFO + other_account).hex(),
            "public_key_sha256": hashlib.sha256(other_create_key.public).hexdigest(),
            "note": "The same AccountDek under another account ID gives an unrelated key: the info binds the account.",
        },
        "write_key": {
            "vault_key_hex": VAULT_KEY.hex(),
            "vault_id": VAULT_ID,
            "info_prefix": WRITE_KEY_INFO.decode(),
            "public_key_b64url": b64url(write_key.public),
            "write_key_sha256": write_sha.hex(),
            "note": "Equal to write_key_sha256 of contracts/vectors/secrets/write-proof-v2-signature.json (PQFIX).",
        },
    }

    statement_doc = {
        "about": "One valid ISC1 create statement and its account signature (#830, D434, D491). "
                 "contracts/secrets-create.md sections 3 and 4. Test keys only.",
        "generator": "contracts/vectors/secrets/generate_signed_create.py",
        "context": CREATE_CONTEXT.decode(),
        "statement_bytes": STATEMENT_BYTES,
        "inputs": {
            "genesis_digest_hex": genesis.hex(),
            "account_hex": account.hex(),
            "account_text": uuid_text(account),
            "host_hex": host.hex(),
            "vault_id": VAULT_ID,
            "write_key_sha256": write_sha.hex(),
            "not_after": NOT_AFTER,
        },
        "layout": layout_doc(message),
        "statement_hex": message.hex(),
        "create_public_key_sha256": hashlib.sha256(create_key.public).hexdigest(),
        "signature": sig_doc(signature),
        "time": {
            "now": NOW,
            "device_signs_not_after": f"now + {DEVICE_LIFETIME}",
            "host_refuses_when": f"now > not_after, or not_after > now + {MAX_AHEAD}",
            "admission_expires_at": f"min(not_after, now + {ADMISSION_SECS})",
            "admission_expires_at_value": min(NOT_AFTER, NOW + ADMISSION_SECS),
        },
    }

    example = admit_request(VAULT_ID, uuid_text(account), NOT_AFTER, write_key.public, signature)
    largest = admit_request("vault_" + "f" * 32, uuid_text(b"\xff" * 16), 2**64 - 1, write_key.public, signature)
    statement_doc["owner_create_request"] = {
        "example_json": example,
        "example_bytes": len(example.encode()),
        "largest_bytes": len(largest.encode()),
        "largest_is": "every field at its longest: vault_id 38, account 36, not_after 20 digits (u64 max), "
                      "write_public_key 2,646 and create_signature 4,498 characters",
        "max_action_bytes": MAX_ACTION_BYTES,
        "headroom_bytes": MAX_ACTION_BYTES - len(largest.encode()),
        "response_example_json": json.dumps(
            {"vault_id": VAULT_ID, "expires_at": min(NOT_AFTER, NOW + ADMISSION_SECS)}, separators=(",", ":")),
    }
    assert len(largest.encode()) <= MAX_ACTION_BYTES

    refusals = []

    def field_case(name, reason, why, **change):
        """A statement the host rebuilds with one field changed; the valid signature must not verify for it."""
        values = {"genesis": genesis, "account": account, "host": host, "vault": vault,
                  "write_key_sha256": write_sha, "not_after": NOT_AFTER}
        values.update(change)
        rebuilt = statement(**values)
        key = other_create_key if "account" in change else create_key
        claims.append((name, key.public, CREATE_CONTEXT, rebuilt, signature, False))
        refusals.append({
            "name": name, "reason": reason, "why": why,
            "host_statement_hex": rebuilt.hex(), "signature": "the valid signature of signed-create-statement-v1.json",
            "public_key_sha256": hashlib.sha256(key.public).hexdigest(),
        })

    field_case("wrong_vault", "bad_signature",
               "the request names another vault id, so the statement the host builds differs",
               vault=vault_bytes(OTHER_VAULT_ID))
    field_case("wrong_host", "bad_signature",
               "the statement was signed for another storing host; this host builds it with its own id",
               host=other_host)
    field_case("wrong_write_key", "bad_signature",
               "the request carries another write key (here the write key of another vault)",
               write_key_sha256=other_write_sha)
    field_case("wrong_genesis", "bad_signature",
               "the host belongs to another deployment and builds the statement with its own genesis digest",
               genesis=other_genesis)
    field_case("wrong_account", "bad_signature",
               "the request names another account; the host checks against that account's pinned key",
               account=other_account)
    field_case("changed_not_after", "bad_signature",
               "the request moves not_after; the signed value is the device's",
               not_after=NOT_AFTER + 1)

    # Time rules: the signature is fine, the clock is not.
    refusals.append({"name": "expired", "reason": "expired", "why": "now > not_after",
                     "now": NOT_AFTER + 1, "not_after": NOT_AFTER,
                     "signature": "the valid signature of signed-create-statement-v1.json"})
    far = NOW + MAX_AHEAD + 1
    far_message = statement(genesis, account, host, vault, write_sha, far)
    far_signature = create_key.sign(CREATE_CONTEXT, far_message)
    claims.append(("not_after_too_far", create_key.public, CREATE_CONTEXT, far_message, far_signature, True))
    refusals.append({"name": "not_after_too_far", "reason": "not_after_too_far",
                     "why": f"not_after > now + {MAX_AHEAD}: the signature verifies, the window does not",
                     "now": NOW, "not_after": far, "host_statement_hex": far_message.hex(), **sig_doc(far_signature)})

    # Context: the same bytes under the write-proof context, both ways.
    claims.append(("wrong_context_verify", create_key.public, WRITE_CONTEXT, message, signature, False))
    refusals.append({"name": "verified_under_write_context", "reason": "bad_signature",
                     "why": "a create signature never verifies under another context",
                     "context": WRITE_CONTEXT.decode(), "host_statement_hex": message.hex(),
                     "signature": "the valid signature of signed-create-statement-v1.json"})
    write_ctx_sig = create_key.sign(WRITE_CONTEXT, message)
    claims.append(("signed_under_write_context", create_key.public, CREATE_CONTEXT, message, write_ctx_sig, False))
    refusals.append({"name": "signed_under_write_context", "reason": "bad_signature",
                     "why": "the create key signed the right bytes under infraternal/secrets/write/v2",
                     "host_statement_hex": message.hex(), **sig_doc(write_ctx_sig)})

    # Signed by the vault's own write key: a holder of the vault key without AccountDek.
    by_write_key = write_key.sign(CREATE_CONTEXT, message)
    claims.append(("signed_by_write_key", create_key.public, CREATE_CONTEXT, message, by_write_key, False))
    refusals.append({"name": "signed_by_write_key", "reason": "bad_signature",
                     "why": "signed by the vault write key, not the account's pinned create key",
                     "host_statement_hex": message.hex(), **sig_doc(by_write_key)})

    # Lengths.
    refusals.append({"name": "truncated_signature", "reason": "malformed",
                     "why": f"{cr.SIGNATURE_BYTES - 1} bytes, not {cr.SIGNATURE_BYTES}",
                     "signature_b64url": b64url(signature[:-1])})
    # The host never parses a statement: it builds one (contracts/secrets-create.md section 3). So these are not
    # refusals but outputs a correct builder never produces; a port's builder test asserts its bytes are none of them.
    builder_checks = [
        {"name": "truncated_statement", "why": f"one byte short; a built statement is exactly {STATEMENT_BYTES} bytes",
         "statement_hex": message[:-1].hex()},
        {"name": "long_statement", "why": f"one byte over; a built statement is exactly {STATEMENT_BYTES} bytes",
         "statement_hex": (message + b"\0").hex()},
        {"name": "wrong_marker", "why": "the marker is not ISC1", "statement_hex": (b"ISC2" + message[4:]).hex()},
    ]

    # One half only.
    rep = cr.representative(CREATE_CONTEXT, message)
    ed_alone = signature[-64:]
    mldsa_alone = signature[:-64]
    assert cr.ed_verify_strict(create_key.ed_public, rep, ed_alone)
    assert cr.mldsa_verify(create_key.mldsa_public, rep, cr.LABEL, mldsa_alone)
    refusals.append({"name": "ed25519_half_alone", "reason": "malformed",
                     "why": "a valid Ed25519 half sent alone (64 bytes); the composite needs both halves",
                     "signature_b64url": b64url(ed_alone)})
    refusals.append({"name": "mldsa_half_alone", "reason": "malformed",
                     "why": f"a valid ML-DSA-65 half sent alone ({cr.MLDSA_SIGNATURE_BYTES} bytes)",
                     "signature_b64url": b64url(mldsa_alone)})
    zero_mldsa = bytes(cr.MLDSA_SIGNATURE_BYTES) + ed_alone
    claims.append(("ed25519_half_only_valid", create_key.public, CREATE_CONTEXT, message, zero_mldsa, False))
    refusals.append({"name": "ed25519_half_only_valid", "reason": "bad_signature",
                     "why": "full length, the Ed25519 half verifies, the ML-DSA half is zeros",
                     "host_statement_hex": message.hex(), "signature_b64url": b64url(zero_mldsa)})
    zero_ed = mldsa_alone + bytes(64)
    claims.append(("mldsa_half_only_valid", create_key.public, CREATE_CONTEXT, message, zero_ed, False))
    refusals.append({"name": "mldsa_half_only_valid", "reason": "bad_signature",
                     "why": "full length, the ML-DSA half verifies, the Ed25519 half is zeros",
                     "host_statement_hex": message.hex(), "signature_b64url": b64url(zero_ed)})
    for name, offset in (("flip_mldsa_half", 0), ("flip_ed25519_half", cr.MLDSA_SIGNATURE_BYTES)):
        flipped = bytearray(signature)
        flipped[offset] ^= 1
        claims.append((name, create_key.public, CREATE_CONTEXT, message, bytes(flipped), False))
        refusals.append({"name": name, "reason": "bad_signature", "why": f"bit 0 of byte {offset} flipped",
                         "host_statement_hex": message.hex(), "signature_b64url": b64url(bytes(flipped))})

    # Keys a pin or a request must refuse.
    key_refusals = [
        {"name": "ed25519_only_key", "reason": "malformed", "why": "32 bytes: the Ed25519 half alone",
         "public_key_b64url": b64url(create_key.ed_public)},
        {"name": "mldsa_only_key", "reason": "malformed", "why": "1,952 bytes: the ML-DSA-65 half alone",
         "public_key_b64url": b64url(create_key.mldsa_public)},
    ]

    accepts = [
        {"name": "now_equals_not_after", "now": NOT_AFTER, "not_after": NOT_AFTER,
         "why": "the last second is still inside the window"},
        {"name": "not_after_at_max_ahead", "now": NOT_AFTER - MAX_AHEAD, "not_after": NOT_AFTER,
         "why": f"not_after == now + {MAX_AHEAD} is still inside the window"},
    ]

    refusal_doc = {
        "about": "Signed vault creates (#830, D434, D491): what a host must refuse, each for one named reason, and "
                 "the time boundaries it must accept. contracts/secrets-create.md section 9. The reason names are "
                 "internal; on the wire every refusal is the same generic Rejected. Test keys only.",
        "generator": "contracts/vectors/secrets/generate_signed_create.py",
        "base": "signed-create-statement-v1.json: every case changes one thing from that statement",
        "statements": refusals,
        "keys": key_refusals,
        "accept": accepts,
        "builder_output_checks": {
            "about": "Not host refusals: the host builds the statement itself and parses none. A statement builder "
                     "must never output these; compare the builder's bytes against them.",
            "cases": builder_checks,
        },
    }

    docs = {
        "signed-create-key-v1.json": key_doc,
        "signed-create-statement-v1.json": statement_doc,
        "signed-create-refusals-v1.json": refusal_doc,
    }
    texts = {name: json.dumps(doc, indent=2, ensure_ascii=False) + "\n" for name, doc in docs.items()}
    return texts, claims


def check_claims(claims):
    """Re-verify every signature claim with full composite rules; returns a list of problems."""
    problems = []
    for name, public, context, message, signature, expected in claims:
        if cr.composite_verify(public, context, message, signature) != expected:
            problems.append(f"{name}: verify gave {not expected}, expected {expected}")
    return problems


def main():
    """Write the files, or with --check compare them and re-check every claim."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="re-derive and compare instead of writing")
    args = parser.parse_args()
    cr.self_test(REPO)
    texts, claims = build()
    problems = check_claims(claims)
    if not args.check:
        if problems:
            print("signed-create vectors: FAIL, nothing written", *problems, sep="\n  ")
            return 1
        for name, text in texts.items():
            (HERE / name).write_text(text)
        print(f"wrote {', '.join(texts)}")
        return 0
    for name, text in texts.items():
        path = HERE / name
        if not path.exists() or path.read_text() != text:
            problems.append(f"{name}: differs from a fresh derivation (run the generator and review the diff)")
    if problems:
        print("signed-create vectors: FAIL", *problems, sep="\n  ")
        return 1
    print(f"signed-create vectors: ok, re-derived byte for byte; {len(claims)} signature claims re-checked; "
          "known answers (LAMPS, ACVP, RFC 8032) pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
