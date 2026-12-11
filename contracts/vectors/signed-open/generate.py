#!/usr/bin/env python3
"""Write, or check, the signed-open statement vectors of contracts/signed-open.md (U12 slice S0, #895).

How to use it.
- `python3 -I contracts/vectors/signed-open/generate.py` rewrites the six JSON files next to this script.
- `python3 -I contracts/vectors/signed-open/generate.py --check` re-derives every value in memory, compares it
  byte for byte with the files on disk, re-checks every signature fact with an independent verifier, and exits
  non-zero on any difference. This is the cargo-free gate; it needs only the Python standard library.

What the files hold.
- device-v1.json: the throwaway keys (seeds and public keys), the signature context, and the one device state
  every vector starts from: its pin, deployment, installation ID, roster, the link, and the server's grant.
- accept-v1.json: the positive controls, which a device must accept.
- decode-v1.json: refusals for a device without a pin and for bytes that break the layout (steps 0 and 1 of the
  contract's check order).
- context-v1.json: refusals against this device, this link and the server's grant (steps 2 to 5).
- signers-v1.json: refusals from the roster, the session owner and the signature (steps 6 to 8).
- weak-keys-v1.json: small-order and non-canonical Ed25519 halves that key import must refuse, with a forged
  composite that a lax Ed25519 verifier accepts.

Invariants.
- Each negative vector changes one thing from the valid open statement and is then signed again by the key the
  vector names, so a correct device refuses it for that one reason and not for a bad signature. Only step 8
  vectors carry a signature that does not verify.
- Every key is derived from a public label. None is, or may become, a real key.
- Verification of statements in the product is Rust only (S1). The Python verifier here exists only to prove the
  vectors say what they claim.
"""

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True  # keep the checkout clean of __pycache__

import composite_ref as cr  # noqa: E402  (local module, path set above)

CONTEXT = b"infraternal open proof v1"
MARKER = b"IOP1"
KIND = {"open": 1, "attach": 2, "screen": 3}
BINDING_KIND = {"tunnel": 1, "tls_exporter": 2}
MAX_OS_ACCOUNT = 32


def label_bytes(label, length):
    """A fixed test value: the first `length` bytes of SHA-512 over a public label."""
    return hashlib.sha512(b"infraternal signed-open v1 vector " + label.encode()).digest()[:length]


def b64(data):
    """Standard padded base64, for long byte strings."""
    return base64.b64encode(data).decode()


def encode(fields):
    """Encode a statement exactly as contracts/signed-open.md section 2 lays it out. No validation: negatives need bad values."""
    os_account = fields["os_account"]
    detail = fields.get("target_detail", b"")
    out = (
        fields.get("marker", MARKER)
        + bytes([fields["kind"], fields["binding_kind"]])
        + fields["deployment"]
        + fields["signer"]
        + fields["signer_generation"].to_bytes(8, "big")
        + fields["account"]
        + fields["target"]
        + fields["session"]
        + fields["open_index"].to_bytes(4, "big")
        + fields["binding"]
        + bytes([fields.get("os_account_len", len(os_account))])
        + os_account
        + fields.get("target_detail_len", len(detail)).to_bytes(2, "big")
        + detail
    )
    return out + fields.get("trailing", b"")


# ---------------------------------------------------------------- fixed identities

DEPLOYMENT = label_bytes("deployment", 32)
TARGET = label_bytes("target device", 16)
OTHER_TARGET = label_bytes("another device", 16)
ACCOUNT_A = label_bytes("account a", 16)
ACCOUNT_B = label_bytes("account b", 16)
SESSION = label_bytes("session 1", 16)
OTHER_SESSION = label_bytes("session 2", 16)
SESSION_B = label_bytes("session owned by b", 16)
SESSION_UNOWNED = label_bytes("session without owner", 16)
TUNNEL_BINDING = label_bytes("tunnel transcript, this link", 32)
OTHER_BINDING = label_bytes("tunnel transcript, another link", 32)
EXPORTER_BINDING = label_bytes("tls exporter, this connection", 32)
ROSTER_HEAD = 7

# The roster entries the device holds. `key` names an entry of KEY_NAMES.
ROSTER = [
    {"name": "device_a", "id": label_bytes("device a", 16), "kind": "device", "owner": ACCOUNT_A,
     "added_generation": 3, "retired": False, "key": "device_a"},
    {"name": "device_b", "id": label_bytes("device b", 16), "kind": "device", "owner": ACCOUNT_B,
     "added_generation": 4, "retired": False, "key": "device_b"},
    {"name": "device_a_retired", "id": label_bytes("device a retired", 16), "kind": "device", "owner": ACCOUNT_A,
     "added_generation": 2, "retired": True, "key": "device_a_retired"},
    {"name": "host_a", "id": label_bytes("host a", 16), "kind": "host", "owner": ACCOUNT_A,
     "added_generation": 1, "retired": False, "key": "host_a"},
    {"name": "admin_a", "id": label_bytes("admin a", 16), "kind": "admin", "owner": ACCOUNT_A,
     "added_generation": 1, "retired": False, "key": "admin_a"},
]
UNLISTED_SIGNER = label_bytes("device never added", 16)
KEY_NAMES = ["device_a", "device_b", "device_a_retired", "host_a", "admin_a", "unlisted"]
WEAK_ENTRY_ID = label_bytes("device with weak key", 16)


def roster_entry(name):
    """Look up a roster entry by name."""
    return next(e for e in ROSTER if e["name"] == name)


def make_keys():
    """Derive every throwaway composite key from its label."""
    return {name: cr.CompositeKey(label_bytes("key " + name, 64)) for name in KEY_NAMES}


def base_fields(**changes):
    """The valid open statement every vector starts from, with `changes` applied."""
    fields = {
        "kind": KIND["open"], "binding_kind": BINDING_KIND["tunnel"], "deployment": DEPLOYMENT,
        "signer": roster_entry("device_a")["id"], "signer_generation": 5, "account": ACCOUNT_A,
        "target": TARGET, "session": SESSION, "open_index": 0, "binding": TUNNEL_BINDING, "os_account": b"dev",
    }
    fields.update(changes)
    return fields


def base_device():
    """The device state every vector starts from. Vectors change it only through `device_overrides`."""
    return {
        "pinned": True,
        "deployment_hex": DEPLOYMENT.hex(),
        "installation_id_hex": TARGET.hex(),
        "roster_head": ROSTER_HEAD,
        "roster": [
            {"name": e["name"], "installation_id_hex": e["id"].hex(), "kind": e["kind"], "owner_hex": e["owner"].hex(),
             "added_generation": e["added_generation"], "retired": e["retired"], "key": e["key"]}
            for e in ROSTER
        ],
        "catch_up": "withheld",
        "link": {"binding_kind": "tunnel", "binding_hex": TUNNEL_BINDING.hex(), "next_open_index": 0},
        "grant": {"kind": "open", "session_hex": SESSION.hex(), "account_hex": ACCOUNT_A.hex(), "os_account": "dev"},
        "running_sessions": [
            {"session_hex": SESSION_B.hex(), "owner_hex": ACCOUNT_B.hex()},
            {"session_hex": SESSION_UNOWNED.hex(), "owner_hex": None},
        ],
    }


def flip_bit(data, index, bit=0):
    """Return `data` with one bit flipped."""
    out = bytearray(data)
    out[index] ^= 1 << bit
    return bytes(out)


def accept():
    """The expected answer of a statement the device must accept."""
    return {"result": "accept"}


def refuse(reason, step):
    """The expected answer of a refusal: the reason on the wire and the check-order step that gives it."""
    return {"result": "refuse", "reason": reason, "step": step}


class Builder:
    """Collects vectors and signs each statement with the key it names."""

    def __init__(self, keys):
        """Start empty; `keys` maps key names to composite keys."""
        self.keys = keys
        self.vectors = []

    def add(self, name, change, fields, expect, signed_with="device_a", overrides=None, statement=None,
            signature=None):
        """Add one vector. `statement` and `signature` replace the encoded and freshly signed values when given."""
        statement = encode(fields) if statement is None else statement
        if signature is None:
            signature = self.keys[signed_with].sign(CONTEXT, statement)
        vector = {"name": name, "change": change, "statement_hex": statement.hex(), "signed_with": signed_with,
                  "signature_b64": b64(signature)}
        if overrides:
            vector["device_overrides"] = overrides
        vector["expect"] = expect
        self.vectors.append(vector)


def statement_vectors(keys):
    """Positive controls and refusals before the roster lookup (steps 0 to 5), as one list."""
    b = Builder(keys)
    attach_grant = {"grant.kind": "attach", "grant.os_account": "",
                    "running_sessions": [{"session_hex": SESSION.hex(), "owner_hex": ACCOUNT_A.hex()}]}
    # Positive controls.
    b.add("open", "none: the valid open statement", base_fields(), accept())
    b.add("open with the device's default OS account", "os_account empty, grant account empty",
          base_fields(os_account=b""), accept(), overrides={"grant.os_account": ""})
    b.add("open with a 32-byte OS account", "os_account is 32 bytes, the longest allowed",
          base_fields(os_account=b"_" + b"a1-" * 10 + b"z"), accept(),
          overrides={"grant.os_account": "_" + "a1-" * 10 + "z"})
    b.add("attach", "kind attach, empty os_account, grant attach, shell owned by the account",
          base_fields(kind=KIND["attach"], os_account=b""), accept(), overrides=attach_grant)
    b.add("open whose shell already runs", "the session already runs, owned by the account (lost reply)",
          base_fields(), accept(),
          overrides={"running_sessions": [{"session_hex": SESSION.hex(), "owner_hex": ACCOUNT_A.hex()}]})
    b.add("signer generation below the record's add", "signer_generation 1, record added at 3 and live",
          base_fields(signer_generation=1), accept())
    b.add("node service link", "binding_kind tls_exporter on a node-service connection",
          base_fields(binding_kind=BINDING_KIND["tls_exporter"], binding=EXPORTER_BINDING), accept(),
          overrides={"link.binding_kind": "tls_exporter", "link.binding_hex": EXPORTER_BINDING.hex()})
    b.add("later open index", "open_index 3 when the link expects 3", base_fields(open_index=3), accept(),
          overrides={"link.next_open_index": 3})

    # Step 0: the device holds no pin.
    b.add("device without a pin", "device state: no roster pin", base_fields(), refuse("device_unpinned", 0),
          overrides={"pinned": False})

    # Step 1: decode and field rules.
    valid = encode(base_fields())
    for marker in (b"IOP0", b"IOP2", b"iop1"):
        b.add(f"marker {marker.decode()}", f"marker {marker.decode()}", base_fields(marker=marker),
              refuse("refused", 1))
    for kind in (0, 3, 4, 255):
        what = "kind 3 (screen, refused until U9)" if kind == 3 else f"kind {kind}"
        b.add(what, what, base_fields(kind=kind), refuse("refused", 1))
    for binding_kind in (0, 3):
        b.add(f"binding_kind {binding_kind}", f"binding_kind {binding_kind}", base_fields(binding_kind=binding_kind),
              refuse("refused", 1))
    b.add("os_account 33 bytes", "os_account_len 33 with 33 valid bytes", base_fields(os_account=b"a" * 33),
          refuse("refused", 1), overrides={"grant.os_account": "a" * 33})
    for bad in (b"Dev", b"1dev", b"-dev", b"de v", b"dev$", b"d\xc3\xa9v", b"dev\x00"):
        shown = bad.decode("utf-8", "backslashreplace")
        b.add(f"os_account charset {shown!r}", f"os_account {shown!r} outside [a-z_][a-z0-9_-]*",
              base_fields(os_account=bad), refuse("refused", 1),
              overrides={"grant.os_account": bad.decode("utf-8", "backslashreplace")})
    b.add("os_account_len past the end", "os_account_len 40 with only 5 bytes left",
          None, refuse("refused", 1), statement=valid[:146] + bytes([40]) + valid[147:])
    b.add("target_detail_len 1 with one detail byte", "target_detail_len 1, one byte follows (kind 1)",
          base_fields(target_detail=b"\x00"), refuse("refused", 1))
    b.add("target_detail_len 1 with no detail byte", "target_detail_len 1, nothing follows",
          base_fields(target_detail_len=1), refuse("refused", 1))
    b.add("one trailing byte", "one byte appended", base_fields(trailing=b"\x00"), refuse("refused", 1))
    b.add("one byte short", "last byte removed", None, refuse("refused", 1), statement=valid[:-1])
    b.add("header only", "only the 4-byte marker", None, refuse("refused", 1), statement=MARKER)
    b.add("empty statement", "zero bytes", None, refuse("refused", 1), statement=b"")

    # Step 2: deployment and target.
    b.add("deployment one bit flipped", "deployment bit 0 of byte 31 flipped",
          base_fields(deployment=flip_bit(DEPLOYMENT, 31)), refuse("refused", 2))
    b.add("target another device", "target names another device", base_fields(target=OTHER_TARGET),
          refuse("refused", 2))

    # Step 3: the link.
    b.add("binding from another link", "binding is another link's transcript", base_fields(binding=OTHER_BINDING),
          refuse("refused", 3))
    b.add("binding all zero", "binding is 32 zero bytes", base_fields(binding=bytes(32)), refuse("refused", 3))
    b.add("tls exporter kind on a tunnel link", "binding_kind tls_exporter, link is a tunnel, binding unchanged",
          base_fields(binding_kind=BINDING_KIND["tls_exporter"]), refuse("refused", 3))
    b.add("open_index ahead", "open_index 1 when the link expects 0", base_fields(open_index=1),
          refuse("refused", 3))
    b.add("open_index behind", "open_index 0 when the link expects 1 (0 already used)", base_fields(),
          refuse("refused", 3), overrides={"link.next_open_index": 1})

    # Step 4: against the server's grant.
    b.add("session another session", "session differs from the grant", base_fields(session=OTHER_SESSION),
          refuse("refused", 4))
    b.add("open statement on an attach grant", "kind open, grant attach", base_fields(os_account=b""),
          refuse("refused", 4), overrides=attach_grant)
    b.add("attach statement on an open grant", "kind attach, grant open",
          base_fields(kind=KIND["attach"], os_account=b""), refuse("refused", 4), overrides={"grant.os_account": ""})
    # Signed by account b's own device so the owner check at step 6 would pass: only step 4 can refuse it.
    b.add("account another person", "account is account b, signed by b's device; the grant names account a",
          base_fields(account=ACCOUNT_B, signer=roster_entry("device_b")["id"]), refuse("permission", 4),
          signed_with="device_b")

    # Step 5: the OS account.
    b.add("os_account differs from the grant", "os_account ops, grant dev", base_fields(os_account=b"ops"),
          refuse("refused", 5))
    b.add("os_account empty, grant names one", "os_account empty, grant dev", base_fields(os_account=b""),
          refuse("refused", 5))
    b.add("os_account named, grant empty", "os_account dev, grant empty", base_fields(),
          refuse("refused", 5), overrides={"grant.os_account": ""})
    b.add("attach with an os_account", "kind attach with os_account dev",
          base_fields(kind=KIND["attach"]), refuse("refused", 5), overrides=attach_grant)
    return b.vectors


def signer_vectors(keys):
    """Refusals from the roster, the session owner and the signature (steps 6 to 8)."""
    b = Builder(keys)
    attach = {"grant.kind": "attach", "grant.os_account": ""}

    # Step 6: the roster.
    b.add("signer unknown", "signer never added, signer_generation at or below the head",
          base_fields(signer=UNLISTED_SIGNER), refuse("signer_unknown", 6), signed_with="unlisted")
    b.add("signer behind, catch-up withheld", "signer absent, signer_generation 8 above head 7, no catch-up",
          base_fields(signer=UNLISTED_SIGNER, signer_generation=ROSTER_HEAD + 1), refuse("roster_behind", 6),
          signed_with="unlisted")
    b.add("signer retired", "signer is a retired device record",
          base_fields(signer=roster_entry("device_a_retired")["id"]), refuse("signer_unknown", 6),
          signed_with="device_a_retired")
    b.add("signer retired, generation ahead", "retired signer with signer_generation 8: no catch-up is asked",
          base_fields(signer=roster_entry("device_a_retired")["id"], signer_generation=ROSTER_HEAD + 1),
          refuse("signer_unknown", 6), signed_with="device_a_retired")
    b.add("signer is a host record", "signer names a live host record of account a",
          base_fields(signer=roster_entry("host_a")["id"]), refuse("signer_unknown", 6), signed_with="host_a")
    b.add("signer is an admin key", "signer names an admin key of account a",
          base_fields(signer=roster_entry("admin_a")["id"]), refuse("signer_unknown", 6), signed_with="admin_a")
    b.add("signer owned by another person", "signer is account b's device, account and grant are account a",
          base_fields(signer=roster_entry("device_b")["id"]), refuse("permission", 6), signed_with="device_b")

    # Step 7: who owns a running shell.
    b.add("open naming another person's live session", "kind open, session runs owned by account b",
          base_fields(session=SESSION_B), refuse("permission", 7), overrides={"grant.session_hex": SESSION_B.hex()})
    b.add("open naming a live session with no owner", "kind open, session runs with no owner record",
          base_fields(session=SESSION_UNOWNED), refuse("account_unconfirmed", 7),
          overrides={"grant.session_hex": SESSION_UNOWNED.hex()})
    b.add("attach to another person's session", "kind attach, session owned by account b",
          base_fields(kind=KIND["attach"], os_account=b"", session=SESSION_B), refuse("permission", 7),
          overrides={**attach, "grant.session_hex": SESSION_B.hex()})
    b.add("attach to a session with no owner", "kind attach, session has no owner record",
          base_fields(kind=KIND["attach"], os_account=b"", session=SESSION_UNOWNED), refuse("account_unconfirmed", 7),
          overrides={**attach, "grant.session_hex": SESSION_UNOWNED.hex()})

    # Step 8: the composite signature.
    statement = encode(base_fields())
    good = keys["device_a"].sign(CONTEXT, statement)
    ml_dsa_cut = cr.MLDSA_SIGNATURE_BYTES
    s_plus_l = good[-32:]
    s_plus_l = (int.from_bytes(s_plus_l, "little") + cr.ED_L).to_bytes(32, "little")
    cases = [
        ("ML-DSA half flipped", "bit 0 of signature byte 100 flipped", flip_bit(good, 100), "device_a"),
        ("Ed25519 half flipped", "bit 0 of the last signature byte flipped", flip_bit(good, len(good) - 1),
         "device_a"),
        ("both halves flipped", "both of the above", flip_bit(flip_bit(good, 100), len(good) - 1), "device_a"),
        ("ML-DSA half from another message", "ML-DSA half signs another statement, Ed25519 half is good",
         keys["device_a"].sign(CONTEXT, encode(base_fields(open_index=9)))[:ml_dsa_cut] + good[ml_dsa_cut:],
         "device_a"),
        ("Ed25519 S plus the group order", "Ed25519 S replaced by S + L (non-canonical, malleated)",
         good[:-32] + s_plus_l, "device_a"),
        ("wrong context v0", "signed under context 'infraternal open proof v0'",
         keys["device_a"].sign(b"infraternal open proof v0", statement), "device_a"),
        ("extension context", "signed under the extension's context 'infraternal.browser-extension.v2'",
         keys["device_a"].sign(b"infraternal.browser-extension.v2", statement), "device_a"),
        ("signed by another device", "statement names device a, signed by device b's key",
         keys["device_b"].sign(CONTEXT, statement), "device_b"),
        ("truncated signature", "last signature byte removed (3,372 bytes)", good[:-1], "device_a"),
        ("signature one byte too long", "one byte appended (3,374 bytes)", good + b"\x00", "device_a"),
        ("empty signature", "zero bytes", b"", "device_a"),
    ]
    for name, change, signature, signer in cases:
        b.add(name, change, None, refuse("refused", 8), signed_with=signer, statement=statement,
              signature=signature)
    return b.vectors


def weak_key_vectors(keys):
    """Ed25519 halves that key import refuses, and a forgery that only a lax verifier accepts."""
    mldsa_key = cr.CompositeKey(label_bytes("key weak device", 64))
    identity = (1).to_bytes(32, "little")
    y_p_plus_1 = (cr.P + 1).to_bytes(32, "little")
    small = [
        ("identity", "the neutral point, y = 1 (order 1)", identity),
        ("identity, non-canonical", "the neutral point written with y = p + 1", y_p_plus_1),
        ("order 2", "the point (0, -1)", cr.ed_encode(cr.ed_point_of_order(2))),
        ("order 4", "a point of order 4", cr.ed_encode(cr.ed_point_of_order(4))),
        ("order 8", "a point of order 8", cr.ed_encode(cr.ed_point_of_order(8))),
    ]
    # A full-order point whose y is below 19 can also be written with y + p, a non-canonical encoding.
    for y in range(2, 19):
        x = cr._ed_recover_x(y, 0)
        if x is not None and not cr.ed_is_small_order((x, y, 1, x * y % cr.P)):
            small.append((f"y = {y} + p", f"a full-order point with y = {y}, written with y = {y} + p",
                          (y + cr.P).to_bytes(32, "little")))
            break
    weak = []
    for name, what, ed_public in small:
        weak.append({"name": name, "what": what,
                     "composite_public_b64": b64(mldsa_key.mldsa_public + ed_public),
                     "ed25519_public_hex": ed_public.hex(),
                     "expect": "refuse at key import (infraternal-sig InvalidPublicKey), so never in a roster"})

    # The forgery: for an identity Ed25519 key, R = identity and S = 0 pass the cofactorless equation for any
    # message, because [0]B = identity + [k]identity. The ML-DSA half is a genuine signature.
    fields = base_fields(signer=WEAK_ENTRY_ID)
    statement = encode(fields)
    forged = {}
    for name, ed_public in (("identity", identity), ("identity, non-canonical", y_p_plus_1)):
        public = mldsa_key.mldsa_public + ed_public
        signature = mldsa_key.mldsa_sign_only(CONTEXT, statement) + identity + bytes(32)
        forged[name] = {"key": name, "composite_public_b64": b64(public), "statement_hex": statement.hex(),
                        "signature_b64": b64(signature), "lax_ed25519_verifier_accepts": True,
                        "expect": refuse("refused", 8),
                        "device_overrides": {"roster+": {
                            "name": "device_a_weak", "installation_id_hex": WEAK_ENTRY_ID.hex(), "kind": "device",
                            "owner_hex": ACCOUNT_A.hex(), "added_generation": 6, "retired": False,
                            "composite_public_b64": b64(public)}}}
    return {"keys": weak, "forgeries": list(forged.values())}


def signer_key_name(statement, fallback):
    """The key a device checks a statement against: the roster record its signer field names, else the unlisted
    key. A statement too short to hold a signer field falls back to the key that signed it."""
    if len(statement) < 54:
        return fallback
    entry = next((e for e in ROSTER if e["id"] == statement[38:54]), None)
    return entry["key"] if entry else "unlisted"


def build():
    """Build the six documents in memory. Returns ({file name: JSON text}, keys)."""
    keys = make_keys()
    device = {
        "about": ("Signed-open statement vectors, U12 slice S0 (#895, contracts/signed-open.md). Throwaway keys "
                  "derived from public labels; ML-DSA signs with zero randomness so every value can be re-derived. "
                  "Made with contracts/vectors/signed-open/generate.py (Python standard library only), apart from "
                  "infraternal-sig. Fields named *_hex are lowercase hex, *_b64 standard padded base64."),
        "context": CONTEXT.decode(),
        "keys": {name: {"seeds_hex": label_bytes("key " + name, 64).hex(), "public_b64": b64(keys[name].public)}
                 for name in KEY_NAMES},
        "unlisted_signer_hex": UNLISTED_SIGNER.hex(),
        "device": base_device(),
        "overrides": ("A vector's device_overrides replaces the named fields of `device` before the check. A dotted "
                      "name reaches into an object (link.next_open_index). `roster+` appends one roster entry."),
    }
    early = statement_vectors(keys)
    accepted = [v for v in early if v["expect"]["result"] == "accept"]
    decode = [v for v in early if v["expect"].get("step") in (0, 1)]
    context = [v for v in early if v["expect"].get("step") in (2, 3, 4, 5)]
    assert len(accepted) + len(decode) + len(context) == len(early)
    signers = {"about": "Refusals at steps 6 to 8 (roster, session owner, signature). Start from device-v1.json.",
               "vectors": signer_vectors(keys)}
    weak = {"about": ("Ed25519 halves that key import must refuse, and composites over an identity Ed25519 key "
                      "that a lax verifier accepts. A device verifies in Rust with infraternal-sig only."),
            **weak_key_vectors(keys)}
    docs = {
        "device-v1.json": device,
        "accept-v1.json": {"about": "Positive controls: a device accepts each. Start from device-v1.json.",
                           "vectors": accepted},
        "decode-v1.json": {"about": "Refusals at steps 0 and 1 (no pin, layout). Start from device-v1.json.",
                           "vectors": decode},
        "context-v1.json": {"about": ("Refusals at steps 2 to 5 (this device, this link, the grant, the OS "
                                      "account). Start from device-v1.json."), "vectors": context},
        "signers-v1.json": signers,
        "weak-keys-v1.json": weak,
    }
    return {name: json.dumps(doc, indent=2, ensure_ascii=False) + "\n" for name, doc in docs.items()}, keys


def check_signatures(texts, keys):
    """Re-check each vector's signature claim with the reference verifier. Returns a list of problems."""
    problems = []
    for name in ("accept-v1.json", "decode-v1.json", "context-v1.json", "signers-v1.json"):
        for v in json.loads(texts[name])["vectors"]:
            statement = bytes.fromhex(v["statement_hex"])
            signature = base64.b64decode(v["signature_b64"])
            # Check against the key the device would use, so "signed by another device" counts as invalid.
            checked_with = signer_key_name(statement, v["signed_with"])
            valid = cr.composite_verify(keys[checked_with].public, CONTEXT, statement, signature)
            expect_valid = v["expect"].get("step") != 8
            if valid != expect_valid:
                problems.append(f"{name}: {v['name']}: signature valid={valid}, expected {expect_valid}")
            if expect_valid and v["signed_with"] != checked_with:
                problems.append(f"{name}: {v['name']}: signed by {v['signed_with']}, the signer field names {checked_with}")
    weak = json.loads(texts["weak-keys-v1.json"])
    for k in weak["keys"]:
        if cr.ed_public_key_acceptable(bytes.fromhex(k["ed25519_public_hex"])):
            problems.append(f"weak key {k['name']}: the strict import rule accepts it")
    for f in weak["forgeries"]:
        public = base64.b64decode(f["composite_public_b64"])
        statement = bytes.fromhex(f["statement_hex"])
        signature = base64.b64decode(f["signature_b64"])
        if not cr.composite_verify(public, CONTEXT, statement, signature, lax_ed25519=True):
            problems.append(f"forgery {f['key']}: a lax verifier does not accept it, so it tests nothing")
        if cr.composite_verify(public, CONTEXT, statement, signature):
            problems.append(f"forgery {f['key']}: the strict verifier accepts it")
    return problems


def main():
    """Write the vectors, or with --check compare them and re-check every signature."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="re-derive and compare instead of writing")
    args = parser.parse_args()
    cr.self_test(REPO)
    texts, keys = build()
    if not args.check:
        for name, text in texts.items():
            (HERE / name).write_text(text)
        print(f"wrote {', '.join(texts)}")
        return 0
    problems = []
    for name, text in texts.items():
        path = HERE / name
        if not path.exists() or path.read_text() != text:
            problems.append(f"{name}: differs from a fresh derivation (run generate.py and review the diff)")
    problems += check_signatures(texts, keys)
    docs = {name: json.loads(t) for name, t in texts.items()}
    counts = {name: len(d["vectors"]) for name, d in docs.items() if "vectors" in d}
    counts["weak keys"] = len(docs["weak-keys-v1.json"]["keys"])
    counts["forgeries"] = len(docs["weak-keys-v1.json"]["forgeries"])
    if problems:
        print("signed-open vectors: FAIL", *problems, sep="\n  ")
        return 1
    print(f"signed-open vectors: ok, re-derived byte for byte: {counts}; known answers (LAMPS, ACVP, RFC 8032) pass;"
          f" every signature claim re-checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
