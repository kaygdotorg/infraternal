#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent generator for the first-anchor contract vectors (contracts/first-anchor.md, v1).

It uses only the Python standard library, so it shares no code with the Rust
or TypeScript implementations it checks. Run it with no arguments and it prints
the vectors to stdout. `vectors.txt` next to it is this script's exact output,
and `test_generate.py` checks that.

The script holds two things:
- the encoders, which build every positive and negative vector;
- a strict reference parser (`parse_anchor_record`, `parse_pair_payload`,
  `parse_link`, `check_tag_browser`). It applies the contract's checks in the
  contract's order, so every refusal in the vectors names the reason an
  implementation must report first.

The sealed form is not generated here: AES-256-GCM is not in the Python
standard library. This script gives the plaintext, the AAD, the HKDF salt and
info, the derived key and the GCM nonce; the FA2 codec adds the ciphertext
vector and checks it against a second implementation (contract section 7).
"""

import base64
import hashlib
import hmac

# Magic bytes, sizes and labels from contracts/first-anchor.md sections 2 to 7.
ANCHOR_MAGIC = b"IAR1"
PAYLOAD_MAGIC = b"IXP1"
PIN_MARKER = b"IFR2"
PIN_BYTES = 172
GENESIS_DIGEST_BYTES = 64
ANCHOR_RECORD_BYTES = 4 + PIN_BYTES + GENESIS_DIGEST_BYTES
NONCE_BYTES = 32
PASSKEY_DIGEST_BYTES = 32
VAULT_ID_BYTES = 38
VAULT_ID_PREFIX = b"vault_"
VAULT_ENTRY_BYTES = VAULT_ID_BYTES + 8
MAX_VAULTS = 1024
PAYLOAD_FIXED_BYTES = 4 + NONCE_BYTES + 8 + PASSKEY_DIGEST_BYTES + ANCHOR_RECORD_BYTES + 2
TAG_BYTES = 32
CODE_LENGTH = 16
SEAL_SALT_BYTES = 32
SEAL_NONCE_BYTES = 12
ID_MAX_BYTES = 128
GCM_TAG_BYTES = 16
PAYLOAD_MAX_BYTES = PAYLOAD_FIXED_BYTES + MAX_VAULTS * VAULT_ENTRY_BYTES
SEAL_OVERHEAD_BYTES = SEAL_SALT_BYTES + SEAL_NONCE_BYTES + GCM_TAG_BYTES
SEALED_MIN_BYTES = SEAL_OVERHEAD_BYTES + PAYLOAD_FIXED_BYTES
SEALED_MAX_BYTES = SEAL_OVERHEAD_BYTES + PAYLOAD_MAX_BYTES

BROWSER_LABEL = b"infraternal/first-anchor/browser/v1"
PAIR_PURPOSE = b"extension-pair-floor/v1"
# Shared with contracts/join-link.md: one origin digest for every link.
ORIGIN_LABEL = b"infraternal/setup-key/origin/v1"
# Only used to build the "wrong label" negatives.
JOIN_ANCHOR_LABEL = b"infraternal/join-link/anchor/v1"

B64U_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
ID_ALPHABET = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


class Refused(Exception):
    """A strict parser refused its input; `reason` is the contract's reason name."""

    def __init__(self, reason: str):
        """Keep `reason`, one of the names in contract section 9, for tests to compare."""
        super().__init__(reason)
        self.reason = reason


def b64u(data: bytes) -> str:
    """Unpadded base64url, as the link carries it."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def fixed(length: int, start: int) -> bytes:
    """Deterministic test bytes: start, start+1, ... modulo 256 (the join-link generator's rule)."""
    return bytes((start + i) % 256 for i in range(length))


def origin_digest(origin: str) -> bytes:
    """The setup-key origin digest that join-link section 6 defines and this contract reuses."""
    return hashlib.sha256(ORIGIN_LABEL + b"\x00" + origin.encode("ascii")).digest()


def pin(deployment: bytes, generation: int, head: bytes, state_digest: bytes, marker=PIN_MARKER) -> bytes:
    """`Pin::to_bytes()`: marker, deployment, generation, head, state digest (172 bytes)."""
    out = marker + deployment + generation.to_bytes(8, "big") + head + state_digest
    assert len(out) == PIN_BYTES
    return out


def anchor_record(pin_bytes: bytes, genesis: bytes) -> bytes:
    """`anchor_record` (section 2): IAR1, the pin, the genesis digest; always 240 bytes."""
    out = ANCHOR_MAGIC + pin_bytes + genesis
    assert len(out) == ANCHOR_RECORD_BYTES
    return out


def vault_floors(entries) -> bytes:
    """`vault_floors` (section 5): n u16, then n entries of vault_id[38] and min_generation u64."""
    out = len(entries).to_bytes(2, "big")
    for vault_id, min_generation in entries:
        out += vault_id + min_generation.to_bytes(8, "big")
    return out


def pair_payload(nonce, passkey_generation, passkey_digest, record, floors: bytes) -> bytes:
    """IXP1 plaintext (section 5); `floors` is already encoded so negatives can bend it."""
    return (
        PAYLOAD_MAGIC + nonce + passkey_generation.to_bytes(8, "big") + passkey_digest + record + floors
    )


def tag_browser(secret: bytes, record: bytes, origin: str, label: bytes = BROWSER_LABEL) -> bytes:
    """`tag_browser` (section 4); `label` is a parameter only for the wrong-label negatives."""
    return hmac.new(secret, label + b"\x00" + record + origin_digest(origin), hashlib.sha256).digest()


def check_aad_id(value: bytes) -> None:
    """Section 6 check 1: 1 to 128 bytes, each one of `A-Z a-z 0-9 _ . -`, else `aad_id`."""
    if not 1 <= len(value) <= ID_MAX_BYTES or not all(byte in ID_ALPHABET for byte in value):
        raise Refused("aad_id")


def length_prefixed(value: bytes) -> bytes:
    """One u8 length, then the bytes (section 6 AAD fields); the caller has checked the ID."""
    return bytes([len(value)]) + value


def pair_aad(user_id: bytes, request_id: bytes) -> bytes:
    """The AAD of the sealed IXP1 (section 6), also the HKDF info; refuses a bad ID before any crypto."""
    check_aad_id(user_id)
    check_aad_id(request_id)
    return PAIR_PURPOSE + b"\x00" + length_prefixed(user_id) + length_prefixed(request_id)


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 (RFC 5869), extract then expand."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def recipe_vault_id(index: int) -> bytes:
    """The large-vector recipe's vault ID: `vault_` and the index as 32 lowercase hex digits."""
    return b"vault_" + format(index, "032x").encode("ascii")


def recipe_floors(count: int) -> bytes:
    """The large-vector recipe (section 7): entry i is (recipe_vault_id(i), i + 1)."""
    return vault_floors([(recipe_vault_id(i), i + 1) for i in range(count)])


# Reference parser. Each check runs in the contract's order (section 5 and 2).


def check_vault_id(raw: bytes) -> None:
    """`VaultId::parse` on bytes: `vault_` then 32 lowercase hex digits, 38 bytes in all."""
    if len(raw) != VAULT_ID_BYTES or not raw.startswith(VAULT_ID_PREFIX):
        raise Refused("vault_id")
    if not all(byte in b"0123456789abcdef" for byte in raw[len(VAULT_ID_PREFIX):]):
        raise Refused("vault_id")


def parse_anchor_record(raw: bytes) -> dict:
    """Strict `anchor_record` parse: exact length, magic, the pin marker, then a zero state digest."""
    if len(raw) != ANCHOR_RECORD_BYTES:
        raise Refused("anchor_length")
    if raw[:4] != ANCHOR_MAGIC:
        raise Refused("anchor_magic")
    pin_bytes = raw[4:4 + PIN_BYTES]
    if pin_bytes[:4] != PIN_MARKER:
        raise Refused("pin_marker")
    # Head pins carry no state digest, and receivers verify from genesis, so
    # any non-zero byte here would be unverified data riding in the record.
    if pin_bytes[108:172] != bytes(64):
        raise Refused("state_digest_nonzero")
    return {
        "deployment": pin_bytes[4:36],
        "generation": int.from_bytes(pin_bytes[36:44], "big"),
        "head": pin_bytes[44:108],
        "state_digest": pin_bytes[108:172],
        "genesis_digest": raw[4 + PIN_BYTES:],
    }


def parse_pair_payload(raw: bytes) -> dict:
    """Strict IXP1 parse, front to back; the first failing check names the reason."""
    if len(raw) < 4 or raw[:4] != PAYLOAD_MAGIC:
        raise Refused("payload_magic")
    if len(raw) < PAYLOAD_FIXED_BYTES:
        raise Refused("truncated")
    at = 4
    nonce = raw[at:at + NONCE_BYTES]
    at += NONCE_BYTES
    passkey_generation = int.from_bytes(raw[at:at + 8], "big")
    at += 8
    if passkey_generation == 0:
        raise Refused("passkey_generation_zero")
    passkey_digest = raw[at:at + PASSKEY_DIGEST_BYTES]
    at += PASSKEY_DIGEST_BYTES
    record = parse_anchor_record(raw[at:at + ANCHOR_RECORD_BYTES])
    at += ANCHOR_RECORD_BYTES
    count = int.from_bytes(raw[at:at + 2], "big")
    at += 2
    if count > MAX_VAULTS:
        raise Refused("vault_count")
    floors, previous = [], None
    for _ in range(count):
        if len(raw) - at < VAULT_ENTRY_BYTES:
            raise Refused("truncated")
        vault_id = raw[at:at + VAULT_ID_BYTES]
        check_vault_id(vault_id)
        if previous is not None and vault_id == previous:
            raise Refused("vault_repeat")
        if previous is not None and vault_id < previous:
            raise Refused("vault_order")
        min_generation = int.from_bytes(raw[at + VAULT_ID_BYTES:at + VAULT_ENTRY_BYTES], "big")
        if min_generation == 0:
            raise Refused("min_generation_zero")
        floors.append((vault_id, min_generation))
        previous = vault_id
        at += VAULT_ENTRY_BYTES
    if at != len(raw):
        raise Refused("trailing")
    return {
        "nonce": nonce,
        "passkey_generation": passkey_generation,
        "passkey_digest": passkey_digest,
        "anchor_record": record,
        "vault_floors": floors,
    }


def check_sealed_length(length: int) -> None:
    """Section 6 check 2: the sealed bytes fit an IXP1 of 0 to 1024 vaults, before any AES-GCM work."""
    if not SEALED_MIN_BYTES <= length <= SEALED_MAX_BYTES:
        raise Refused("sealed_length")


def merge_passkey_floor(stored, received) -> tuple:
    """Section 8: merge a received passkey floor `(generation, digest)` into the stored one.

    `stored` is None when the extension holds no floor. Returns the floor to
    keep; a lower generation keeps the stored floor without refusing. Equal
    generations with different digests refuse the payload, and the caller
    keeps the stored floor.
    """
    if stored is None or received[0] > stored[0]:
        return received
    if received[0] == stored[0] and received[1] != stored[1]:
        raise Refused("passkey_floor_conflict")
    return stored


def check_tag_browser(secret: bytes, record: bytes, origin: str, tag: bytes) -> None:
    """Refuse a tag that is not exactly 32 bytes or does not match (constant-time compare)."""
    if len(tag) != TAG_BYTES:
        raise Refused("tag_length")
    if not hmac.compare_digest(tag, tag_browser(secret, record, origin)):
        raise Refused("tag_mismatch")


def parse_link(link: str, origin: str) -> tuple:
    """Strict link parse (section 3): exactly `<origin>/#anchor=<code>&k=<key>`, nothing else."""
    prefix = origin + "/#anchor="
    if not link.startswith(prefix):
        raise Refused("link_shape")
    rest = link[len(prefix):]
    code, separator, key = rest[:CODE_LENGTH], rest[CODE_LENGTH:CODE_LENGTH + 3], rest[CODE_LENGTH + 3:]
    if separator != "&k=" or len(key) != 43:
        raise Refused("link_shape")
    if not all(c in B64U_ALPHABET for c in code + key):
        raise Refused("link_shape")
    secret = base64.urlsafe_b64decode(key + "=")
    if b64u(secret) != key:
        raise Refused("link_shape")
    return code, secret


def expect_refused(reason: str, parse, *args) -> None:
    """Assert that `parse(*args)` refuses with exactly `reason` (the generator checks itself)."""
    try:
        parse(*args)
    except Refused as refusal:
        assert refusal.reason == reason, (reason, refusal.reason)
        return
    raise AssertionError(f"accepted a vector that must be refused: {reason}")


def main() -> None:
    """Build every vector from fixed inputs, check each against the reference parser, and print them."""
    secret = fixed(32, 0xA0)
    other_secret = fixed(32, 0xA1)
    code = "AnChOrCoDe-_0123"
    origin = "https://mesh.example.org:8443"
    deployment = fixed(32, 0x10)
    genesis = fixed(64, 0x40)
    head = fixed(64, 0x60)
    # Always zero in an anchor record (contract section 2); the join link's pin used fixed(64, 0x80).
    state = bytes(64)
    pin_bytes = pin(deployment, 41, head, state)
    record = anchor_record(pin_bytes, genesis)
    nonce = fixed(32, 0x20)
    passkey_digest = fixed(32, 0xD0)
    vaults = [
        (b"vault_0123456789abcdef0123456789abcdef", 1),
        (b"vault_7f00000000000000000000000000000a", 12),
        (b"vault_ffffffffffffffffffffffffffffffff", 2**64 - 1),
    ]
    floors = vault_floors(vaults)
    payload = pair_payload(nonce, 3, passkey_digest, record, floors)
    empty_payload = pair_payload(nonce, 1, passkey_digest, record, vault_floors([]))
    account_dek = fixed(32, 0x55)
    user_id = b"user_0123456789"
    request_id = b"pair-6d1f0c2a-4b7e-4f1a-9a55-0e2b8c7d3f10"
    seal_salt = fixed(32, 0x33)
    seal_nonce = fixed(12, 0x77)
    aad = pair_aad(user_id, request_id)
    tag = tag_browser(secret, record, origin)

    # The generator checks its own positives before printing them.
    assert parse_anchor_record(record)["generation"] == 41
    assert parse_pair_payload(payload)["vault_floors"] == vaults
    assert parse_pair_payload(empty_payload)["vault_floors"] == []
    assert parse_link(f"{origin}/#anchor={code}&k={b64u(secret)}", origin) == (code, secret)
    check_tag_browser(secret, record, origin, tag)
    assert BROWSER_LABEL not in (JOIN_ANCHOR_LABEL, ORIGIN_LABEL, PAIR_PURPOSE)

    print("# first-anchor contract vectors (v1), generated by generate.py; do not edit")
    print(f"secret={secret.hex()}")
    print(f"code={code}")
    print(f"origin={origin}")
    print(f"origin_digest={origin_digest(origin).hex()}")
    print(f"deployment={deployment.hex()}")
    print(f"genesis_digest={genesis.hex()}")
    print(f"head={head.hex()}")
    print(f"state_digest={state.hex()}")
    print("generation=41")
    print(f"pin={pin_bytes.hex()}")
    print(f"link={origin}/#anchor={code}&k={b64u(secret)}")

    print("[anchor_record]")
    print(f"anchor_record={record.hex()}")
    print(f"tag_browser={tag.hex()}")

    print("[pair_payload]")
    print(f"nonce={nonce.hex()}")
    print("passkey_generation=3")
    print(f"passkey_digest={passkey_digest.hex()}")
    for vault_id, min_generation in vaults:
        print(f"vault_floor={vault_id.decode('ascii')} {min_generation}")
    print(f"vault_floors={floors.hex()}")
    print(f"ixp1={payload.hex()}")

    print("[pair_payload_no_vaults]")
    print("passkey_generation=1")
    print(f"ixp1={empty_payload.hex()}")

    print("[pair_payload_recipe]")
    print("# vault_floors entry i (0-based) = (b\"vault_\" + 32-digit lowercase hex of i, i + 1);")
    print("# the rest of the payload is the [pair_payload] fields above.")
    largest = pair_payload(nonce, 3, passkey_digest, record, recipe_floors(MAX_VAULTS))
    assert len(parse_pair_payload(largest)["vault_floors"]) == MAX_VAULTS
    print(f"accept_n1024 length={len(largest)} sha256={hashlib.sha256(largest).hexdigest()}")
    over = pair_payload(nonce, 3, passkey_digest, record, recipe_floors(MAX_VAULTS + 1))
    expect_refused("vault_count", parse_pair_payload, over)
    print(f"refuse_n1025 reason=vault_count length={len(over)} sha256={hashlib.sha256(over).hexdigest()}")

    print("[seal]")
    print("# sealed = seal_salt || seal_nonce || AES-256-GCM(seal_key, seal_nonce, ixp1, aad).")
    print("# The ciphertext is not here: AES-GCM is not in the Python standard library (section 7).")
    print(f"account_dek={account_dek.hex()}")
    print(f"user_id={user_id.decode('ascii')}")
    print(f"request_id={request_id.decode('ascii')}")
    print(f"aad={aad.hex()}")
    print(f"seal_salt={seal_salt.hex()}")
    print(f"seal_key={hkdf_sha256(seal_salt, account_dek, aad).hex()}")
    print(f"seal_nonce={seal_nonce.hex()}")
    print(f"sealed_length={SEAL_OVERHEAD_BYTES + len(payload)}")
    other_request_id = b"pair-other-request"
    other_aad = pair_aad(user_id, other_request_id)
    print(f"request_id_other={other_request_id.decode('ascii')}")
    print(f"aad_other_request={other_aad.hex()}")
    print(f"seal_key_other_request={hkdf_sha256(seal_salt, account_dek, other_aad).hex()}")

    print("[passkey_floor_merge]")
    print("# stored and received are generation:digest; digest_a and digest_b below.")
    digest_a, digest_b = passkey_digest, fixed(32, 0xD1)
    print(f"digest_a={digest_a.hex()}")
    print(f"digest_b={digest_b.hex()}")
    names = {digest_a: "a", digest_b: "b"}
    merges = [
        (None, (3, digest_a), "take_received"),
        ((2, digest_b), (3, digest_a), "take_received"),
        ((5, digest_b), (3, digest_a), "keep_stored"),
        ((3, digest_a), (3, digest_a), "keep_stored"),
    ]
    for stored, received, result in merges:
        kept = merge_passkey_floor(stored, received)
        assert kept == (received if result == "take_received" else stored)
        shown = "none" if stored is None else f"{stored[0]}:{names[stored[1]]}"
        print(f"merge stored={shown} received={received[0]}:{names[received[1]]} result={result}")
    expect_refused("passkey_floor_conflict", merge_passkey_floor, (3, digest_b), (3, digest_a))
    print("refuse_merge stored=3:b received=3:a reason=passkey_floor_conflict")

    print("[sealed_lengths]")
    print("# Section 6 check 2 bounds; the sealed bytes are opaque, so only the length is checked.")
    assert PAYLOAD_MAX_BYTES == 318 + 46 * 1024 and len(largest) == PAYLOAD_MAX_BYTES
    for length in (SEALED_MIN_BYTES, SEALED_MAX_BYTES):
        check_sealed_length(length)
        print(f"accept_sealed_length={length}")
    for length in (0, SEALED_MIN_BYTES - 1, SEALED_MAX_BYTES + 1, 2**24):
        expect_refused("sealed_length", check_sealed_length, length)
        print(f"refuse_sealed_length={length} reason=sealed_length")

    print("[refused_aad_ids]")
    print("# Each pair must make pair_aad refuse with aad_id; the other ID is the [seal] one. Values are hex.")
    bad_ids = [
        ("user_empty", b"", request_id),
        ("user_129_bytes", b"u" * 129, request_id),
        ("user_space", b"user 01", request_id),
        ("user_pipe", b"user|01", request_id),
        ("user_slash", b"user/01", request_id),
        ("user_nul", b"user\x0001", request_id),
        ("user_non_ascii", "us\u00e9r".encode(), request_id),
        ("request_empty", user_id, b""),
        ("request_129_bytes", user_id, b"r" * 129),
        ("request_colon", user_id, b"pair:01"),
        ("request_plus", user_id, b"pair+01"),
    ]
    for name, bad_user, bad_request in bad_ids:
        expect_refused("aad_id", pair_aad, bad_user, bad_request)
        print(f"refuse_aad_{name} reason=aad_id user_id={bad_user.hex()} request_id={bad_request.hex()}")
    longest = b"u" * ID_MAX_BYTES
    print(f"accept_aad_128_bytes aad={pair_aad(longest, longest).hex()}")

    print("[refused_tags]")
    print("# Each tag below must fail tag_browser for anchor_record with the values above.")
    other_record = anchor_record(pin(deployment, 42, head, state), genesis)
    bad_tags = [
        ("tag_mismatch", "wrong_label_join_anchor", tag_browser(secret, record, origin, JOIN_ANCHOR_LABEL)),
        ("tag_mismatch", "wrong_label_version", tag_browser(secret, record, origin, b"infraternal/first-anchor/browser/v2")),
        ("tag_mismatch", "wrong_secret", tag_browser(other_secret, record, origin)),
        ("tag_mismatch", "wrong_origin", tag_browser(secret, record, "https://mesh.example.org")),
        ("tag_mismatch", "wrong_record", tag_browser(secret, other_record, origin)),
        ("tag_mismatch", "wrong_genesis", tag_browser(secret, anchor_record(pin_bytes, fixed(64, 0x41)), origin)),
        ("tag_length", "truncated", tag[:31]),
        ("tag_length", "extended", tag + b"\x00"),
        ("tag_length", "missing", b""),
    ]
    for reason, name, bad in bad_tags:
        expect_refused(reason, check_tag_browser, secret, record, origin, bad)
        print(f"refuse_tag_{name} reason={reason} tag={bad.hex()}")

    print("[refused_anchor_records]")
    bad_records = [
        ("anchor_magic", "wrong_magic", b"IAR2" + record[4:]),
        ("anchor_magic", "payload_magic", PAYLOAD_MAGIC + record[4:]),
        ("pin_marker", "pin_marker_ifr1", anchor_record(pin(deployment, 41, head, state, b"IFR1"), genesis)),
        ("state_digest_nonzero", "state_digest_nonzero", anchor_record(pin(deployment, 41, head, fixed(64, 0x80)), genesis)),
        ("state_digest_nonzero", "state_digest_last_byte", anchor_record(pin(deployment, 41, head, bytes(63) + b"\x01"), genesis)),
        ("anchor_length", "truncated", record[:-1]),
        ("anchor_length", "trailing_byte", record + b"\x00"),
        ("anchor_length", "empty", b""),
    ]
    for reason, name, bad in bad_records:
        expect_refused(reason, parse_anchor_record, bad)
        print(f"refuse_anchor_{name} reason={reason} bytes={bad.hex()}")

    print("[refused_pair_payloads]")
    head_part = PAYLOAD_MAGIC + nonce + (3).to_bytes(8, "big") + passkey_digest + record
    one = b"vault_0123456789abcdef0123456789abcdef"
    two = b"vault_7f00000000000000000000000000000a"

    def entries(*pairs) -> bytes:
        """Encode `vault_floors` from raw (vault_id, min_generation) pairs, valid or not."""
        return len(pairs).to_bytes(2, "big") + b"".join(v + g.to_bytes(8, "big") for v, g in pairs)

    bad_payloads = [
        ("payload_magic", "wrong_magic", b"IXP2" + payload[4:]),
        ("payload_magic", "anchor_magic", ANCHOR_MAGIC + payload[4:]),
        ("payload_magic", "empty", b""),
        ("trailing", "trailing_byte", payload + b"\x00"),
        ("trailing", "count_too_low", head_part + (2).to_bytes(2, "big") + floors[2:]),
        ("truncated", "cut_in_entry", payload[:-1]),
        ("truncated", "count_too_high", head_part + (4).to_bytes(2, "big") + floors[2:]),
        ("truncated", "cut_in_fixed_part", payload[:PAYLOAD_FIXED_BYTES - 1]),
        ("vault_count", "count_1025_no_entries", head_part + (MAX_VAULTS + 1).to_bytes(2, "big")),
        ("vault_count", "count_ffff", head_part + b"\xff\xff"),
        ("passkey_generation_zero", "passkey_generation_zero", pair_payload(nonce, 0, passkey_digest, record, floors)),
        ("anchor_magic", "inner_anchor_magic", pair_payload(nonce, 3, passkey_digest, b"IAR2" + record[4:], floors)),
        ("pin_marker", "inner_pin_ifr1", pair_payload(nonce, 3, passkey_digest, anchor_record(pin(deployment, 41, head, state, b"IFR1"), genesis), floors)),
        ("state_digest_nonzero", "inner_state_digest_nonzero", pair_payload(nonce, 3, passkey_digest, anchor_record(pin(deployment, 41, head, fixed(64, 0x80)), genesis), floors)),
        ("state_digest_nonzero", "inner_state_digest_last_byte", pair_payload(nonce, 3, passkey_digest, anchor_record(pin(deployment, 41, head, bytes(63) + b"\x01"), genesis), floors)),
        ("vault_id", "vault_id_upper_hex", head_part + entries((b"vault_0123456789ABCDEF0123456789abcdef", 1))),
        ("vault_id", "vault_id_bad_prefix", head_part + entries((b"vault-0123456789abcdef0123456789abcdef", 1))),
        ("vault_id", "vault_id_capital_prefix", head_part + entries((b"Vault_0123456789abcdef0123456789abcdef", 1))),
        ("vault_id", "vault_id_non_hex", head_part + entries((b"vault_0123456789abcdeg0123456789abcdef", 1))),
        ("vault_id", "vault_id_non_ascii", head_part + entries((b"vault_0123456789abcde\xff0123456789abcdef", 1))),
        ("vault_id", "vault_id_padded", head_part + entries((b"vault_0123456789abcdef0123456789abcde ", 1))),
        ("vault_id", "vault_id_nul", head_part + entries((b"vault_0123456789abcdef0123456789abcde\x00", 1))),
        ("vault_repeat", "vault_repeat", head_part + entries((one, 1), (one, 2))),
        ("vault_order", "vault_descending", head_part + entries((two, 1), (one, 1))),
        ("min_generation_zero", "min_generation_zero", head_part + entries((one, 0))),
        ("min_generation_zero", "second_entry_zero", head_part + entries((one, 5), (two, 0))),
    ]
    for reason, name, bad in bad_payloads:
        expect_refused(reason, parse_pair_payload, bad)
        print(f"refuse_ixp1_{name} reason={reason} bytes={bad.hex()}")

    print("[refused_links]")
    key = b64u(secret)
    # The canonical last character has both spare bits zero, so setting the low
    # bit gives a character that decodes to the same 32 bytes but is not canonical.
    non_canonical = key[:-1] + B64U_ALPHABET[B64U_ALPHABET.index(key[-1]) | 1]
    base = f"{origin}/"
    refused = [
        f"{base}#k={key}&anchor={code}",
        f"{base}#anchor={code}",
        f"{base}#anchor={code}&k={key[:-1]}",
        f"{base}#anchor={code}&k={key}A",
        f"{base}#anchor={code}&k={key}=",
        f"{base}#anchor={code}&k={non_canonical}",
        f"{base}#anchor={code}&k={key}&x=1",
        f"{base}#anchor={code[:-1]}&k={key}",
        f"{base}#anchor={code}A&k={key}",
        f"{base}#anchor={code}&k=+{key[1:]}",
        f"{base}#anchor={code}&k=%41{key[1:]}",
        f"{base}#anchor={code}&k= {key[1:]}",
        f"{base}#ANCHOR={code}&k={key}",
        f"{base}#anchor={code}&K={key}",
        f"{base}#join={code}&k={key}",
        f"{base}#&anchor={code}&k={key}",
        f"{base}#",
        f"{base}",
        f"{origin}/anchor#anchor={code}&k={key}",
        f"{origin}/?x=1#anchor={code}&k={key}",
        f"{origin.replace('https://', 'http://')}/#anchor={code}&k={key}",
        f"https://other.example/#anchor={code}&k={key}",
    ]
    for link in refused:
        expect_refused("link_shape", parse_link, link, origin)
        print(f"refuse={link}")


if __name__ == "__main__":
    main()
