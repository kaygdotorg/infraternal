#!/usr/bin/env python3
"""Write, or check, the private screen link vectors of contracts/private-screen.md (U9 slice P0, #902).

How to use it.
- `python3 -I contracts/vectors/private-screen/generate.py` rewrites the seven JSON files next to this script.
- `python3 -I contracts/vectors/private-screen/generate.py --check` re-derives every value in memory, compares it
  byte for byte with the files on disk, re-checks every signature claim with the reference verifier, runs the
  reference model below over every vector to confirm its expected answer, and exits non-zero on any difference.
  This is the cargo-free gate; it needs only the Python standard library.

What the files hold.
- device-v1.json: the base screen device every statement vector starts from.
- open-accept-v1.json, open-early-v1.json, open-late-v1.json: first statements of kind 3: the accepts, the
  refusals before the signature (steps 0 to 7), and the refusals from the signature on (steps 8 to 15).
- mode-v1.json: a first statement, then a later one on the same link (contract section 4).
- grant-v1.json: `browser_peer.open` request bodies with and without `purpose` (contract section 2.2).
- chunk-v1.json: muxed VideoChunk frames, receiver sequences, and credit ledgers (contract section 6).

Invariants.
- Keys, roster, deployment, target, session and binding are the ones of contracts/vectors/signed-open, derived
  from the same public labels by that directory's generate.py, which this script imports. Kind-3 statements are
  signed exactly as U12 statements are, with the same context string.
- Each negative changes one thing from a valid statement and is signed again by the key it names, so a correct
  device refuses it for that one reason. Only step 8 vectors carry a signature that does not verify.
- The reference model here (`check_open`, `check_next`, `check_grant`, `receive`, the ledgers) exists to prove
  the vectors say what the contract says. The product checks statements in Rust (P2) and decodes chunks in
  TypeScript (P5).
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SIGNED_OPEN = HERE.parent / "signed-open"
sys.dont_write_bytecode = True  # keep the checkout clean of __pycache__
sys.path.insert(0, str(SIGNED_OPEN))  # signed-open/generate.py imports composite_ref by plain name


def _load_signed_open():
    """Import signed-open/generate.py under its own name, so it cannot shadow this script."""
    spec = importlib.util.spec_from_file_location("signed_open_generate", SIGNED_OPEN / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


so = _load_signed_open()
cr = so.cr

# ---------------------------------------------------------------- contract constants

KIND_SCREEN = 3
OP = {"list": 1, "watch": 2, "control": 3}
SOURCE_KIND = {"none": 0, "display": 1, "window": 2}
TARGET_DETAIL_LEN = 10
STATEMENT_LEN = 149 + TARGET_DETAIL_LEN  # U12 fixed part with an empty os_account, then the detail
SCREEN_STREAM = 1
TAG_CREDIT = 0x14
TAG_VIDEO = 0x41
TAG_FRAGMENT = 0x45
TAG_CHUNK = 0x49
CHUNK_HEADER = 25  # u64 sequence, u64 capture_ns, u8 keyframe, u32 total, u32 offset
SCREEN_CHUNK_BYTES = 992
MAX_SEGMENT_PAYLOAD = 1024
MAX_VIDEO_BYTES = 4 * 1024 * 1024 - 42
CREDIT_PER_CHUNK = 1024
SCREEN_WINDOW_CHUNKS = 96
SCREEN_WINDOW_BYTES = SCREEN_WINDOW_CHUNKS * CREDIT_PER_CHUNK
CREDIT_EVERY_CHUNKS = 16
CREDIT_EVERY_MS = 8
HANDOFF_BOUND = 32
MAX_VIEWERS = 5
MAX_VIDEO_LINKS = 2
MAX_PICKER_LINKS = 2
DISPLAY_ID = 1
WINDOW_ID = 0x2A3B
GONE_WINDOW_ID = 0x2A3C

# ---------------------------------------------------------------- statements


def detail(op, source_kind, source_id):
    """Encode a kind-3 target_detail (contract section 3.2). No validation: negatives need bad values."""
    return bytes([op, source_kind]) + source_id.to_bytes(8, "big")


WATCH_WINDOW = detail(OP["watch"], SOURCE_KIND["window"], WINDOW_ID)


def fields(**changes):
    """The valid first statement of a watch link on the window, with `changes` applied."""
    base = so.base_fields(kind=KIND_SCREEN, os_account=b"", target_detail=WATCH_WINDOW)
    base.update(changes)
    return base


THIS_DEVICE_RECORD = {"name": "this_device", "installation_id_hex": so.TARGET.hex(), "kind": "host",
                      "owner_hex": so.ACCOUNT_A.hex(), "added_generation": 1, "retired": False, "key": None}


def base_device():
    """The screen device every vector starts from. Vectors change it only through `device_overrides`."""
    device = so.base_device()
    del device["running_sessions"]  # shells play no part on a screen link
    device["roster"].append(dict(THIS_DEVICE_RECORD))
    device["grant"] = {"purpose": "screen", "session_hex": so.SESSION.hex(), "person_hex": so.ACCOUNT_A.hex()}
    device["link"]["op"] = None  # the op of the link's first verified statement; None before it
    device["screen"] = {
        "sharing_on": True,
        "console": "unlocked",  # "unlocked", "locked" or "no_user"
        "screen_recording": True,
        "accessibility": True,
        "sources": [{"kind": "display", "id": DISPLAY_ID, "viewers": 0},
                    {"kind": "window", "id": WINDOW_ID, "viewers": 0}],
        "video_links": 0,
        "picker_links": 0,
        "live_link_sessions_hex": [],
    }
    return device


def apply_overrides(device, overrides):
    """Return a copy of `device` with each dotted name in `overrides` replaced, and `roster+` appended."""
    device = json.loads(json.dumps(device))
    for name, value in (overrides or {}).items():
        if name == "roster+":
            device["roster"].append(value)
            continue
        *path, last = name.split(".")
        target = device
        for part in path:
            target = target[part]
        target[last] = value
    return device


def accept(**extra):
    """The expected answer of a statement the device accepts."""
    return {"result": "accept", **extra}


def refuse(reason, step, **extra):
    """The expected answer of a refusal: the reason on the wire and the check step that gives it."""
    return {"result": "refuse", "reason": reason, "step": step, **extra}


class Builder:
    """Collects statement vectors and signs each statement with the key it names."""

    def __init__(self, keys):
        """Start empty; `keys` maps key names to composite keys."""
        self.keys = keys
        self.vectors = []

    def signed(self, statement_fields, signed_with="device_a", statement=None, signature=None):
        """Encode and sign a statement. Returns (statement bytes, signature bytes)."""
        statement = so.encode(statement_fields) if statement is None else statement
        if signature is None:
            signature = self.keys[signed_with].sign(so.CONTEXT, statement)
        return statement, signature

    def add(self, name, change, statement_fields, expect, signed_with="device_a", overrides=None, statement=None,
            signature=None, first=None):
        """Add one vector. `first` is (fields, overrides-free) for a mode vector's first statement."""
        vector = {"name": name, "change": change}
        if first is not None:
            first_statement, first_signature = self.signed(first)
            vector["first"] = {"statement_hex": first_statement.hex(), "signed_with": "device_a",
                               "signature_b64": so.b64(first_signature)}
        statement, signature = self.signed(statement_fields, signed_with, statement, signature)
        vector.update({"statement_hex": statement.hex(), "signed_with": signed_with,
                       "signature_b64": so.b64(signature)})
        if overrides:
            vector["device_overrides"] = overrides
        vector["expect"] = expect
        self.vectors.append(vector)


def open_vectors(keys):
    """First statements: accepts, then one refusal per step of contract section 3.3."""
    b = Builder(keys)
    list_detail = detail(OP["list"], 0, 0)
    control_window = detail(OP["control"], SOURCE_KIND["window"], WINDOW_ID)
    watch_display = detail(OP["watch"], SOURCE_KIND["display"], DISPLAY_ID)

    # Positive controls.
    b.add("watch a window", "none: the valid watch statement", fields(), accept(op=2))
    b.add("control a window", "op control", fields(target_detail=control_window), accept(op=3))
    b.add("watch a display", "source_kind display, the display's id", fields(target_detail=watch_display),
          accept(op=2))
    b.add("list", "op list, source zero", fields(target_detail=list_detail), accept(op=1))
    b.add("watch beside another link of the account", "one video link already open",
          fields(), accept(op=2), overrides={"screen.video_links": 1})
    b.add("fifth viewer", "four viewers on the window already", fields(), accept(op=2),
          overrides={"screen.sources": [{"kind": "display", "id": DISPLAY_ID, "viewers": 0},
                                        {"kind": "window", "id": WINDOW_ID, "viewers": 4}]})
    b.add("list without Accessibility", "Accessibility not granted; list needs only Screen Recording",
          fields(target_detail=list_detail), accept(op=1), overrides={"screen.accessibility": False})
    b.add("list while two video links run", "video link cap reached; pickers count apart",
          fields(target_detail=list_detail), accept(op=1), overrides={"screen.video_links": 2})

    # Step 0.
    b.add("device without a pin", "device state: no roster pin", fields(), refuse("device_unpinned", 0),
          overrides={"pinned": False})

    # Step 1: layout. Detail lengths other than 10 for kind 3, and any detail for kinds 1 and 2.
    valid = so.encode(fields())
    for length in (0, 9, 11):
        b.add(f"target_detail_len {length}", f"kind 3 with a {length}-byte target_detail",
              fields(target_detail=(WATCH_WINDOW + b"\x00")[:length]), refuse("refused", 1))
    b.add("target_detail_len 10 with 9 bytes", "length field 10, one byte missing", None, refuse("refused", 1),
          statement=valid[:-1])
    b.add("one trailing byte", "one byte appended after the detail", fields(trailing=b"\x00"),
          refuse("refused", 1))
    b.add("kind 1 with a screen detail", "kind open carrying the 10-byte detail", fields(kind=1),
          refuse("refused", 1))

    # Step 2.
    b.add("target another device", "target names another device", fields(target=so.OTHER_TARGET),
          refuse("refused", 2))

    # Step 3.
    b.add("binding from another link", "a replayed prove: another link's transcript",
          fields(binding=so.OTHER_BINDING), refuse("refused", 3))
    b.add("first statement with open_index 1", "open_index 1 when the link expects 0", fields(open_index=1),
          refuse("refused", 3))

    # Step 4: the grant.
    b.add("kind 3 on a terminal grant", "the grant is a terminal open",
          fields(), refuse("refused", 4),
          overrides={"grant": {"purpose": "terminal", "kind": "open", "session_hex": so.SESSION.hex(),
                               "account_hex": so.ACCOUNT_A.hex(), "os_account": ""}})
    b.add("kind 1 on a screen grant", "kind open, os_account empty, no detail",
          so.base_fields(os_account=b""), refuse("refused", 4))
    b.add("kind 2 on a screen grant", "kind attach, no detail",
          so.base_fields(kind=2, os_account=b""), refuse("refused", 4))
    b.add("session another session", "session differs from the grant", fields(session=so.OTHER_SESSION),
          refuse("refused", 4))
    b.add("account another person", "account b, signed by b's device; the grant names a",
          fields(account=so.ACCOUNT_B, signer=so.roster_entry("device_b")["id"]), refuse("permission", 4),
          signed_with="device_b")

    # Step 5: os_account and target_detail values.
    b.add("os_account not empty", "os_account dev", fields(os_account=b"dev"), refuse("refused", 5))
    for op in (0, 4, 255):
        b.add(f"op {op}", f"op {op}", fields(target_detail=detail(op, SOURCE_KIND["window"], WINDOW_ID)),
              refuse("refused", 5))
    for source_kind in (0, 3):
        b.add(f"watch with source_kind {source_kind}", f"op watch, source_kind {source_kind}",
              fields(target_detail=detail(OP["watch"], source_kind, WINDOW_ID)), refuse("refused", 5))
    b.add("list with a source kind", "op list, source_kind window, source_id 0",
          fields(target_detail=detail(OP["list"], SOURCE_KIND["window"], 0)), refuse("refused", 5))
    b.add("list with a source id", "op list, source_kind 0, source_id of the window",
          fields(target_detail=detail(OP["list"], 0, WINDOW_ID)), refuse("refused", 5))

    # Step 6: the signer, as U12.
    b.add("signer retired", "signer is a retired device of account a",
          fields(signer=so.roster_entry("device_a_retired")["id"]), refuse("signer_unknown", 6),
          signed_with="device_a_retired")
    b.add("signer unknown and behind", "signer not in the roster, signer_generation above the head",
          fields(signer=so.UNLISTED_SIGNER, signer_generation=so.ROSTER_HEAD + 1), refuse("roster_behind", 6),
          signed_with="unlisted")
    b.add("signer is a host record", "signer names a host record of account a",
          fields(signer=so.roster_entry("host_a")["id"]), refuse("signer_unknown", 6), signed_with="host_a")

    # Step 7: the owner of this device.
    b.add("account does not own this device", "grant and signer are account b; this device is a's",
          fields(account=so.ACCOUNT_B, signer=so.roster_entry("device_b")["id"]), refuse("permission", 7),
          signed_with="device_b", overrides={"grant.person_hex": so.ACCOUNT_B.hex()})

    # Step 8: the signature, under every refusing device state, so no state leaks before it.
    statement = so.encode(fields())
    good = keys["device_a"].sign(so.CONTEXT, statement)
    bad = so.flip_bit(good, len(good) - 1)
    state_cases = [
        ("", None),
        (", sharing off", {"screen.sharing_on": False}),
        (", screen locked", {"screen.console": "locked"}),
        (", no console user", {"screen.console": "no_user"}),
        (", no Screen Recording", {"screen.screen_recording": False}),
        (", window gone", {"screen.sources": [{"kind": "display", "id": DISPLAY_ID, "viewers": 0}]}),
        (", five viewers", {"screen.sources": [{"kind": "window", "id": WINDOW_ID, "viewers": 5}]}),
        (", two video links", {"screen.video_links": 2}),
        (", session in use", {"screen.live_link_sessions_hex": [so.SESSION.hex()]}),
    ]
    for suffix, overrides in state_cases:
        b.add(f"bad signature{suffix}", f"last Ed25519 byte flipped{suffix}", None, refuse("refused", 8),
              overrides=overrides, statement=statement, signature=bad)
    b.add("signed with device b's key", "device b's key over a statement naming device a",
          fields(), refuse("refused", 8), signed_with="device_b")

    # Step 9 onward: device state, only after the signature.
    b.add("session in use by another link", "another live link proved this session", fields(),
          refuse("refused", 9), overrides={"screen.live_link_sessions_hex": [so.SESSION.hex()]})
    b.add("sharing off", "Screen sharing is off", fields(), refuse("screen_off", 10),
          overrides={"screen.sharing_on": False})
    b.add("list while sharing is off", "op list, Screen sharing off", fields(target_detail=list_detail),
          refuse("screen_off", 10), overrides={"screen.sharing_on": False})
    b.add("screen locked", "console locked", fields(), refuse("screen_locked", 11),
          overrides={"screen.console": "locked"})
    b.add("no console user", "nobody signed in", fields(), refuse("screen_locked", 11),
          overrides={"screen.console": "no_user"})
    b.add("no Screen Recording", "Screen Recording not granted", fields(), refuse("os_permission", 12),
          overrides={"screen.screen_recording": False})
    b.add("control without Accessibility", "op control, Accessibility not granted",
          fields(target_detail=control_window), refuse("os_permission", 12),
          overrides={"screen.accessibility": False})
    b.add("window gone", "the window is not listed now",
          fields(target_detail=detail(OP["watch"], SOURCE_KIND["window"], GONE_WINDOW_ID)),
          refuse("source_gone", 13))
    b.add("display id as a window", "source_kind window with the display's id",
          fields(target_detail=detail(OP["watch"], SOURCE_KIND["window"], DISPLAY_ID)),
          refuse("source_gone", 13))
    b.add("sixth viewer", "five viewers on the window already", fields(), refuse("viewers_full", 14),
          overrides={"screen.sources": [{"kind": "window", "id": WINDOW_ID, "viewers": 5}]})
    b.add("third video link", "two video links already open", fields(), refuse("unavailable", 15),
          overrides={"screen.video_links": 2})
    b.add("third picker link", "two picker links already open", fields(target_detail=list_detail),
          refuse("unavailable", 15), overrides={"screen.picker_links": 2})
    return b.vectors


def mode_vectors(keys):
    """A first statement, then a later one on the same link (contract section 4)."""
    b = Builder(keys)
    watch = fields()
    control = fields(target_detail=detail(OP["control"], SOURCE_KIND["window"], WINDOW_ID))
    picker = fields(target_detail=detail(OP["list"], 0, 0))
    after = {"link.next_open_index": 1}

    def later(base, **changes):
        """The next statement on a link: index 1 plus `changes`."""
        out = dict(base, open_index=1)
        out.update(changes)
        return out

    def link(op, extra=None):
        """Device overrides for a link whose first statement had `op`."""
        return {**after, "link.op": op, **(extra or {})}

    control_detail = control["target_detail"]
    changed = so.encode(later(watch, target_detail=control_detail))
    changed_signature = keys["device_a"].sign(so.CONTEXT, changed)
    b.add("watch to control", "op 2 then 3", later(watch, target_detail=control_detail),
          accept(op=3, link="stays"), first=watch, overrides=link(2))
    b.add("control to watch", "op 3 then 2", later(control, target_detail=WATCH_WINDOW),
          accept(op=2, link="stays", released="controller lease and held input, if held"), first=control,
          overrides=link(3))
    b.add("watch to control without Accessibility", "op 2 then 3, Accessibility missing",
          later(watch, target_detail=control_detail), refuse("os_permission", 12, link="stays", op=2),
          first=watch, overrides=link(2, {"screen.accessibility": False}))
    b.add("watch to control, sharing turned off", "op 2 then 3, Screen sharing off since the first",
          later(watch, target_detail=control_detail), refuse("screen_off", 10, link="stays", op=2),
          first=watch, overrides=link(2, {"screen.sharing_on": False}))
    b.add("control to watch while locked", "op 3 then 2, screen locked: 3 to 2 runs no live check",
          later(control, target_detail=WATCH_WINDOW), accept(op=2, link="stays",
                                                             released="controller lease and held input, if held"),
          first=control, overrides=link(3, {"screen.console": "locked"}))
    b.add("watch to control at the video cap", "op 2 then 3 with two video links: the caps do not apply",
          later(watch, target_detail=control_detail), accept(op=3, link="stays"), first=watch,
          overrides=link(2, {"screen.video_links": 2}))
    b.add("watch to watch", "op 2 then 2", later(watch), refuse("refused", 5, link="ends"), first=watch,
          overrides=link(2))
    b.add("control to control", "op 3 then 3", later(control), refuse("refused", 5, link="ends"),
          first=control, overrides=link(3))
    b.add("list to watch", "op 1 then 2", later(picker, target_detail=WATCH_WINDOW),
          refuse("refused", 5, link="ends"), first=picker, overrides=link(1))
    b.add("watch to list", "op 2 then 1", later(watch, target_detail=detail(OP["list"], 0, 0)),
          refuse("refused", 5, link="ends"), first=watch, overrides=link(2))
    b.add("another source", "op 2 then 3 on the display",
          later(watch, target_detail=detail(OP["control"], SOURCE_KIND["display"], DISPLAY_ID)),
          refuse("refused", 5, link="ends"), first=watch, overrides=link(2))
    b.add("another source id", "op 2 then 3 on another window",
          later(watch, target_detail=detail(OP["control"], SOURCE_KIND["window"], GONE_WINDOW_ID)),
          refuse("refused", 5, link="ends"), first=watch, overrides=link(2))
    b.add("another signer", "op 2 then 3 signed by another device of a",
          later(watch, target_detail=control_detail, signer=so.roster_entry("device_a2")["id"]),
          refuse("refused", 5, link="ends"), signed_with="device_a2", first=watch, overrides=link(2))
    b.add("another session", "op 2 then 3 naming another session",
          later(watch, target_detail=control_detail, session=so.OTHER_SESSION),
          refuse("refused", 4, link="ends"), first=watch, overrides=link(2))
    b.add("index not rising", "a second statement with open_index 0", dict(watch, target_detail=control_detail),
          refuse("refused", 3, link="ends"), first=watch, overrides=link(2))
    b.add("bad signature on a change", "op 2 then 3, last signature byte flipped", None,
          refuse("refused", 8, link="ends"), first=watch, overrides=link(2),
          statement=changed, signature=so.flip_bit(changed_signature, len(changed_signature) - 1))
    return b.vectors


# ---------------------------------------------------------------- reference model of section 3.3 and 4


def parse(statement):
    """Split a statement by the U12 layout, with the kind-3 detail rule of step 1. None when it breaks the layout."""
    if len(statement) < 149 or statement[:4] != so.MARKER:
        return None
    kind, binding_kind = statement[4], statement[5]
    if kind not in (1, 2, 3) or binding_kind not in (1, 2):
        return None
    n = statement[146]
    if n > so.MAX_OS_ACCOUNT or len(statement) < 149 + n:
        return None
    os_account = statement[147:147 + n]
    if os_account and not (os_account[:1] in b"abcdefghijklmnopqrstuvwxyz_"
                           and all(c in b"abcdefghijklmnopqrstuvwxyz0123456789_-" for c in os_account)):
        return None
    m = int.from_bytes(statement[147 + n:149 + n], "big")
    if m != (TARGET_DETAIL_LEN if kind == KIND_SCREEN else 0) or len(statement) != 149 + n + m:
        return None
    return {"kind": kind, "binding_kind": binding_kind, "deployment": statement[6:38], "signer": statement[38:54],
            "signer_generation": int.from_bytes(statement[54:62], "big"), "account": statement[62:78],
            "target": statement[78:94], "session": statement[94:110],
            "open_index": int.from_bytes(statement[110:114], "big"), "binding": statement[114:146],
            "os_account": os_account, "detail": statement[149 + n:]}


def decode_detail(raw):
    """Decode a kind-3 detail by section 3.2. Returns (op, source_kind, source_id) or None."""
    op, source_kind, source_id = raw[0], raw[1], int.from_bytes(raw[2:10], "big")
    if op == OP["list"]:
        return (op, 0, 0) if source_kind == 0 and source_id == 0 else None
    if op in (OP["watch"], OP["control"]) and source_kind in (1, 2):
        return op, source_kind, source_id
    return None


def check_through_signature(device, statement, signature, keys, first=None):
    """Steps 0 to 8 for a first statement, or a later one when `first` (the parsed first statement) is given.
    Returns (None, parsed, decoded detail) when they pass, else (refusal, None, None)."""
    if not device["pinned"]:
        return refuse("device_unpinned", 0), None, None
    s = parse(statement)
    if s is None:
        return refuse("refused", 1), None, None
    if s["deployment"].hex() != device["deployment_hex"] or s["target"].hex() != device["installation_id_hex"]:
        return refuse("refused", 2), None, None
    link = device["link"]
    if (s["binding_kind"] != so.BINDING_KIND[link["binding_kind"]] or s["binding"].hex() != link["binding_hex"]
            or s["open_index"] != link["next_open_index"]):
        return refuse("refused", 3), None, None
    grant = device["grant"]
    screen_grant = grant.get("purpose") == "screen"
    if (s["kind"] == KIND_SCREEN) != screen_grant or s["session"].hex() != grant["session_hex"]:
        return refuse("refused", 4), None, None
    if s["account"].hex() != grant["person_hex"]:
        return refuse("permission", 4), None, None
    d = decode_detail(s["detail"])
    if s["os_account"] or d is None:
        return refuse("refused", 5), None, None
    if first is not None:
        f, fd = first
        allowed = {(2, 3), (3, 2)}
        same = (fd[1:] == d[1:] and f["signer"] == s["signer"] and f["account"] == s["account"]
                and f["session"] == s["session"])
        if (fd[0], d[0]) not in allowed or not same:
            return refuse("refused", 5), None, None
    entry = next((e for e in device["roster"] if e["installation_id_hex"] == s["signer"].hex()), None)
    if entry is not None and entry["retired"]:
        return refuse("signer_unknown", 6), None, None
    if entry is None:
        behind = s["signer_generation"] > device["roster_head"]
        return refuse("roster_behind" if behind else "signer_unknown", 6), None, None
    if entry["kind"] != "device":
        return refuse("signer_unknown", 6), None, None
    if entry["owner_hex"] != s["account"].hex():
        return refuse("permission", 6), None, None
    me = next((e for e in device["roster"] if e["installation_id_hex"] == device["installation_id_hex"]), None)
    if me is None or me["owner_hex"] != s["account"].hex():
        return refuse("permission", 7), None, None
    if not cr.composite_verify(keys[entry["key"]].public, so.CONTEXT, statement, signature):
        return refuse("refused", 8), None, None
    return None, s, d


def live_checks(device, d, steps):
    """Steps 10 to 15 for a decoded detail, limited to `steps`. Returns a refusal or None."""
    op, source_kind, source_id = d
    screen = device["screen"]
    if 10 in steps and not screen["sharing_on"]:
        return refuse("screen_off", 10)
    if 11 in steps and screen["console"] != "unlocked":
        return refuse("screen_locked", 11)
    if 12 in steps and (not screen["screen_recording"] or (op == OP["control"] and not screen["accessibility"])):
        return refuse("os_permission", 12)
    source = next((x for x in screen["sources"]
                   if SOURCE_KIND[x["kind"]] == source_kind and x["id"] == source_id), None)
    if 13 in steps and op != OP["list"] and source is None:
        return refuse("source_gone", 13)
    if 14 in steps and op != OP["list"] and source["viewers"] >= MAX_VIEWERS:
        return refuse("viewers_full", 14)
    if 15 in steps:
        full = (screen["picker_links"] >= MAX_PICKER_LINKS if op == OP["list"]
                else screen["video_links"] >= MAX_VIDEO_LINKS)
        if full:
            return refuse("unavailable", 15)
    return None


def check_open(device, statement, signature, keys):
    """The device's answer to a link's first statement (section 3.3)."""
    refusal, s, d = check_through_signature(device, statement, signature, keys)
    if refusal:
        return refusal
    if s["session"].hex() in device["screen"]["live_link_sessions_hex"]:
        return refuse("refused", 9)
    return live_checks(device, d, range(10, 16)) or accept(op=d[0])


def check_next(device, first_statement, statement, signature, keys):
    """The device's answer to a later statement on a link whose first statement was `first_statement`
    (section 4): steps 0 to 8 end the link, a failed live check on 2 to 3 keeps it."""
    first = parse(first_statement)
    first_detail = decode_detail(first["detail"])
    if device["link"]["op"] != first_detail[0]:
        raise ValueError("vector link.op does not match its first statement")
    refusal, s, d = check_through_signature(device, statement, signature, keys, first=(first, first_detail))
    if refusal:
        return {**refusal, "link": "ends"}
    if d[0] == OP["control"]:
        refusal = live_checks(device, d, range(10, 14))
        if refusal:
            return {**refusal, "link": "stays", "op": OP["watch"]}
        return accept(op=3, link="stays")
    return accept(op=2, link="stays", released="controller lease and held input, if held")


# ---------------------------------------------------------------- grants (section 2.2)

TERMINAL_GRANT = {
    "person": "6f1c2d3e-0000-4000-8000-00000000000a", "session": "6f1c2d3e-0000-4000-8000-000000000001",
    "opens": True, "account": "dev", "login": {"any_account": False, "accounts": ["dev"], "own_username": None},
    "browser_wg": base64.b64encode(so.label_bytes("browser wg key", 32)).decode(),
    "target_host": "6f1c2d3e-0000-4000-8000-0000000000d1",
    "pair_token": base64.b64encode(so.label_bytes("pair token", 16)).decode(),
    "browser_ipv4": "100.96.0.2", "node_ipv4": "100.96.0.1",
}
SCREEN_ONLY = ("purpose", "person", "session", "browser_wg", "target_host", "pair_token", "browser_ipv4",
               "node_ipv4")
TERMINAL_ONLY = ("opens", "account", "login")
TERMINAL_REQUIRED = ("person", "session", "opens", "login", "browser_wg", "target_host", "pair_token",
                     "browser_ipv4", "node_ipv4")


def screen_grant(**changes):
    """A valid screen grant with `changes` applied (a value of None removes the member)."""
    out = {k: v for k, v in TERMINAL_GRANT.items() if k not in TERMINAL_ONLY}
    out = {"purpose": "screen", **out}
    for key, value in changes.items():
        if value is None:
            out.pop(key, None)
        else:
            out[key] = value
    return out


def check_grant(text):
    """Model of section 2.2: the purpose the device reserves a link for, or a refusal."""
    pairs_seen = []

    def no_duplicates(pairs):
        """Refuse duplicate members, as the device's decoder does."""
        names = [k for k, _ in pairs]
        if len(names) != len(set(names)):
            pairs_seen.append("duplicate")
        return dict(pairs)

    request = json.loads(text, object_pairs_hook=no_duplicates)
    if pairs_seen:
        return {"result": "refuse"}
    purpose = request.get("purpose", "terminal")
    if purpose == "screen":
        ok = set(request) == set(SCREEN_ONLY)
    elif purpose == "terminal":
        known = set(TERMINAL_REQUIRED) | {"account", "purpose"}
        ok = set(TERMINAL_REQUIRED) <= set(request) <= known
    else:
        ok = False
    return {"result": "accept", "purpose": purpose} if ok else {"result": "refuse"}


def grant_vectors():
    """browser_peer.open bodies: today's terminal grant, the same with purpose, screen grants, refusals."""
    out = []

    def add(name, request, expect, text=None):
        """Add one grant vector; `text` overrides the serialized request (for duplicate members)."""
        text = json.dumps(request, separators=(",", ":")) if text is None else text
        out.append({"name": name, "request_json": text, "expect": expect})

    terminal = dict(TERMINAL_GRANT)
    add("terminal grant without purpose", terminal, {"result": "accept", "purpose": "terminal"})
    add("terminal grant with purpose terminal", {"purpose": "terminal", **terminal},
        {"result": "accept", "purpose": "terminal"})
    add("terminal grant on the execution account", {k: v for k, v in terminal.items() if k != "account"},
        {"result": "accept", "purpose": "terminal"})
    add("screen grant", screen_grant(), {"result": "accept", "purpose": "screen"})
    for member in TERMINAL_ONLY:
        add(f"screen grant with {member}", screen_grant(**{member: TERMINAL_GRANT[member]}), {"result": "refuse"})
    add("screen grant without purpose", screen_grant(purpose=None), {"result": "refuse"})
    add("screen grant without session", screen_grant(session=None), {"result": "refuse"})
    add("terminal fields with purpose screen", {"purpose": "screen", **terminal}, {"result": "refuse"})
    add("terminal grant without opens", {k: v for k, v in terminal.items() if k != "opens"}, {"result": "refuse"})
    for bad in ("Screen", "video", "", None, 3):
        add(f"purpose {json.dumps(bad)}", screen_grant(purpose=None) | {"purpose": bad}, {"result": "refuse"})
    add("unknown member", screen_grant(source_id=WINDOW_ID), {"result": "refuse"})
    body = json.dumps(screen_grant(), separators=(",", ":"))
    add("purpose twice", None, {"result": "refuse"}, text=body[:-1] + ',"purpose":"terminal"}')
    return out


# ---------------------------------------------------------------- chunks and credit (section 6)


def varint(value):
    """Unsigned LEB128, shortest form (wire.md section 2)."""
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def read_varint(data, at):
    """Read a shortest-form LEB128 at `at`. Returns (value, next offset)."""
    value = shift = 0
    while True:
        byte = data[at]
        value |= (byte & 0x7F) << shift
        at += 1
        if not byte & 0x80:
            if byte == 0 and shift:
                raise ValueError("non-canonical varint")
            return value, at
        shift += 7


def muxed(stream, tag, body):
    """A leg-A frame on a mux stream: varint stream id, varint length, type, body."""
    return varint(stream) + varint(1 + len(body)) + bytes([tag]) + body


def chunk_frame(sequence, capture_ns, keyframe, total, offset, data, stream=SCREEN_STREAM, tag=TAG_CHUNK):
    """Encode one VideoChunk muxed on `stream`. No validation: negatives need bad values."""
    body = (sequence.to_bytes(8, "little") + capture_ns.to_bytes(8, "little") + bytes([keyframe])
            + total.to_bytes(4, "little") + offset.to_bytes(4, "little") + data)
    return muxed(stream, tag, body)


def unit_bytes(sequence, length):
    """Deterministic unit contents from a public label."""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"infraternal private-screen unit {sequence} {counter}".encode()).digest()
        counter += 1
    return out[:length]


def chunk_unit(sequence, capture_ns, keyframe, data):
    """Split a unit into its muxed VideoChunk frames at the 992-byte stride."""
    return [chunk_frame(sequence, capture_ns, keyframe, len(data), offset,
                        data[offset:offset + SCREEN_CHUNK_BYTES])
            for offset in range(0, len(data), SCREEN_CHUNK_BYTES)]


def receive(frames):
    """Model of the viewer's section 6.1 rules over muxed frames on a screen link.
    Returns {"units": [...]} or {"units": [...], "ends_at": index} when the stream must end."""
    units, current, last_sequence, waiting_for_key = [], None, 0, False
    for index, raw in enumerate(frames):
        stream, at = read_varint(raw, 0)
        length, at = read_varint(raw, at)
        if stream != SCREEN_STREAM or len(raw) - at != length or raw[at] != TAG_CHUNK:
            return {"units": units, "ends_at": index}
        body = raw[at + 1:]
        if len(body) < CHUNK_HEADER:
            return {"units": units, "ends_at": index}
        sequence = int.from_bytes(body[0:8], "little")
        capture_ns = int.from_bytes(body[8:16], "little")
        keyframe = body[16]
        total = int.from_bytes(body[17:21], "little")
        offset = int.from_bytes(body[21:25], "little")
        data = body[25:]
        header = (sequence, capture_ns, keyframe, total)
        if keyframe not in (0, 1) or not 1 <= total <= MAX_VIDEO_BYTES:
            return {"units": units, "ends_at": index}
        if current is None:
            if offset != 0 or sequence <= last_sequence:
                return {"units": units, "ends_at": index}
            current = {"header": header, "data": b""}
        elif header != current["header"] or offset != len(current["data"]):
            return {"units": units, "ends_at": index}
        if len(data) != min(SCREEN_CHUNK_BYTES, total - offset):
            return {"units": units, "ends_at": index}
        current["data"] += data
        if len(current["data"]) == total:
            skipped = sequence != last_sequence + 1 and last_sequence != 0
            if skipped:
                waiting_for_key = True
            if keyframe:
                waiting_for_key = False
            units.append({"sequence": sequence, "keyframe": bool(keyframe), "bytes": total,
                          "sha256": hashlib.sha256(current["data"]).hexdigest(),
                          "decoded": not waiting_for_key})
            last_sequence, current = sequence, None
    return {"units": units} if current is None else {"units": units, "incomplete": True}


def device_ledger(ops):
    """Model of section 6.2 on the device. Each op is {"credit": n} or {"send": k}; the result lists, per op,
    the chunks sent and the balance after, or a close with 4414."""
    balance, steps = 0, []
    for op in ops:
        if "credit" in op:
            n = op["credit"]
            if n == 0 or n % CREDIT_PER_CHUNK:
                steps.append({"close": 4414})
                return steps
            balance = min(balance + n, SCREEN_WINDOW_BYTES)
            steps.append({"balance": balance})
        else:
            sent = min(op["send"], balance // CREDIT_PER_CHUNK)
            balance -= sent * CREDIT_PER_CHUNK
            steps.append({"sent": sent, "balance": balance})
    return steps


def viewer_ledger(events):
    """Model of the viewer's credit return (section 6.2). Events are time-ordered dicts with `t_ms` and one of
    "chunk", "tick", "handoff_full" (true/false). Returns the Credit frames sent as {"t_ms", "credit"}."""
    owed, oldest, full, sent = 0, None, False, []

    def flush(t):
        """Send everything owed now."""
        nonlocal owed, oldest
        if owed:
            sent.append({"t_ms": t, "credit": owed})
        owed, oldest = 0, None

    for event in events:
        t = event["t_ms"]
        if not full and oldest is not None and t - oldest >= CREDIT_EVERY_MS:
            flush(oldest + CREDIT_EVERY_MS)
        if "handoff_full" in event:
            full = event["handoff_full"]
            if not full:
                flush(t)
        elif "chunk" in event:
            owed += CREDIT_PER_CHUNK
            if oldest is None:
                oldest = t
            if not full and owed >= CREDIT_EVERY_CHUNKS * CREDIT_PER_CHUNK:
                flush(t)
    return sent


def chunk_vectors():
    """Encoded units, receiver sequences and credit ledgers."""
    encoded = []
    for sequence, length, keyframe in ((1, 1, 1), (2, 991, 0), (3, 992, 0), (4, 993, 0), (5, 1984, 0),
                                       (6, 2977, 1)):
        data = unit_bytes(sequence, length)
        frames = chunk_unit(sequence, 1_000_000 * sequence, keyframe, data)
        encoded.append({"sequence": sequence, "capture_ns": 1_000_000 * sequence, "keyframe": keyframe,
                        "unit_sha256": hashlib.sha256(data).hexdigest(), "total": length,
                        "frames_hex": [f.hex() for f in frames], "frame_lengths": [len(f) for f in frames]})

    def frames_of(sequence, length, keyframe=0, capture_ns=None):
        """Muxed frames of a unit, for receiver sequences."""
        return chunk_unit(sequence, capture_ns or 1_000_000 * sequence, keyframe, unit_bytes(sequence, length))

    key = frames_of(1, 2500, 1)
    delta = frames_of(2, 1500)
    k1 = unit_bytes(1, 2500)
    receivers = []

    def rx(name, frames, change, ends_at=None, decoded=None):
        """Add one receiver sequence. `ends_at` (the frame that ends the stream) and `decoded` (per completed
        unit) are written by hand here; the model must agree, or the build stops."""
        expect = receive(frames)
        if expect.get("ends_at") != ends_at:
            raise AssertionError(f"receiver {name}: model ends at {expect.get('ends_at')}, expected {ends_at}")
        if decoded is not None and [u["decoded"] for u in expect["units"]] != decoded:
            raise AssertionError(f"receiver {name}: model decodes {expect['units']}, expected {decoded}")
        receivers.append({"name": name, "change": change, "frames_hex": [f.hex() for f in frames],
                          "expect": expect})

    rx("keyframe then delta", key + delta, "none", decoded=[True, True])
    rx("sequence jump to a delta", key + frames_of(4, 10), "sequence 1 then 4, a delta: discarded until keyframe",
       decoded=[True, False])
    rx("sequence jump to a keyframe", key + frames_of(4, 10) + frames_of(7, 10, 1),
       "a skipped delta, then a keyframe decodes again", decoded=[True, False, True])
    rx("falling offset", [key[0], key[1], key[1]], "the second chunk repeated", ends_at=2)
    rx("skipped offset", [key[0], key[2]], "offset 1984 after offset 0", ends_at=1)
    rx("chunk too long", [chunk_frame(1, 1, 1, 2500, 0, k1[:993])], "993 bytes in a non-final chunk", ends_at=0)
    rx("chunk too short", [chunk_frame(1, 1, 1, 2500, 0, k1[:991])], "991 bytes in a non-final chunk", ends_at=0)
    rx("offset not on the stride", [chunk_frame(1, 1, 1, 2500, 0, k1[:992]),
                                    chunk_frame(1, 1, 1, 2500, 1000, k1[1000:1992])], "offset 1000", ends_at=1)
    rx("keyframe flag changes mid-unit", [key[0], chunk_frame(1, 1_000_000, 0, 2500, 992, k1[992:1984])],
       "second chunk says delta", ends_at=1)
    rx("total changes mid-unit", [key[0], chunk_frame(1, 1_000_000, 1, 2501, 992, k1[992:1984])], "total 2501",
       ends_at=1)
    rx("capture time changes mid-unit", [key[0], chunk_frame(1, 2, 1, 2500, 992, k1[992:1984])], "capture_ns 2",
       ends_at=1)
    rx("new unit before the last completes", [key[0]] + delta, "sequence 2 starts at offset 0 mid-unit", ends_at=1)
    rx("sequence repeats", key + frames_of(1, 10, 1), "a second unit with sequence 1", ends_at=3)
    rx("sequence falls", frames_of(5, 10, 1) + frames_of(4, 10, 1), "sequence 5 then 4", ends_at=1)
    rx("first chunk at a later offset", [key[1]], "a unit starting at offset 992", ends_at=0)
    rx("total zero", [chunk_frame(1, 1, 1, 0, 0, b"")], "total 0", ends_at=0)
    rx("total over the video limit", [chunk_frame(1, 1, 1, MAX_VIDEO_BYTES + 1, 0, k1[:992])],
       "total 4 MiB - 41", ends_at=0)
    rx("keyframe byte 2", [chunk_frame(1, 1, 2, 10, 0, k1[:10])], "keyframe 2", ends_at=0)
    rx("chunk on stream 3", [chunk_frame(1, 1, 1, 10, 0, k1[:10], stream=3)], "stream id 3", ends_at=0)
    rx("VideoFragment on a screen link", [muxed(SCREEN_STREAM, TAG_FRAGMENT, bytes(16) + k1[:30])], "type 0x45",
       ends_at=0)
    rx("Video on a screen link", [muxed(SCREEN_STREAM, TAG_VIDEO, bytes(17) + k1[:30])], "type 0x41", ends_at=0)

    device = []
    window = SCREEN_WINDOW_BYTES
    keyframe_ops = [{"credit": window}, {"send": 252}] + [{"credit": 16 * 1024}, {"send": 252}] * 10
    keyframe_expect = [{"balance": window}, {"sent": 96, "balance": 0}] + [{"balance": 16384},
                                                                           {"sent": 16, "balance": 0}] * 10
    for name, ops, expect in (
        ("first credit sets the window", [{"credit": window}, {"send": 200}],
         [{"balance": window}, {"sent": 96, "balance": 0}]),
        ("a 16 MiB grant is clamped to the window", [{"credit": 16 * 1024 * 1024}, {"send": 500}],
         [{"balance": window}, {"sent": 96, "balance": 0}]),
        ("a 252-chunk keyframe flows on returned credit", keyframe_ops, keyframe_expect),
        ("credit added on a full balance is dropped", [{"credit": window}, {"credit": 16 * 1024}, {"send": 97}],
         [{"balance": window}, {"balance": window}, {"sent": 96, "balance": 0}]),
        ("credit not a multiple of 1024", [{"credit": window}, {"send": 1}, {"credit": 1000}],
         [{"balance": window}, {"sent": 1, "balance": window - 1024}, {"close": 4414}]),
        ("credit of zero", [{"credit": 0}], [{"close": 4414}]),
    ):
        if device_ledger(ops) != expect:
            raise AssertionError(f"device ledger {name}: model gives {device_ledger(ops)}")
        device.append({"name": name, "ops": ops, "expect": expect})

    viewer = []
    burst = [{"t_ms": 0, "chunk": True}] * 40 + [{"t_ms": 10, "tick": True}]
    trickle = [{"t_ms": t, "chunk": True} for t in (0, 3, 6, 9, 20)] + [{"t_ms": 40, "tick": True}]
    withheld = ([{"t_ms": 0, "chunk": True}] * 4 + [{"t_ms": 1, "handoff_full": True}]
                + [{"t_ms": t, "chunk": True} for t in range(2, 42)] + [{"t_ms": 50, "handoff_full": False}])
    for name, events, expect in (
        ("a burst of 40 chunks", burst,
         [{"t_ms": 0, "credit": 16384}, {"t_ms": 0, "credit": 16384}, {"t_ms": 8, "credit": 8192}]),
        ("chunks spread in time", trickle,
         [{"t_ms": 8, "credit": 3072}, {"t_ms": 17, "credit": 1024}, {"t_ms": 28, "credit": 1024}]),
        ("withheld while the handoff is full, then flushed in one frame", withheld, [{"t_ms": 50, "credit": 45056}]),
    ):
        if viewer_ledger(events) != expect:
            raise AssertionError(f"viewer ledger {name}: model gives {viewer_ledger(events)}")
        viewer.append({"name": name, "events": events, "expect": expect})

    longest = max(n for e in encoded for n in e["frame_lengths"])
    return {
        "about": ("VideoChunk (0x49) frames muxed on stream 1, receiver rules, and credit ledgers "
                  "(contracts/private-screen.md section 6). Units are SHA-512 streams of public labels."),
        "constants": {"screen_stream": SCREEN_STREAM, "type": TAG_CHUNK, "header_bytes": CHUNK_HEADER,
                      "screen_chunk_bytes": SCREEN_CHUNK_BYTES, "max_segment_payload": MAX_SEGMENT_PAYLOAD,
                      "longest_frame": longest, "max_video_bytes": MAX_VIDEO_BYTES,
                      "credit_per_chunk": CREDIT_PER_CHUNK, "screen_window_chunks": SCREEN_WINDOW_CHUNKS,
                      "screen_window_bytes": SCREEN_WINDOW_BYTES, "credit_every_chunks": CREDIT_EVERY_CHUNKS,
                      "credit_every_ms": CREDIT_EVERY_MS},
        "encoded": encoded,
        "receivers": receivers,
        "device_credit": device,
        "viewer_credit": viewer,
    }


# ---------------------------------------------------------------- documents


def make_keys():
    """The signed-open keys plus one more device of account a, for the 'another signer' mode change."""
    keys = so.make_keys()
    keys["device_a2"] = cr.CompositeKey(so.label_bytes("key device_a2", 64))
    return keys


DEVICE_A2 = {"name": "device_a2", "id": so.label_bytes("device a2", 16), "kind": "device", "owner": so.ACCOUNT_A,
             "added_generation": 5, "retired": False, "key": "device_a2"}
so.ROSTER.append(DEVICE_A2)


def build():
    """Build the seven documents in memory. Returns ({file name: JSON text}, keys)."""
    keys = make_keys()
    first_statements = open_vectors(keys)
    accepted = [v for v in first_statements if v["expect"]["result"] == "accept"]
    early = [v for v in first_statements if v["expect"].get("step", 99) <= 7]
    late = [v for v in first_statements if 8 <= v["expect"].get("step", -1)]
    assert len(accepted) + len(early) + len(late) == len(first_statements)
    device = {
        "about": ("Private screen link vectors, U9 slice P0 (#902, contracts/private-screen.md). Keys, roster, "
                  "deployment, target, session and binding are those of contracts/vectors/signed-open (same "
                  "labels), plus device_a2. Made with contracts/vectors/private-screen/generate.py (Python "
                  "standard library only). Fields named *_hex are lowercase hex, *_b64 standard padded base64."),
        "context": so.CONTEXT.decode(),
        "keys": {name: {"seeds_hex": so.label_bytes("key " + name, 64).hex(), "public_b64": so.b64(k.public)}
                 for name, k in keys.items()},
        "unlisted_signer_hex": so.UNLISTED_SIGNER.hex(),
        "device": base_device(),
        "overrides": ("A vector's device_overrides replaces the named fields of `device` before the check. A dotted "
                      "name reaches into an object (screen.sharing_on). `roster+` appends one roster entry. "
                      "`link.op` is the op of the link's first verified statement; mode vectors set it with "
                      "`link.next_open_index` 1."),
        "steps": ("expect.step numbers the checks of contracts/private-screen.md section 3.3: 0 to 8 as U12 with the "
                  "kind-3 changes, 9 duplicate session, 10 screen_off, 11 screen_locked, 12 os_permission, "
                  "13 source_gone, 14 viewers_full, 15 link caps."),
    }
    docs = {
        "device-v1.json": device,
        "open-accept-v1.json": {"about": "First statements of kind 3 a device accepts. Start from device-v1.json.",
                                "vectors": accepted},
        "open-early-v1.json": {"about": ("First statements refused at steps 0 to 7, before the signature and before "
                                         "any device state. Start from device-v1.json."), "vectors": early},
        "open-late-v1.json": {"about": ("First statements refused at steps 8 to 15: the signature, then device "
                                        "state. Start from device-v1.json."), "vectors": late},
        "mode-v1.json": {"about": ("A verified first statement (`first`), then a later one on the same link. "
                                   "expect.link says whether the link survives; expect.op is the link's op after."),
                         "vectors": mode_vectors(keys)},
        "grant-v1.json": {"about": ("browser_peer.open request bodies (contracts/private-screen.md section 2.2). "
                                    "expect.purpose is the link the device reserves."),
                          "vectors": grant_vectors()},
        "chunk-v1.json": chunk_vectors(),
    }
    return {name: json.dumps(doc, indent=2, ensure_ascii=False) + "\n" for name, doc in docs.items()}, keys


def open_statements(texts):
    """Every first-statement vector, from the three open files."""
    return [v for name in ("open-accept-v1.json", "open-early-v1.json", "open-late-v1.json")
            for v in json.loads(texts[name])["vectors"]]


def recheck(texts, keys):
    """Run the reference model and the signature verifier over the documents. Returns a list of problems."""
    problems = []
    device = json.loads(texts["device-v1.json"])["device"]
    for v in open_statements(texts):
        got = check_open(apply_overrides(device, v.get("device_overrides")), bytes.fromhex(v["statement_hex"]),
                         base64.b64decode(v["signature_b64"]), keys)
        if got != v["expect"]:
            problems.append(f"open: {v['name']}: model says {got}, file says {v['expect']}")
    for v in json.loads(texts["mode-v1.json"])["vectors"]:
        first = bytes.fromhex(v["first"]["statement_hex"])
        first_ok = check_open(device, first, base64.b64decode(v["first"]["signature_b64"]), keys)
        if first_ok.get("result") != "accept":
            problems.append(f"mode-v1.json: {v['name']}: its first statement is not accepted: {first_ok}")
        got = check_next(apply_overrides(device, v.get("device_overrides")), first,
                         bytes.fromhex(v["statement_hex"]), base64.b64decode(v["signature_b64"]), keys)
        if got != v["expect"]:
            problems.append(f"mode-v1.json: {v['name']}: model says {got}, file says {v['expect']}")
    for v in json.loads(texts["grant-v1.json"])["vectors"]:
        got = check_grant(v["request_json"])
        if got != v["expect"]:
            problems.append(f"grant-v1.json: {v['name']}: model says {got}, file says {v['expect']}")
    chunks = json.loads(texts["chunk-v1.json"])
    for e in chunks["encoded"]:
        frames = [bytes.fromhex(f) for f in e["frames_hex"]]
        got = receive(frames)
        if got.get("ends_at") is not None or got["units"][0]["sha256"] != e["unit_sha256"]:
            problems.append(f"chunk-v1.json: unit {e['sequence']} does not reassemble: {got}")
        for f in frames:
            if len(f) > MAX_SEGMENT_PAYLOAD:
                problems.append(f"chunk-v1.json: unit {e['sequence']}: a {len(f)}-byte frame exceeds one segment")
    if chunks["constants"]["longest_frame"] != 1021:
        problems.append(f"chunk-v1.json: the longest frame is {chunks['constants']['longest_frame']}, expected 1021")
    for r in chunks["receivers"]:
        if receive([bytes.fromhex(f) for f in r["frames_hex"]]) != r["expect"]:
            problems.append(f"chunk-v1.json: receiver {r['name']} disagrees with the model")
    for d in chunks["device_credit"]:
        steps = device_ledger(d["ops"])
        if steps != d["expect"]:
            problems.append(f"chunk-v1.json: device ledger {d['name']} disagrees with the model")
        in_flight, peak = 0, 0
        for op, step in zip(d["ops"], steps):
            if "credit" in op and "balance" in step:
                in_flight = max(0, in_flight - op["credit"] // CREDIT_PER_CHUNK)
            in_flight += step.get("sent", 0)
            peak = max(peak, in_flight)
        if peak > SCREEN_WINDOW_CHUNKS:
            problems.append(f"chunk-v1.json: device ledger {d['name']}: {peak} chunks in flight")
    for v in chunks["viewer_credit"]:
        if viewer_ledger(v["events"]) != v["expect"]:
            problems.append(f"chunk-v1.json: viewer ledger {v['name']} disagrees with the model")
    return problems


def check_independent_claims(texts, keys):
    """Claims checked apart from the model: every step of section 3.3 has a refusal, accepts cover every op, and
    only step 8 vectors carry a signature that does not verify under the key the signer field names (so every
    other refusal comes from its one check). Returns a list of problems."""
    problems = []
    vectors = open_statements(texts)
    steps = {v["expect"].get("step") for v in vectors if v["expect"]["result"] == "refuse"}
    missing = set(range(16)) - steps
    if missing:
        problems.append(f"open-*-v1.json: no refusal for steps {sorted(missing)}")
    ops = {v["expect"].get("op") for v in vectors if v["expect"]["result"] == "accept"}
    if ops != {1, 2, 3}:
        problems.append(f"open-accept-v1.json: accepts cover ops {sorted(ops)}, expected 1, 2 and 3")
    for name in ("open-accept-v1.json", "open-early-v1.json", "open-late-v1.json", "mode-v1.json"):
        for v in json.loads(texts[name])["vectors"]:
            statement = bytes.fromhex(v["statement_hex"])
            checked_with = so.signer_key_name(statement, v["signed_with"])
            valid = cr.composite_verify(keys[checked_with].public, so.CONTEXT, statement,
                                        base64.b64decode(v["signature_b64"]))
            expect_valid = v["expect"].get("step") != 8
            if valid != expect_valid:
                problems.append(f"{name}: {v['name']}: signature valid={valid}, expected {expect_valid}")
    return problems


def main():
    """Write the vectors, or with --check compare them and re-run every claim."""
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
    problems += recheck(texts, keys)
    problems += check_independent_claims(texts, keys)
    docs = {name: json.loads(t) for name, t in texts.items()}
    counts = {name: len(d["vectors"]) for name, d in docs.items() if "vectors" in d}
    chunks = docs["chunk-v1.json"]
    counts["chunk units"] = len(chunks["encoded"])
    counts["receivers"] = len(chunks["receivers"])
    counts["ledgers"] = len(chunks["device_credit"]) + len(chunks["viewer_credit"])
    if problems:
        print("private-screen vectors: FAIL", *problems, sep="\n  ")
        return 1
    print(f"private-screen vectors: ok, re-derived byte for byte: {counts}; every expectation re-derived by the "
          f"reference model; every signature claim re-checked; longest chunk frame {chunks['constants']['longest_frame']} B")
    return 0


if __name__ == "__main__":
    sys.exit(main())
