#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Checks the first-anchor vectors (contracts/first-anchor.md section 7) without cargo.

Run it with `python3 contracts/vectors/first-anchor/test_generate.py`. It:
- runs `generate.py` twice in a fresh interpreter and requires both runs to
  print exactly the committed `vectors.txt` (reproducible, not hand-edited);
- reads `vectors.txt` back and runs every positive through the reference
  parser in `generate.py`, and every negative through it with the reason the
  file names, so a vector that drifted from the contract's check order fails
  here rather than in an implementation lane.

`scripts/verify` runs it in the scripts lane; it takes well under a second.
"""

import hashlib
import importlib.util
import pathlib
import subprocess
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
GENERATOR = HERE / "generate.py"
VECTORS = HERE / "vectors.txt"
JOIN_LINK_VECTORS = HERE.parent / "join-link" / "vectors.txt"

# Values this contract shares with the join link's r4 vectors
# (contracts/vectors/join-link/vectors.txt on the U5 roster train), copied
# here because that file is not on every branch yet. The pin is not shared:
# the join link's pin has a non-zero test state digest, which an anchor
# record refuses (contract section 2).
JOIN_LINK_SHARED = {
    "secret": "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "origin": "https://mesh.example.org:8443",
    "origin_digest": "25fa808cead619bfdbba323a467b305a0537e3c49b1a168eb19712cba4e52811",
    "deployment": "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
    "genesis_digest": "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
}


def load_generator():
    """Import `generate.py` as a module so the test can call its reference parser."""
    spec = importlib.util.spec_from_file_location("first_anchor_generate", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sections(text: str) -> dict:
    """Split `vectors.txt` into `{section: [lines]}`; the header lines go under ``""``."""
    out, current = {"": []}, ""
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            out[current] = []
        else:
            out[current].append(line)
    return out


def fields(line: str) -> dict:
    """Parse `name reason=x bytes=y` into `{"name": name, "reason": x, "bytes": y}`."""
    head, *rest = line.split(" ")
    parsed = {"name": head}
    for item in rest:
        key, _, value = item.partition("=")
        parsed[key] = value
    return parsed


def values(lines) -> dict:
    """Map `key=value` lines to a dict, keeping the first of repeated keys."""
    out = {}
    for line in lines:
        key, _, value = line.partition("=")
        out.setdefault(key, value)
    return out


class FirstAnchorVectors(unittest.TestCase):
    """The committed vectors are the generator's exact output and agree with the parser."""

    @classmethod
    def setUpClass(cls):
        """Load the generator module and the committed vectors once."""
        cls.gen = load_generator()
        cls.text = VECTORS.read_text(encoding="utf-8")
        cls.parts = sections(cls.text)
        cls.header = values(cls.parts[""])

    def run_generator(self) -> str:
        """Run the generator isolated from this checkout's environment and return its stdout."""
        result = subprocess.run(
            [sys.executable, "-I", str(GENERATOR)], check=True, capture_output=True, text=True
        )
        return result.stdout

    def test_generator_is_reproducible_and_matches_the_file(self):
        """Two runs print the same bytes, and those bytes are vectors.txt."""
        first, second = self.run_generator(), self.run_generator()
        self.assertEqual(first, second, "two generator runs differ")
        self.assertEqual(first, self.text, "vectors.txt is not the generator's output; regenerate it")

    def test_positive_anchor_record_and_tag(self):
        """The record parses, embeds the header's pin, and its tag checks."""
        part = values(self.parts["anchor_record"])
        record = bytes.fromhex(part["anchor_record"])
        self.assertEqual(len(record), 240)
        parsed = self.gen.parse_anchor_record(record)
        self.assertEqual(parsed["generation"], int(self.header["generation"]))
        self.assertEqual(record[4:176].hex(), self.header["pin"])
        self.assertEqual(parsed["genesis_digest"].hex(), self.header["genesis_digest"])
        secret = bytes.fromhex(self.header["secret"])
        tag = bytes.fromhex(part["tag_browser"])
        self.gen.check_tag_browser(secret, record, self.header["origin"], tag)

    def test_shared_values_match_join_link(self):
        """Every value shared with the join link matches it byte for byte; only the pin differs."""
        for key, expected in JOIN_LINK_SHARED.items():
            self.assertEqual(self.header[key], expected, key)
        self.assertEqual(self.header["state_digest"], "00" * 64)
        if JOIN_LINK_VECTORS.exists():
            join = values(sections(JOIN_LINK_VECTORS.read_text(encoding="utf-8"))[""])
            join["genesis_digest"] = join["genesis"]
            for key in JOIN_LINK_SHARED:
                self.assertEqual(self.header[key], join[key], key)
            self.assertNotEqual(self.header["pin"], join["pin"], "the anchor pin must carry a zero state digest")

    def test_positive_link(self):
        """The link parses back to the header's code and secret."""
        secret = bytes.fromhex(self.header["secret"])
        code, parsed_secret = self.gen.parse_link(self.header["link"], self.header["origin"])
        self.assertEqual((code, parsed_secret), (self.header["code"], secret))

    def test_positive_pair_payloads(self):
        """Both IXP1 positives parse to the floors and generation the file lists."""
        main = self.parts["pair_payload"]
        part = values(main)
        payload = self.gen.parse_pair_payload(bytes.fromhex(part["ixp1"]))
        listed = [line.split("=", 1)[1].split(" ") for line in main if line.startswith("vault_floor=")]
        self.assertEqual(
            [(v.decode("ascii"), g) for v, g in payload["vault_floors"]],
            [(v, int(g)) for v, g in listed],
        )
        self.assertEqual(payload["passkey_generation"], int(part["passkey_generation"]))
        empty = values(self.parts["pair_payload_no_vaults"])
        self.assertEqual(self.gen.parse_pair_payload(bytes.fromhex(empty["ixp1"]))["vault_floors"], [])

    def test_recipe_payloads(self):
        """The n = 1024 and n = 1025 recipes rebuild to the stated length and hash, and parse as stated."""
        part = values(self.parts["pair_payload"])
        fixed_part = bytes.fromhex(part["ixp1"])[: self.gen.PAYLOAD_FIXED_BYTES - 2]
        for line in self.parts["pair_payload_recipe"]:
            row = fields(line)
            count = 1024 if row["name"] == "accept_n1024" else 1025
            body = fixed_part + self.gen.recipe_floors(count)
            self.assertEqual(len(body), int(row["length"]))
            self.assertEqual(hashlib.sha256(body).hexdigest(), row["sha256"])
            if "reason" in row:
                self.assert_refused(row["reason"], self.gen.parse_pair_payload, body)
            else:
                self.assertEqual(len(self.gen.parse_pair_payload(body)["vault_floors"]), count)

    def test_seal_inputs(self):
        """The AAD, HKDF key and sealed length follow from the listed inputs; the other request's AAD and key too."""
        part = values(self.parts["seal"])
        aad = bytes.fromhex(part["aad"])
        self.assertEqual(aad, self.gen.pair_aad(part["user_id"].encode(), part["request_id"].encode()))
        key = self.gen.hkdf_sha256(bytes.fromhex(part["seal_salt"]), bytes.fromhex(part["account_dek"]), aad)
        self.assertEqual(key.hex(), part["seal_key"])
        ixp1 = bytes.fromhex(values(self.parts["pair_payload"])["ixp1"])
        self.assertEqual(int(part["sealed_length"]), 32 + 12 + len(ixp1) + 16)
        other_aad = bytes.fromhex(part["aad_other_request"])
        self.assertEqual(other_aad, self.gen.pair_aad(part["user_id"].encode(), part["request_id_other"].encode()))
        other_key = self.gen.hkdf_sha256(bytes.fromhex(part["seal_salt"]), bytes.fromhex(part["account_dek"]), other_aad)
        self.assertEqual(other_key.hex(), part["seal_key_other_request"])
        self.assertNotEqual(part["seal_key"], part["seal_key_other_request"])

    def test_passkey_floor_merge(self):
        """Each listed merge gives its stated result, and the equal-generation conflict is refused."""
        rows = self.parts["passkey_floor_merge"]
        digests = {"a": bytes.fromhex(values(rows)["digest_a"]), "b": bytes.fromhex(values(rows)["digest_b"])}

        def floor(text):
            """Read `none` or `generation:name` into a floor tuple."""
            if text == "none":
                return None
            generation, name = text.split(":")
            return int(generation), digests[name]

        seen = 0
        for line in rows:
            if not line.startswith(("merge ", "refuse_merge ")):
                continue
            row = fields(line)
            stored, received = floor(row["stored"]), floor(row["received"])
            if "reason" in row:
                self.assert_refused(row["reason"], self.gen.merge_passkey_floor, stored, received)
            else:
                expected = received if row["result"] == "take_received" else stored
                self.assertEqual(self.gen.merge_passkey_floor(stored, received), expected)
            seen += 1
        self.assertEqual(seen, 5)

    def test_aad_ids(self):
        """Each bad user or request ID is refused with aad_id, and 128-byte IDs build the listed AAD."""
        refused = 0
        for line in self.parts["refused_aad_ids"]:
            row = fields(line)
            if row["name"].startswith("accept_"):
                longest = b"u" * 128
                self.assertEqual(self.gen.pair_aad(longest, longest).hex(), row["aad"])
                continue
            user, request = bytes.fromhex(row["user_id"]), bytes.fromhex(row["request_id"])
            self.assert_refused(row["reason"], self.gen.pair_aad, user, request)
            refused += 1
        self.assertEqual(refused, 11)

    def test_sealed_length_bounds(self):
        """The sealed-length bounds are the IXP1 bounds plus salt, nonce and GCM tag, and parse as listed."""
        rows = self.parts["sealed_lengths"]
        accepted = [int(line.split("=", 1)[1]) for line in rows if line.startswith("accept_")]
        self.assertEqual(accepted, [44 + 318 + 16, 44 + 318 + 46 * 1024 + 16])
        for length in accepted:
            self.gen.check_sealed_length(length)
        refused = [fields(line) for line in rows if line.startswith("refuse_")]
        self.assertIn(str(accepted[1] + 1), [row["name"].split("=", 1)[1] for row in refused])
        for row in refused:
            self.assert_refused(row["reason"], self.gen.check_sealed_length, int(row["name"].split("=", 1)[1]))

    def assert_refused(self, reason, parse, *args):
        """Assert that `parse(*args)` refuses with exactly `reason`."""
        with self.assertRaises(self.gen.Refused) as refusal:
            parse(*args)
        self.assertEqual(refusal.exception.reason, reason)

    def test_every_negative_is_refused_for_its_reason(self):
        """Each negative in the file is refused, for the reason the file names."""
        secret = bytes.fromhex(self.header["secret"])
        origin = self.header["origin"]
        record = bytes.fromhex(values(self.parts["anchor_record"])["anchor_record"])
        counted = 0
        for line in self.parts["refused_tags"]:
            row = fields(line)
            self.assert_refused(row["reason"], self.gen.check_tag_browser, secret, record, origin, bytes.fromhex(row["tag"]))
            counted += 1
        for line in self.parts["refused_anchor_records"]:
            row = fields(line)
            self.assert_refused(row["reason"], self.gen.parse_anchor_record, bytes.fromhex(row["bytes"]))
            counted += 1
        for line in self.parts["refused_pair_payloads"]:
            row = fields(line)
            self.assert_refused(row["reason"], self.gen.parse_pair_payload, bytes.fromhex(row["bytes"]))
            counted += 1
        for line in self.parts["refused_links"]:
            self.assert_refused("link_shape", self.gen.parse_link, line.split("=", 1)[1], origin)
            counted += 1
        self.assertGreater(counted, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
