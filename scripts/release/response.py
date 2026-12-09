#!/usr/bin/env python3
"""Validates bounded release responses without exposing provider diagnostics [224, #211].

Modes (the response body arrives on stdin, at most 1 MiB):

* ``signed``: the Worker's JSON reply; objects may not repeat a field at any depth.
* ``uploaded``: the answer to an S3 PutObject. Success is the HTTP status that
  curl already checked; the body is only bounded and discarded.
* ``s3-list BUCKET PREFIX``: one ListObjectsV2 page (XML) of the release
  prefix. Each object becomes a line ``object ETAG SIZE NAME`` (NAME is the key
  without PREFIX; ETAG is the lowercase MD5 hex of a single-part upload, or
  ``-`` when the ETag is not one). The last line is ``next TOKEN`` when the page
  is truncated, else ``end``. Names outside the plain release alphabet are
  percent-encoded, so they can be printed but never match a bundle name.
  Anything ambiguous exits 1 and prints nothing.
"""
import json
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET

LIMIT = 1_048_576


class DuplicateField(ValueError):
    """Ambiguous objects must never grant publication permission."""


def unique_fields(pairs):
    """Reject repeated names at every object depth, before schema validation."""
    result = {}
    for name, value in pairs:
        if name in result:
            raise DuplicateField()
        result[name] = value
    return result


def read_body():
    """Read at most LIMIT bytes; a longer body is ambiguous, so it is refused."""
    body = sys.stdin.buffer.read(LIMIT + 1)
    if len(body) > LIMIT:
        raise ValueError()
    return body


def local_name(tag):
    """Drop the XML namespace: the S3 schema namespace carries no meaning here."""
    return tag.rsplit("}", 1)[-1]


# Elements of one ListObjectsV2 ``Contents`` entry. Only ``Owner`` has children.
CONTENT_FIELDS = ("Key", "LastModified", "ETag", "Size", "StorageClass", "Owner",
                  "ChecksumAlgorithm", "ChecksumType")
# Bundle names use only these bytes; anything else is shown percent-encoded.
NAME_BYTES = "-._/+"


def leaf_fields(element, allowed, nested=()):
    """Return the text of each child once; refuse unknown, repeated or nested fields."""
    fields = {}
    for child in element:
        name = local_name(child.tag)
        if name not in allowed or name in fields or (len(child) and name not in nested):
            raise ValueError()
        fields[name] = child.text or ""
    return fields


def listed_object(entry, prefix):
    """Decode one ``Contents`` entry into (etag, size, name) for the line format."""
    fields = leaf_fields(entry, CONTENT_FIELDS, nested=("Owner",))
    key, size = fields.get("Key", ""), fields.get("Size", "")
    if not key.startswith(prefix) or len(key) == len(prefix) or not re.fullmatch(r"[0-9]{1,15}", size):
        raise ValueError()
    # A single-part upload's ETag is the MD5 of its bytes. A multipart ETag ends
    # in "-<parts>" and says nothing usable about the content, so it becomes "-".
    # Quoted or bare, never half-quoted: an unbalanced quote is not a provider's MD5.
    match = re.fullmatch(r'(?:"([0-9a-fA-F]{32})"|([0-9a-fA-F]{32}))', fields.get("ETag", ""))
    etag = (match.group(1) or match.group(2)).lower() if match else "-"
    return etag, int(size), urllib.parse.quote(key[len(prefix):], safe=NAME_BYTES)


def list_page(body, bucket, prefix):
    """Strictly decode one ListObjectsV2 page; return (objects, continuation token or None).

    The parser refuses any encoding but UTF-8, DTDs and entities (no expansion
    tricks), a wrong root, a
    repeated singleton field, an unknown element, a folder entry (no delimiter is
    sent, so one is never expected), a key outside the prefix and any
    inconsistency between KeyCount, the entries, IsTruncated and the token.
    """
    # Decode first: in UTF-16 or UTF-32 the bytes of "<!" are not adjacent, so a byte
    # search would miss a DTD that the XML parser then honours. The S3 API answers in
    # UTF-8; anything else is refused (UnicodeDecodeError is a ValueError).
    text = body.decode("utf-8", errors="strict")
    if "<!" in text or "\ufeff" in text:
        raise ValueError()
    root = ET.fromstring(text)
    if local_name(root.tag) != "ListBucketResult":
        raise ValueError()
    entries = [child for child in root if local_name(child.tag) == "Contents"]
    rest = ET.Element("rest")
    rest.extend(child for child in root if local_name(child.tag) != "Contents")
    fields = leaf_fields(rest, ("Name", "Prefix", "KeyCount", "MaxKeys", "IsTruncated",
                                "NextContinuationToken", "ContinuationToken",
                                "EncodingType", "StartAfter"))
    if fields.get("Name") != bucket or fields.get("Prefix") != prefix or "EncodingType" in fields:
        raise ValueError()
    if fields.get("KeyCount") != str(len(entries)) or fields.get("IsTruncated") not in ("true", "false"):
        raise ValueError()
    objects = [listed_object(entry, prefix) for entry in entries]
    if fields["IsTruncated"] == "false":
        if "NextContinuationToken" in fields:
            raise ValueError()
        return objects, None
    token = fields.get("NextContinuationToken", "")
    if not re.fullmatch(r"[A-Za-z0-9_.~+/=-]{1,2048}", token):
        raise ValueError()
    return objects, token


try:
    mode = sys.argv[1]
    body = read_body()
    if mode == "s3-list":
        objects, token = list_page(body, sys.argv[2], sys.argv[3])
        lines = [f"object {etag} {size} {name}" for etag, size, name in objects]
        lines.append("end" if token is None else f"next {token}")
        print("\n".join(lines))
    elif mode == "uploaded":
        pass
    elif mode == "signed":
        response = json.loads(body, object_pairs_hook=unique_fields)
        if not isinstance(response, dict):
            raise ValueError()
    else:
        raise ValueError()
except DuplicateField:
    print("duplicate JSON fields in the release response", file=sys.stderr)
    sys.exit(1)
except (ValueError, KeyError, AttributeError, IndexError, RecursionError, ET.ParseError):
    print("the release response cannot be verified", file=sys.stderr)
    sys.exit(1)
