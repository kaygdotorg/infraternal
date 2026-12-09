#!/usr/bin/env python3
"""Decides whether a release prefix in the bucket may be published into, and how (#820).

`scripts/release/publish` lists `releases/<version>/` (through `response.py s3-list`)
and hands the normalized listing to this script, together with the bundle folder
and the bundle's upload list. The script never talks to the network and never
trusts a listed name as a path: it only looks up local files for names that are
in the upload list.

Modes:

* ``plan VERSION BUNDLE NAMES LISTING``: classify the whole prefix.
  - Exit 0, stdout one line per remaining step: ``upload NAME`` for an object that
    is absent, ``fetch NAME`` for a small object whose listing cannot prove its
    content (the publisher downloads it and compares bytes), and ``stored N TOTAL``
    when N objects are already there. Objects whose size and single-part MD5 ETag
    match the local file are skipped.
  - Exit 1 (conflict): an object outside the upload list, a size or content
    mismatch, an object that cannot be verified, or an interrupted signature.
    stderr names the object.
  - Exit 3 (signed): SHA256SUMS, SHA256SUMS.csig and SHA256SUMS.sig exist and every
    upload is stored; "complete" only when each one is proven to match. A signed
    release missing any of these is a conflict.
* ``check VERSION BUNDLE NAMES NAME LISTING``: after a PutObject answered 412,
  re-validate the whole fresh listing (the same rules as ``plan``, and a release
  signed meanwhile is a conflict) and require NAME to be listed. stdout one
  ``fetch NAME`` line per stored object whose bytes still need a download.
* ``ready VERSION BUNDLE NAMES LISTING``: right before signing, the fresh listing
  must hold exactly the upload list (plus at most a leftover SHA256SUMS), each
  object proven like in ``plan``. stdout ``fetch NAME`` lines as for ``check``.

A writer can still add an object between ``ready`` and the signer Worker's own
listing; the bucket offers no lock. The Worker refuses to sign twice, and
``scripts/release/verify`` checks the signed list against fixed names.

Why these rules: publication must never overwrite an object (every PUT sends
If-None-Match: *) and must never treat an unexplained object as its own. A
transient provider error can leave some of this bundle's objects behind; when
each of them provably equals the local file, uploading the rest yields exactly
the bundle a clean run would have produced, so resuming is safe. Anything that
cannot be proven equal stays a refusal.

R2 gives a single-part PutObject the MD5 of its bytes as ETag; a multipart ETag
ends in ``-<parts>`` and proves nothing. The publisher only makes single-part
uploads, so a non-MD5 ETag is unexpected: it is resolved by a signed download
and byte comparison for files up to FETCH_LIMIT, and refused above it.

The signer Worker writes SHA256SUMS, then SHA256SUMS.csig, then SHA256SUMS.sig,
whose presence marks a signed release. It refuses a release that already has
SHA256SUMS.sig, overwrites SHA256SUMS, but hashes any other object, a leftover
SHA256SUMS.csig included, into the new manifest. So a leftover SHA256SUMS is
harmless, while a leftover SHA256SUMS.csig without SHA256SUMS.sig is a conflict.
"""
import hashlib
import sys
from pathlib import Path

FETCH_LIMIT = 1_048_576
SIGNED_MARK = "SHA256SUMS.sig"
SIGNER_FILES = ("SHA256SUMS", "SHA256SUMS.csig", SIGNED_MARK)


class Conflict(Exception):
    """The prefix holds something this publisher cannot prove is its own."""


def read_listing(path):
    """Parse the `object ETAG SIZE NAME` lines; a repeated name is ambiguous."""
    objects = {}
    for line in Path(path).read_text().splitlines():
        kind, etag, size, name = line.split(" ")
        if kind != "object" or name in objects:
            raise ValueError()
        objects[name] = (etag, int(size))
    return objects


def local_digest(path):
    """Size and MD5 of a local bundle file, read in bounded chunks."""
    md5 = hashlib.md5(usedforsecurity=False)
    size = 0
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            md5.update(chunk)
            size += len(chunk)
    return size, md5.hexdigest()


def compare(bundle, name, listed):
    """Return "match" or "fetch" for one listed object of ours, or raise Conflict."""
    etag, size = listed
    local_size, local_md5 = local_digest(Path(bundle) / name)
    if size != local_size:
        raise Conflict(f"{name}: the stored object has {size} bytes, the bundle file {local_size}")
    if etag == local_md5:
        return "match"
    if etag != "-":
        raise Conflict(f"{name}: the stored object's content differs from the bundle file")
    if local_size > FETCH_LIMIT:
        raise Conflict(f"{name}: the stored object cannot be verified (no single-part checksum, too large to re-download)")
    return "fetch"


def survey(bundle, names, objects):
    """Validate a whole listing that is not signed; return (name, "match"|"fetch") per stored upload.

    Raises Conflict for an object outside the upload list, any size or content
    mismatch, or an interrupted signature. Shared by every mode so that a 412 and
    the last check before signing apply exactly the rules of the first listing.
    """
    extra = sorted(set(objects) - set(names) - set(SIGNER_FILES))
    if extra:
        raise Conflict(f"{extra[0]}: this object is not part of the bundle")
    if "SHA256SUMS.csig" in objects:
        raise Conflict("SHA256SUMS.csig: an interrupted signature is left without SHA256SUMS.sig, "
                       "and the signer would include it in a new manifest")
    return [(name, compare(bundle, name, objects[name])) for name in names if name in objects]


def plan(version, bundle, names_file, listing_file):
    """Print the remaining steps; return the exit status described in the module doc."""
    names = Path(names_file).read_text().splitlines()
    objects = read_listing(listing_file)
    if SIGNED_MARK in objects:
        extra = sorted(set(objects) - set(names) - set(SIGNER_FILES))
        if extra:
            raise Conflict(f"{extra[0]}: this object is not part of the bundle")
        # The signer writes SHA256SUMS, SHA256SUMS.csig, then SHA256SUMS.sig; a signed
        # release lacking one of them, or a bundle object, is broken, never complete.
        missing = next((name for name in (*SIGNER_FILES, *names) if name not in objects), None)
        if missing:
            raise Conflict(f"the release is signed but {missing} is missing")
        steps = [compare(bundle, name, objects[name]) for name in names]
        if "fetch" in steps:
            # Report "complete" only for what was proven; fetching is left to verify.
            print(f"release {version} exists and is signed; run scripts/release/verify {version}", file=sys.stderr)
        else:
            print(f"release {version} exists and is complete (signed, every object matches the bundle); "
                  f"check it with scripts/release/verify {version}", file=sys.stderr)
        return 3
    steps = survey(bundle, names, objects)
    for name, step in steps:
        if step == "fetch":
            print(f"fetch {name}")
    for name in names:
        if name not in objects:
            print(f"upload {name}")
    if steps:
        # Not a claim yet: publish reports it only after every "fetch" step proved its bytes.
        print(f"stored {len(steps)} {len(names)}")
    return 0


def recheck(bundle, names_file, listing_file, required):
    """Validate a fresh unsigned listing in which every name in `required` must be stored."""
    names = Path(names_file).read_text().splitlines()
    objects = read_listing(listing_file)
    if SIGNED_MARK in objects:
        raise Conflict("SHA256SUMS.sig: the release was signed by another run while this one was publishing")
    steps = survey(bundle, names, objects)
    for name in required:
        if name not in objects:
            return name
    for name, step in steps:
        if step == "fetch":
            print(f"fetch {name}")
    return None


try:
    mode, arguments = sys.argv[1], sys.argv[2:]
    if mode == "plan" and len(arguments) == 4:
        status = plan(*arguments)
    elif mode == "check" and len(arguments) == 5:
        _, bundle, names_file, name, listing_file = arguments
        if recheck(bundle, names_file, listing_file, [name]):
            raise Conflict(f"{name}: the upload was refused as existing, but the object is not listed")
        status = 0
    elif mode == "ready" and len(arguments) == 4:
        _, bundle, names_file, listing_file = arguments
        names = Path(names_file).read_text().splitlines()
        missing = recheck(bundle, names_file, listing_file, names)
        if missing:
            raise Conflict(f"{missing}: uploaded, but no longer listed before signing")
        status = 0
    else:
        raise ValueError()
except Conflict as conflict:
    print(f"release {sys.argv[2]} is in conflict and cannot be resumed: {conflict}", file=sys.stderr)
    sys.exit(1)
except (ValueError, IndexError, OSError):
    print("the release state cannot be verified", file=sys.stderr)
    sys.exit(1)
sys.exit(status)
