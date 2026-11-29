# SPDX-License-Identifier: AGPL-3.0-only
"""Check the notarized macOS handoff before building a Linux release (#580)."""

import hashlib
from pathlib import Path
import sys
import zipfile


def digest(stream):
    """Hash an artifact with bounded memory."""
    return hashlib.file_digest(stream, "sha256").hexdigest()


def contains_stamp(stream, stamp):
    """Find the build version with bounded memory, even across two reads."""
    overlap = len(stamp) - 1
    tail = b""
    for chunk in iter(lambda: stream.read(65536), b""):
        window = tail + chunk
        if stamp in window:
            return True
        tail = window[-overlap:] if overlap > 0 else b""
    return False


def validate(directory, version, source):
    """Require the requested version and commit, and the same CLI in both downloads."""
    expected = {
        "VERSION", "MACOS-BUILD", "infraternal-aarch64-darwin", "infraternal-macos-arm64.zip",
    }
    version_bytes = f"{version}\n".encode()
    receipt = f"source {source}\nversion {version}\nnotarization Accepted\n".encode()
    if ((directory / "VERSION").read_bytes() != version_bytes
            or (directory / "MACOS-BUILD").read_bytes() != receipt):
        raise ValueError("wrong version, source commit or notarization receipt")

    sums = {}
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        checksum, name = line.split("  ", 1)
        if name not in expected or name in sums:
            raise ValueError("unexpected macOS checksum entry")
        with (directory / name).open("rb") as stream:
            if digest(stream) != checksum:
                raise ValueError("macOS handoff checksum mismatch")
        sums[name] = checksum
    if sums.keys() != expected:
        raise ValueError("incomplete macOS handoff checksums")

    cli = directory / "infraternal-aarch64-darwin"
    with cli.open("rb") as stream:
        if stream.read(8) != bytes.fromhex("cffaedfe0c000001"):
            raise ValueError("the macOS CLI is not arm64 Mach-O")
        if not contains_stamp(stream, version.encode()):
            raise ValueError("the macOS CLI is missing its version stamp")

    folder = f"infraternal-macos-arm64-{version}-{source[:12]}/"
    with zipfile.ZipFile(directory / "infraternal-macos-arm64.zip") as archive:
        if len(set(archive.namelist())) != len(archive.namelist()):
            raise ValueError("duplicate macOS archive entry")
        with archive.open(folder + "infraternal") as stream:
            if digest(stream) != sums[cli.name]:
                raise ValueError("the macOS archive contains a different CLI")
        for name in ("infraternal-desktop-helper",
                     "InfraternalCaptureHelper.app/Contents/MacOS/InfraternalCaptureHelper"):
            if archive.getinfo(folder + name).file_size == 0:
                raise ValueError("the macOS archive contains an empty desktop component")


if __name__ == "__main__":
    try:
        validate(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        sys.exit(f"invalid macOS handoff: {error}")
