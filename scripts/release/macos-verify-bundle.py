"""Check every Mach-O in a Developer ID app before sending it to notarization."""

import os
from pathlib import Path
import re
import subprocess
import sys


# Require a Developer ID Application certificate that chains to Apple.
DEVELOPER_ID = "=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"


def tool(path, *args):
    """Run an Apple tool without printing its signing diagnostics."""
    return subprocess.run([path, *args], capture_output=True, text=True, check=True).stdout


def verify_macho(path):
    """Check the signature and inspect the runtime and timestamp on every slice."""
    subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", "-R", DEVELOPER_ID, path],
        capture_output=True, check=True,
    )
    architectures = tool("/usr/bin/lipo", "-archs", path).split()
    if not architectures:
        raise ValueError("no architectures found")
    for arch in architectures:
        signature = subprocess.run(
            ["/usr/bin/codesign", "--display", "--verbose=4", "--arch", arch, path],
            capture_output=True, text=True, check=True,
        ).stderr
        flags = re.search(r"^CodeDirectory .* flags=0x([0-9a-fA-F]+)\(", signature, re.MULTILINE)
        # The CodeDirectory's CS_RUNTIME bit is what enables hardened runtime.
        if not flags or not int(flags[1], 16) & 0x10000:
            raise ValueError(f"{arch}: missing hardened runtime flag")
        # Signed Time is a local signing date and does not prove a secure timestamp.
        timestamp = re.search(r"^Timestamp=(\S.*)$", signature, re.MULTILINE)
        if not timestamp or timestamp[1].strip().lower() == "none":
            raise ValueError(f"{arch}: missing secure timestamp")


def list_files(bundle):
    """Walk the bundle without following symlinks and fail if it cannot be read."""

    def unreadable(error):
        """Stop the check if the walk skips a directory."""
        raise error

    for folder, _, names in os.walk(bundle, onerror=unreadable):
        for name in sorted(names):
            path = Path(folder) / name
            if not path.is_symlink() and path.is_file():
                yield path


def verify_bundle(bundle):
    """Check code even when the outer signature treats that file as a resource."""
    checked = 0
    for path in list_files(bundle):
        relative = path.relative_to(bundle)
        try:
            if not tool("/usr/bin/file", "-b", "-E", path).startswith("Mach-O"):
                continue
            verify_macho(path)
        except subprocess.CalledProcessError as error:
            sys.exit(f"{relative}: {Path(error.cmd[0]).name} {error.cmd[1]} failed")
        except ValueError as error:
            sys.exit(f"{relative}: {error}")
        print(f"Mach-O signature, runtime and timestamp verified: {relative}")
        checked += 1
    if not checked:
        sys.exit(f"{bundle.name}: no Mach-O files found")


if __name__ == "__main__":
    verify_bundle(Path(sys.argv[1]))
