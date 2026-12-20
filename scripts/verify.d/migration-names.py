#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check the server migration names (D347 as amended, #1137).

The schema file `20260101000000_schema.sql` holds the whole schema before the first
numbered release and must sort before every other migration, so a fresh database
creates the tables before any later change runs. Every other file is named by its
UTC creation time, `YYYYMMDDHHMMSS_name.sql`, and no two files share a version.
Create new files with scripts/new-migration.
"""
from datetime import datetime
from pathlib import Path
import re
import sys

# Resolve the repository from the script so the caller's directory never changes the scope.
ROOT = Path(__file__).resolve().parents[2]
# The one file that replaces every earlier migration; its version is below any real timestamp.
SCHEMA = "20260101000000_schema.sql"


def check_names(names) -> list[str]:
    """Check every SQL filename, including untracked files and integer aliases."""
    names = sorted(names)
    versions = {}
    errors = []
    if SCHEMA not in names:
        errors.append(f"missing {SCHEMA}: the schema file must exist")
    for name in names:
        prefix, _, _ = name.partition("_")
        if prefix.isascii() and prefix.isdigit():
            version = int(prefix)
            if version in versions:
                errors.append(f"duplicate migration version: {versions[version]} and {name}")
            versions[version] = name
        if not re.fullmatch(r"[0-9]{14}_[a-z][a-z0-9]*(?:_[a-z0-9]+)*\.sql", name):
            errors.append(f"{name}: migrations need YYYYMMDDHHMMSS_name.sql; use scripts/new-migration")
            continue
        try:
            datetime.strptime(prefix, "%Y%m%d%H%M%S")
        except ValueError:
            errors.append(f"{name}: invalid UTC timestamp")
            continue
        if name != SCHEMA and name < SCHEMA:
            errors.append(f"{name}: sorts before {SCHEMA}, so it would run before the tables exist")
    return errors


def main() -> int:
    """Check the working tree, without fetching or depending on a base ref."""
    directory = ROOT / "crates/infraternal-server/migrations"
    errors = check_names(path.name for path in directory.glob("*.sql"))
    for error in errors:
        print(error, file=sys.stderr)
    print(f"migration names: {'FAIL' if errors else 'PASS'}")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
