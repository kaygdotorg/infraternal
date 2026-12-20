#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the D347 guard and helper with isolated files, never repository migrations."""
import importlib.machinery
import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

# Import this checkout's scripts, including when tests are launched from another directory.
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    """Import an executable Python script without running its command-line entry point."""
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class MigrationNames(unittest.TestCase):
    """Catch names that would run out of order or collide."""

    def test_guard_requires_timestamps_after_the_schema_file(self):
        """Only the schema file plus later UTC timestamps pass; numbers, aliases and early names fail."""
        guard = load("migration_names", ROOT / "scripts/verify.d/migration-names.py")
        self.assertEqual(guard.check_names([guard.SCHEMA]), [])
        self.assertEqual(guard.check_names([guard.SCHEMA, "20261104153000_new.sql"]), [])
        self.assertTrue(guard.check_names(["20261104153000_new.sql"]))
        for name in ("0050_new.sql", "0001_auth.sql", "1_renamed.sql", "20251231235959_early.sql",
                     "20260230153000_bad.sql", "202611041530_bad.sql", "oops.sql"):
            with self.subTest(name=name):
                self.assertTrue(guard.check_names([guard.SCHEMA, name]))
        for names in (
            [guard.SCHEMA, "20261104153000_one.sql", "20261104153000_two.sql"],
            [guard.SCHEMA, "20260101000000_other.sql"],
        ):
            self.assertTrue(any("duplicate" in error for error in guard.check_names(names)))

    def test_helper_uses_utc_and_refuses_collision_without_overwriting(self):
        """Two calls in one second must not silently create duplicate versions."""
        helper = load("new_migration", ROOT / "scripts/new-migration")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            now = datetime(2026, 11, 4, 21, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
            path = helper.create_migration(directory, "add_foo", now)
            self.assertEqual(path.name, "20261104153000_add_foo.sql")
            original = path.read_bytes()
            for name in ("add_foo", "different_name"):
                with self.assertRaises(FileExistsError):
                    helper.create_migration(directory, name, now)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(len(list(directory.iterdir())), 1)
            for name in ("../escape", "has spaces", "", "Uppercase"):
                with self.assertRaises(ValueError):
                    helper.create_migration(directory, name, now)


if __name__ == "__main__":
    unittest.main()
