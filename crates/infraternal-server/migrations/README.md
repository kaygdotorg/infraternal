<!-- Migration workflow for the server's SQLite schema (D347, #1137). -->
# Server SQLite Migrations

## Creating a migration (D347)

Always create new migrations with the helper:

```bash
scripts/new-migration add_something
```

This writes `crates/infraternal-server/migrations/YYYYMMDDHHMMSS_add_something.sql`
in UTC. Never hand-pick a sequential number, and never edit or rename a
migration that has already been applied.

`20260101000000_schema.sql` is the whole schema before the first numbered
release (#1137). Its version sorts before every real timestamp, so a fresh
database creates every table before any later file runs. Until that release
the later files may be folded into it again. `scripts/verify.d/migration-names.py`
checks the names.

## Checking a migration

> **Owner rule (2026-11-25):** Jobs must **never** copy production's database
> for migration checks.

Every server test builds its database from these files, so the server's test
suites run each new migration on a fresh schema. A migration that changes or
moves existing rows also needs a test that inserts those rows first and checks
them after it runs.
