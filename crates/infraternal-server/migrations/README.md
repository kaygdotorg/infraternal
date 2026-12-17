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

## Checking a migration

> **Owner rule (2026-11-25):** Jobs must **never** copy production's database
> for migration checks.

Every server test builds its database from these files, so the server's test
suites run each new migration on a fresh schema. A migration that changes or
moves existing rows also needs a test that inserts those rows first and checks
them after it runs.
