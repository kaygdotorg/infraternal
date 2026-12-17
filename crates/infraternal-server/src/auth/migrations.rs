//! The server's schema migrations, embedded at build time for both runners (D347, D379).
//!
//! `build_support/migrations.rs` reads `migrations/` and writes two lists with the same
//! versions, compacted SQL and original-file checksums: `MIGRATIONS` for SQLx (fixtures
//! without an on-disk WAL) and `RUNNER_MIGRATIONS` for the shared writer's runner.
include!(concat!(env!("OUT_DIR"), "/compact_migrations.rs"));
include!(concat!(env!("OUT_DIR"), "/runner_migrations.rs"));
