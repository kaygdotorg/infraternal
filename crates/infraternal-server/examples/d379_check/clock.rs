//! Gives both migration runners one clock for application rows without changing stored defaults.
//! Only the listed migration statements write the clock into application data.

use super::{Check, migrations};
use std::{borrow::Cow, time::SystemTime};

/// Both runners see the same executable SQL and retain the original checksums.
pub(super) struct ClockedMigrations {
    /// The legacy driver and migration policy.
    pub old: sqlx::migrate::Migrator,
    /// The D379 runner inputs, using the same fixed clock.
    pub new: Vec<infraternal_db::Migration>,
}

impl ClockedMigrations {
    /// Pair the generated lists and replace only known application-data clock readings.
    pub(super) fn new() -> Check<Self> {
        let seconds = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| "migration_clock")?
            .as_secs();
        let mut old = migrations::MIGRATIONS.migrations.to_vec();
        let mut new = migrations::RUNNER_MIGRATIONS.to_vec();
        if old.len() != new.len() {
            return Err("migration_lists");
        }
        for (old, new) in old.iter_mut().zip(&mut new) {
            if old.version != new.version || old.sql.as_str() != new.sql {
                return Err("migration_lists");
            }
            let sql = fixed_sql(new.version, new.sql, seconds)?;
            old.sql = sqlx::SqlStr::from_static(sql);
            new.sql = sql;
        }
        Ok(Self {
            old: sqlx::migrate::Migrator {
                migrations: Cow::Owned(old),
                ..sqlx::migrate::Migrator::DEFAULT
            },
            new,
        })
    }
}

/// The ended API keys migration (#580). It reads both the clock and SQLite's random source.
const API_KEY_ENDED: i64 = 20_261_205_075_758;

/// Gives the one migration statement that writes random bytes into application rows a
/// deterministic value, so both runners produce equal rows from one snapshot.
///
/// The ended API keys migration backfills each existing non-join key's public ID with
/// `lower(hex(randomblob(32)))`. Two runners draw different bytes, so every such key would
/// count as a row difference on a real snapshot. Both copies get the same 64-digit
/// lower-case hex of the row's rowid instead: unique, the same shape, and it satisfies the
/// ended table's ID check. The trigger's later `randomblob` only runs on product inserts,
/// never during migration, so it stays verbatim. Any other migration that reads a random
/// source is refused until it is listed here.
fn fixed_random(version: i64, sql: &'static str) -> Check<&'static str> {
    const RANDOM: &str = "lower(hex(randomblob(32)))";
    let lowered = sql.to_ascii_lowercase();
    let random_calls = lowered.matches("randomblob(").count() + lowered.matches("random(").count();
    if version != API_KEY_ENDED {
        return if random_calls == 0 {
            Ok(sql)
        } else {
            Err("migration_random_source")
        };
    }
    // The backfill UPDATE comes first; the trigger's insert-time call is second.
    let trigger = lowered
        .find("create trigger")
        .ok_or("migration_random_source")?;
    if random_calls != 2 || sql.matches(RANDOM).count() != 2 || sql.find(RANDOM) >= Some(trigger) {
        return Err("migration_random_source");
    }
    let fixed = sql.replacen(RANDOM, "printf('%064x',rowid)", 1);
    // Lives for this one checker run, like the clock-pinned SQL below.
    Ok(Box::leak(fixed.into_boxed_str()))
}

/// The listed DML calls read the shared clock. Leave stored defaults and trigger SQL verbatim.
fn fixed_sql(version: i64, sql: &'static str, seconds: u64) -> Check<&'static str> {
    const NOW: &str = "unixepoch()";
    const DEFAULT: &str = "DEFAULT(unixepoch())";
    const MESH_ROTATION: i64 = 20_261_105_020_355;
    const MESH_REMOVAL_TIMESTAMP: i64 = 20_261_126_233_348;
    let expected = match version {
        29 | 36 | 47 | 49 => 1,
        34 | 20_261_104_132_439 | MESH_ROTATION => 2,
        // Ended API keys (#580): the move and the delete read the clock four times.
        API_KEY_ENDED => 4,
        _ => 0,
    };
    let lowered = sql.to_ascii_lowercase();
    // This trigger timestamps future removals. The migration backfills existing rows
    // from persisted ledger times and later migrations do not insert removals.
    let trigger_clock_calls = usize::from(version == MESH_REMOVAL_TIMESTAMP);
    let clock_functions = [
        "datetime(",
        "strftime(",
        "current_timestamp",
        "current_date",
        "current_time",
    ];
    if sql.matches(NOW).count() != expected
        || lowered.matches("unixepoch(").count() != expected
        || lowered.matches("julianday(").count() != trigger_clock_calls
        || lowered.matches("julianday('now')").count() != trigger_clock_calls
        || clock_functions
            .iter()
            .any(|needle| lowered.contains(needle))
    {
        return Err("migration_clock_source");
    }
    let sql = fixed_random(version, sql)?;
    if expected == 0 {
        return Ok(sql);
    }
    // Keep the parentheses as delimiters in the compact migration source.
    let epoch = format!("({seconds})");
    let fixed = if version == MESH_ROTATION {
        let (left, right) = sql.split_once(DEFAULT).ok_or("migration_clock_default")?;
        format!(
            "{}{DEFAULT}{}",
            left.replace(NOW, &epoch),
            right.replace(NOW, &epoch)
        )
    } else {
        sql.replace(NOW, &epoch)
    };
    // These small strings live for this one checker run. Both runner APIs store static SQL.
    Ok(Box::leak(fixed.into_boxed_str()))
}
