//! The logs node's private FTS5 store, backed by distinct WAL readers and writer.

use crate::{Error, Event, Group, RECENT_SECONDS, Snapshot};
use infraternal_db::{
    Database, Options,
    rusqlite::{OptionalExtension, params},
};
use std::path::Path;
use uuid::Uuid;

/// Reserve a disjoint rowid range per machine, so FTS5 can restrict its scan.
const ROWS_PER_MACHINE: i64 = 32;
/// Cap query work before passing a literal search to FTS5.
pub(crate) const MAX_QUERY_BYTES: usize = 256;
/// Cap the number of terms passed to FTS5.
pub(crate) const MAX_QUERY_WORDS: usize = 16;

/// Split queries into literal words. Caller text never becomes FTS5 syntax.
fn query_words(query: &str) -> impl Iterator<Item = &str> {
    query
        .split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
}

/// Owns one logs-node database. The caller derives every machine ID from a
/// verified permission before calling this type.
pub struct Store {
    /// Separate bounded queues keep searches off the ingest write path.
    pub(crate) db: Database,
}

impl Store {
    /// Check a search before opening the store or adding work to its reader.
    ///
    /// # Errors
    /// Returns a client-facing limit error for an oversized query.
    pub fn validate_query(query: &str) -> Result<(), Error> {
        if query.len() > MAX_QUERY_BYTES || query_words(query).nth(MAX_QUERY_WORDS).is_some() {
            return Err(Error::QueryBounds);
        }
        Ok(())
    }

    /// Open a database under the role's private state directory.
    ///
    /// # Errors
    /// Returns SQLite and worker startup errors.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let db = Database::open(
            path,
            Options {
                readers: 1,
                write_queue: 32,
                read_queue: 32,
                ..Options::default()
            },
        )
        .await?;
        db.write(|tx| {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS machines (
                    slot INTEGER PRIMARY KEY,
                    machine BLOB NOT NULL UNIQUE,
                    captured INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS machines_captured ON machines(captured);
                CREATE VIRTUAL TABLE IF NOT EXISTS summaries USING fts5(
                    event UNINDEXED, repeats UNINDEXED, label
                );",
            )?;
            Ok::<_, Error>(())
        })
        .await?;
        Ok(Self { db })
    }

    /// Replace one machine's groups atomically. A newer capture wins over a
    /// duplicate or a delayed retry. The service bounds the clock against its
    /// own before calling this method.
    ///
    /// # Errors
    /// Refuses oversized or invalid snapshots. Reports any storage error.
    pub async fn replace(
        &self,
        machine: Uuid,
        captured: i64,
        groups: Vec<Group>,
    ) -> Result<(), Error> {
        self.replace_at(machine, captured, groups, None, || true)
            .await
    }

    /// Commit a delivery and remove expired records in the same transaction.
    ///
    /// # Errors
    /// Reports invalid input or a SQLite write failure. The source can retry
    /// the same snapshot after a write failure or a lost acknowledgement.
    pub async fn replace_recent(
        &self,
        machine: Uuid,
        snapshot: Snapshot,
        now: i64,
    ) -> Result<(), Error> {
        self.replace_recent_if(machine, snapshot, now, || true)
            .await
    }

    /// Commit a network delivery only if its authority is still valid when
    /// the queued transaction starts. A cancelled job never changes storage.
    ///
    /// # Errors
    /// Refuses invalid snapshots or withdrawn authority and reports SQLite
    /// or worker failures so the producer can keep a fresh snapshot for retry.
    pub async fn replace_recent_if(
        &self,
        machine: Uuid,
        snapshot: Snapshot,
        now: i64,
        authorized: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<(), Error> {
        self.replace_at(
            machine,
            snapshot.captured,
            snapshot.groups,
            Some(now),
            authorized,
        )
        .await
    }

    /// Share validation and replacement between local captures and deliveries.
    async fn replace_at(
        &self,
        machine: Uuid,
        captured: i64,
        groups: Vec<Group>,
        now: Option<i64>,
        authorized: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<(), Error> {
        if captured <= 0
            || groups.len() > Event::ALL.len()
            || groups.iter().any(|group| group.repeat == 0)
        {
            return Err(Error::Bounds);
        }
        let mut seen = [false; Event::ALL.len()];
        for group in &groups {
            if std::mem::replace(&mut seen[group.event.index()], true) {
                return Err(Error::Bounds);
            }
        }
        self.db
            .write(move |tx| {
                if !authorized() {
                    return Err(Error::AuthorityEnded);
                }
                if let Some(now) = now {
                    prune(tx, now)?;
                }
                let slot = tx
                    .query_row(
                        "INSERT INTO machines(machine, captured) VALUES (?1, ?2)
                         ON CONFLICT(machine) DO UPDATE SET captured = excluded.captured
                         WHERE captured < excluded.captured RETURNING slot",
                        params![machine.as_bytes().as_slice(), captured],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?;
                let Some(slot) = slot else {
                    return Ok(());
                };
                let first = first_row(slot)?;
                tx.execute(
                    "DELETE FROM summaries WHERE rowid BETWEEN ?1 AND ?2",
                    [first, first + ROWS_PER_MACHINE - 1],
                )?;
                let mut insert = tx.prepare_cached(
                    "INSERT INTO summaries(rowid, event, repeats, label)
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for (row, group) in (first..).zip(groups) {
                    insert.execute(params![
                        row,
                        group.event.label(),
                        group.repeat,
                        group.event.label()
                    ])?;
                }
                Ok(())
            })
            .await
    }

    /// Return recent matches for the granted machine. The filter is part of
    /// the FTS5 scan, before the result limit, even if other machines match.
    ///
    /// # Errors
    /// Refuses queries beyond the parser's bounds or reports a storage error.
    pub async fn search(&self, machine: Uuid, query: &str, now: i64) -> Result<Vec<Group>, Error> {
        Self::validate_query(query)?;
        let words: Vec<_> = query_words(query)
            .map(|word| format!("\"{word}\""))
            .collect();
        if words.is_empty() {
            return Ok(Vec::new());
        }
        let query = words.join(" AND ");
        self.db
            .read(move |tx| {
                let slot = tx
                    .query_row(
                        "SELECT slot FROM machines WHERE machine = ?1 AND captured > ?2",
                        params![
                            machine.as_bytes().as_slice(),
                            now.saturating_sub(RECENT_SECONDS)
                        ],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?;
                let Some(slot) = slot else {
                    return Ok(Vec::new());
                };
                let first = first_row(slot)?;
                let mut select = tx.prepare_cached(
                    "SELECT event, repeats FROM summaries
                     WHERE summaries MATCH ?1 AND rowid BETWEEN ?2 AND ?3
                     ORDER BY rowid LIMIT 20",
                )?;
                select
                    .query_map(params![query, first, first + ROWS_PER_MACHINE - 1], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
                    })?
                    .map(|row| {
                        let (label, repeat) = row?;
                        let event = Event::from_label(&label).ok_or(Error::Bounds)?;
                        Ok(Group { event, repeat })
                    })
                    .collect()
            })
            .await
    }

    /// Remove expired data in one writer transaction. Call even when the
    /// deployment has stopped sending summaries.
    ///
    /// # Errors
    /// Reports an invalid slot or SQLite error.
    pub async fn expire(&self, now: i64) -> Result<(), Error> {
        self.db.write(move |tx| prune(tx, now)).await
    }
}

/// Remove rows whose summaries can no longer be returned by the reader.
fn prune(tx: &infraternal_db::rusqlite::Transaction<'_>, now: i64) -> Result<(), Error> {
    let cutoff = now.saturating_sub(RECENT_SECONDS);
    let mut remove = tx.prepare_cached("DELETE FROM summaries WHERE rowid BETWEEN ?1 AND ?2")?;
    let mut select = tx.prepare_cached("SELECT slot FROM machines WHERE captured <= ?1")?;
    let slots = select.query_map([cutoff], |row| row.get::<_, i64>(0))?;
    for slot in slots {
        let first = first_row(slot?)?;
        remove.execute([first, first + ROWS_PER_MACHINE - 1])?;
    }
    tx.execute("DELETE FROM machines WHERE captured <= ?1", [cutoff])?;
    Ok(())
}

/// Compute a slot's inclusive start and leave room for its inclusive end.
fn first_row(slot: i64) -> Result<i64, Error> {
    let first = slot.checked_mul(ROWS_PER_MACHINE).ok_or(Error::Bounds)?;
    first
        .checked_add(ROWS_PER_MACHINE - 1)
        .ok_or(Error::Bounds)?;
    Ok(first)
}
