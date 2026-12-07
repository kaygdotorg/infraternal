//! Recent D260 log summaries, stored on the node that holds the logs role.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use serde::{Deserialize, Serialize};
/// Source-redacted Linux journal capture.
#[cfg(target_os = "linux")]
pub mod capture;

/// FTS5 and its WAL reader and writer workers.
mod store;
pub use store::Store;

/// Recent warnings and errors stay searchable for fifteen minutes (D260).
const RECENT_SECONDS: i64 = 15 * 60;

/// A query on an admitted logs reader, always scoped to its signed machine.
pub const SEARCH_ACTION: &str = "logs.summary.search";

/// The only event categories a source can send. Arbitrary text from local
/// logs is never indexed or accepted by the node's wire representation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// The operating system reported a service failure.
    ServiceFailed,
    /// The kernel reported an error.
    KernelError,
    /// The kernel reported a warning.
    KernelWarning,
    /// A non-kernel source reported an error.
    SystemError,
    /// A non-kernel source reported a warning.
    SystemWarning,
}

impl Event {
    /// Stable event order for bounding and deduplicating one snapshot.
    const ALL: [Self; 5] = [
        Self::ServiceFailed,
        Self::KernelError,
        Self::KernelWarning,
        Self::SystemError,
        Self::SystemWarning,
    ];

    /// Stable index in the snapshot's fixed event set.
    const fn index(self) -> usize {
        self as usize
    }

    /// Searchable label. Each comes from the program, so it is safe to index.
    const fn label(self) -> &'static str {
        match self {
            Self::ServiceFailed => "Service failed",
            Self::KernelError => "Kernel error",
            Self::KernelWarning => "Kernel warning",
            Self::SystemError => "System error",
            Self::SystemWarning => "System warning",
        }
    }

    /// Restore a group category from its fixed indexed label.
    fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|event| event.label() == label)
    }
}

/// Repeats of one source-redacted event category within the capture window.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    /// Fixed category, with no machine-supplied text.
    pub event: Event,
    /// How many records contributed to this group.
    pub repeat: u32,
}

/// The groups visible to the reader for the one machine in its grant.
#[derive(Serialize)]
pub struct SearchReply {
    /// Only source-redacted event categories reach the reply.
    pub groups: Vec<Group>,
}

/// The signed permission names the machine, so the payload has no machine field.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Timestamp of the end of the source's fifteen-minute window.
    pub captured: i64,
    /// Only typed category counters can reach the index.
    pub groups: Vec<Group>,
}

impl Snapshot {
    /// Check the capture window against the receiver's clock. Use the same
    /// forward clock allowance as the authenticated transport.
    #[must_use]
    pub fn is_current(&self, now: i64, clock_skew: i64) -> bool {
        self.captured <= now.saturating_add(clock_skew)
            && self.captured > now.saturating_sub(RECENT_SECONDS)
    }
}

/// Reasons to refuse a summary or search.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The query has too many words or bytes.
    #[error(
        "Use at most {} words and {} bytes in a log search.",
        store::MAX_QUERY_WORDS,
        store::MAX_QUERY_BYTES
    )]
    QueryBounds,
    /// Summary data or an index entry was outside its bounds.
    #[error("logs input is outside its bounds")]
    Bounds,
    /// The collector or producer authority ended before the write ran.
    #[error("logs write authority ended")]
    AuthorityEnded,
    /// Connection pool or transaction failure.
    #[error(transparent)]
    Database(#[from] infraternal_db::Error),
    /// SQLite could not execute a statement.
    #[error(transparent)]
    Sqlite(#[from] infraternal_db::rusqlite::Error),
}

/// Storage tests use the same WAL pool and FTS5 index as a logs node.
#[cfg(test)]
mod tests;
