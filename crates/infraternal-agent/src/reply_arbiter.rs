//! One reply per terminal query across the paths that reach this node [D307], #580.
//!
//! The server lets one reply through among the browsers it relays. A client
//! connected directly to this node is outside that, so while a session has a
//! direct viewer, both paths ask this one table before a reply reaches the
//! shell: a direct reply must answer a query this node saw less than a second
//! ago, and a server reply is dropped only if a direct viewer already answered
//! the same query. A session with no direct viewer costs one lookup per reply
//! and nothing per byte of output.

use infraternal_plugin_api::terminal_queries::Registry;
#[cfg(all(feature = "remote", target_os = "linux"))]
use std::collections::HashMap;
use std::{
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
    time::Instant,
};

/// The query table and how many direct viewers each watched session has.
#[derive(Default)]
struct Arbiter {
    queries: Registry,
    #[cfg(all(feature = "remote", target_os = "linux"))]
    viewers: HashMap<[u8; 16], usize>,
}

/// One table for this infraternal agent process.
static ARBITER: LazyLock<Mutex<Arbiter>> = LazyLock::new(Mutex::default);

/// The table; a panic elsewhere never leaves it unusable.
fn arbiter() -> MutexGuard<'static, Arbiter> {
    ARBITER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a reply the server already admitted should reach the shell.
pub(crate) fn coordinator_reply(session: [u8; 16], query_seq: u64) -> bool {
    arbiter()
        .queries
        .claim_admitted(session, query_seq, Instant::now())
}

/// Whether a direct viewer's reply should reach the shell.
#[cfg(feature = "remote")]
pub(crate) fn direct_reply(session: [u8; 16], query_seq: u64, bytes: &[u8]) -> bool {
    arbiter()
        .queries
        .claim(session, query_seq, bytes, Instant::now())
        .is_some()
}

/// Watches one session's output while a direct viewer is attached to it.
/// Dropping the last one releases the session's output positions; its reply
/// claims stay until their own deadline, so the next viewer cannot repeat a reply.
#[cfg(all(feature = "remote", target_os = "linux"))]
pub(crate) struct DirectViewer {
    session: [u8; 16],
}

#[cfg(all(feature = "remote", target_os = "linux"))]
impl DirectViewer {
    /// Start watching `session`.
    pub(crate) fn new(session: [u8; 16]) -> Self {
        *arbiter().viewers.entry(session).or_default() += 1;
        Self { session }
    }

    /// Record output at position `seq` on its way to a direct viewer.
    pub(crate) fn observe(&self, seq: u64, bytes: &[u8]) {
        arbiter()
            .queries
            .observe(self.session, None, seq, bytes, Instant::now());
    }
}

#[cfg(all(feature = "remote", target_os = "linux"))]
impl Drop for DirectViewer {
    fn drop(&mut self) {
        let mut table = arbiter();
        let left = table.viewers.get_mut(&self.session).map(|count| {
            *count -= 1;
            *count
        });
        if left == Some(0) {
            table.viewers.remove(&self.session);
            table.queries.release(self.session, Instant::now());
        }
    }
}
