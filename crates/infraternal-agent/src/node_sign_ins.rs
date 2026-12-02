//! Which sign-ins have ended, and which permissions a node has admitted, so a
//! node can end direct connections at once when a person signs out and let a
//! client resume without a new permission while the shell is still theirs
//! (contracts/node-service.md, provisional: J1527).
//!
//! The coordinator tells the node `node.sign_in.end` over its control channel
//! when a sign-in ends. The node then closes every connection admitted under that
//! sign-in (the shell keeps running), and refuses any later admission that names
//! it. Both lists are memory only: after an agent restart a client needs a new
//! permission, which the coordinator no longer gives to a signed-out person.

use infraternal_plugin_remote::node_permission::Permission;
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tokio::sync::watch;
use uuid::Uuid;

/// How long an ended sign-in stays on the list: longer than a permission lives,
/// so a permission issued before the sign-out is never admitted after it.
pub const ENDED_FOR: Duration = Duration::from_hours(24);
/// The most ended sign-ins kept; the oldest go first.
const MAX_ENDED: usize = 4096;
/// How long an admitted permission may be resumed after it expired.
pub const RESUME_FOR: Duration = Duration::from_hours(24);
/// The most admitted permissions kept for resuming; the oldest go first.
const MAX_RESUMABLE: usize = 4096;

/// The lists of one node process.
#[derive(Default)]
struct Ledger {
    /// Sign-ins that ended, and when the node learned of it.
    ended: HashMap<Uuid, Instant>,
    /// One signal for each sign-in with live connections; `true` means ended.
    live: HashMap<Uuid, watch::Sender<bool>>,
}

/// The process's ledger of sign-ins.
static LEDGER: LazyLock<Mutex<Ledger>> = LazyLock::new(Mutex::default);

/// Tell the node that `sign_in` ended: its connections close and its
/// permissions are refused from now on. Safe to repeat.
pub fn end(sign_in: Uuid) {
    let mut ledger = LEDGER.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    ledger
        .ended
        .retain(|_, learned| now.duration_since(*learned) < ENDED_FOR);
    if ledger.ended.len() >= MAX_ENDED
        && let Some(oldest) = ledger
            .ended
            .iter()
            .min_by_key(|(_, learned)| **learned)
            .map(|(id, _)| *id)
    {
        ledger.ended.remove(&oldest);
    }
    ledger.ended.insert(sign_in, now);
    if let Some(signal) = ledger.live.remove(&sign_in) {
        signal.send_replace(true);
    }
}

/// Whether `sign_in` has ended.
#[must_use]
pub fn ended(sign_in: Uuid) -> bool {
    let ledger = LEDGER.lock().unwrap_or_else(PoisonError::into_inner);
    ledger
        .ended
        .get(&sign_in)
        .is_some_and(|learned| learned.elapsed() < ENDED_FOR)
}

/// Watch `sign_in` for its end: `None` when it already ended, otherwise a
/// receiver that turns `true` when it does. Holding no receiver costs nothing.
#[must_use]
pub fn watch(sign_in: Uuid) -> Option<watch::Receiver<bool>> {
    let mut ledger = LEDGER.lock().unwrap_or_else(PoisonError::into_inner);
    if ledger
        .ended
        .get(&sign_in)
        .is_some_and(|learned| learned.elapsed() < ENDED_FOR)
    {
        return None;
    }
    ledger.live.retain(|_, signal| signal.receiver_count() > 0);
    Some(
        ledger
            .live
            .entry(sign_in)
            .or_insert_with(|| watch::Sender::new(false))
            .subscribe(),
    )
}

/// What a node remembers about one permission it admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Admitted {
    /// The client key the permission named.
    client_key: [u8; 32],
    /// When the node admitted it.
    at: Instant,
}

/// The permissions one node admitted, so a client may resume under one after
/// it expired. A node never creates an entry for a permission it refused.
#[derive(Default)]
pub struct Resumable {
    admitted: Mutex<HashMap<Uuid, Admitted>>,
}

impl Resumable {
    /// Remember that `permission` was admitted.
    pub fn admitted(&self, permission: &Permission) {
        let mut admitted = self.admitted.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        admitted.retain(|_, entry| now.duration_since(entry.at) < RESUME_FOR);
        if admitted.len() >= MAX_RESUMABLE
            && let Some(oldest) = admitted
                .iter()
                .min_by_key(|(_, entry)| entry.at)
                .map(|(id, _)| *id)
        {
            admitted.remove(&oldest);
        }
        admitted.insert(
            permission.id,
            Admitted {
                client_key: permission.client_key,
                at: now,
            },
        );
    }

    /// Whether the node admitted exactly this permission (its id and client key)
    /// less than [`RESUME_FOR`] ago, and its sign-in has not ended.
    #[must_use]
    pub fn may_resume(&self, permission: &Permission) -> bool {
        if permission.sign_in.is_some_and(ended) {
            return false;
        }
        self.admitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&permission.id)
            .is_some_and(|entry| {
                entry.client_key == permission.client_key && entry.at.elapsed() < RESUME_FOR
            })
    }
}

/// Tests of the ledger and the resume list.
#[cfg(test)]
#[path = "node_sign_ins_tests.rs"]
mod tests;
