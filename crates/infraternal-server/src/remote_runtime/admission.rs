//! Keep terminal opens and upgrades mutually safe without holding a lock across network calls.
//!
//! Opens are admitted only where a browser terminal opens over the mesh (`session_permit`), so the
//! open side is compiled with `mesh` (or tests); the promotion side that blocks opens is compiled
//! with `ssh` (or tests), where root upgrades run.

use super::RemoteHosts;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering as AtomicOrdering},
};
use tokio::sync::Notify;
use uuid::Uuid;

/// Tracks one host's in-flight opens and whether a promotion has closed admission.
///
/// The promotion bit and opener count share one atomic word, so opening and
/// closing admission have a single linearization point without a lock held over
/// remote or database awaits.
pub(super) struct TerminalAdmission {
    /// The high bit closes admission; the remaining bits count admitted opens.
    pub(super) state: AtomicUsize,
    /// Wakes the single promotion that is waiting for admitted opens to finish.
    opens_drained: Notify,
}

/// Why a host's terminal admission turned an open away.
///
/// Only [`AdmissionRefused::Upgrading`] tells the person the host is being upgraded (D393), so it
/// must come from the promotion guard's own bit and nothing else: a broken admission map would
/// otherwise make every host look "being upgraded" for good.
#[cfg(any(feature = "mesh", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionRefused {
    /// A root upgrade (D376) holds this host's admission closed. It reopens by itself when the
    /// promotion guard drops: on commit, rollback, failure or cancel.
    Upgrading,
    /// Any other refusal: the admission map's lock was poisoned, or the open counter is full.
    Unavailable,
}

/// Keeps a remote terminal open inside its admission window until its row is persisted.
#[cfg(any(feature = "mesh", test))]
pub(crate) struct TerminalOpenGuard {
    /// Its count keeps a promotion from passing the final session census.
    admission: Arc<TerminalAdmission>,
}

/// Keeps a host's terminal-open admission closed for one complete promotion.
#[cfg(any(feature = "ssh", test))]
pub(crate) struct TerminalPromotionGuard {
    /// Dropping the guard reopens this host without holding a lock across awaits.
    admission: Arc<TerminalAdmission>,
}

/// The highest bit marks a promotion; every lower bit is available for open counts.
const PROMOTION_ACTIVE: usize = 1usize << (usize::BITS - 1);
/// Counts in-flight opens without allowing the promotion flag to be overwritten.
pub(super) const OPEN_COUNT_MASK: usize = !PROMOTION_ACTIVE;

impl TerminalAdmission {
    /// Admit one open if promotion has not closed this host, refusing counter overflow.
    ///
    /// The refusal names its cause: the promotion bit is `Upgrading`, a full counter is
    /// `Unavailable`. Both are read from the same atomic word the open would claim, so the reason
    /// is exact at the moment of refusal.
    #[cfg(any(feature = "mesh", test))]
    fn admit(self: &Arc<Self>) -> Result<TerminalOpenGuard, AdmissionRefused> {
        let mut current = self.state.load(AtomicOrdering::Acquire);
        loop {
            if current & PROMOTION_ACTIVE != 0 {
                return Err(AdmissionRefused::Upgrading);
            }
            if current & OPEN_COUNT_MASK == OPEN_COUNT_MASK {
                return Err(AdmissionRefused::Unavailable);
            }
            match self.state.compare_exchange_weak(
                current,
                current + 1,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(TerminalOpenGuard {
                        admission: Arc::clone(self),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Close admission, then wait until every already-admitted open has finished.
    #[cfg(any(feature = "ssh", test))]
    async fn block(self: &Arc<Self>) -> Result<TerminalPromotionGuard, ()> {
        let mut current = self.state.load(AtomicOrdering::Acquire);
        loop {
            if current & PROMOTION_ACTIVE != 0 {
                return Err(());
            }
            match self.state.compare_exchange_weak(
                current,
                current | PROMOTION_ACTIVE,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }

        // Construct the reopening guard before waiting so cancellation cannot
        // leave terminal admission closed forever.
        let promotion = TerminalPromotionGuard {
            admission: Arc::clone(self),
        };
        loop {
            let notified = self.opens_drained.notified();
            if self.state.load(AtomicOrdering::Acquire) & OPEN_COUNT_MASK == 0 {
                break;
            }
            notified.await;
        }
        Ok(promotion)
    }
}

#[cfg(any(feature = "mesh", test))]
impl Drop for TerminalOpenGuard {
    /// Release this open and wake a promotion when it was the final in-flight one.
    fn drop(&mut self) {
        let previous = self.admission.state.fetch_sub(1, AtomicOrdering::AcqRel);
        if previous & OPEN_COUNT_MASK == 1 && previous & PROMOTION_ACTIVE != 0 {
            self.admission.opens_drained.notify_one();
        }
    }
}

#[cfg(any(feature = "ssh", test))]
impl Drop for TerminalPromotionGuard {
    /// Reopen this host when promotion commits, rolls back or is cancelled.
    fn drop(&mut self) {
        self.admission
            .state
            .fetch_and(OPEN_COUNT_MASK, AtomicOrdering::Release);
    }
}

impl RemoteHosts {
    /// Find or create a host's admission state without keeping one per host forever.
    ///
    /// The map mutex protects only a lookup or insertion; no await happens while it is held.
    /// Weak entries let state disappear after its last open or promotion finishes.
    pub(super) fn terminal_admission(&self, id: Uuid) -> Result<Arc<TerminalAdmission>, ()> {
        let mut admissions = self.10.lock().map_err(|_| ())?;
        admissions.retain(|_, admission| admission.strong_count() > 0);
        if let Some(admission) = admissions.get(&id).and_then(std::sync::Weak::upgrade) {
            return Ok(admission);
        }
        let admission = Arc::new(TerminalAdmission {
            state: AtomicUsize::new(0),
            opens_drained: Notify::new(),
        });
        admissions.insert(id, Arc::downgrade(&admission));
        Ok(admission)
    }

    /// Refuse terminal opens while a promotion owns its admission window.
    ///
    /// The error says why (see [`AdmissionRefused`]); a poisoned admission map is `Unavailable`,
    /// never `Upgrading`. Callers check that the person owns the host first, so the upgrade state
    /// is only ever told to the host's owner.
    #[cfg(any(feature = "mesh", test))]
    pub(crate) fn admit_terminal_open(
        &self,
        id: Uuid,
    ) -> Result<TerminalOpenGuard, AdmissionRefused> {
        self.terminal_admission(id)
            .map_err(|()| AdmissionRefused::Unavailable)?
            .admit()
    }

    /// Acquire terminal-open exclusion for the duration of a promotion.
    #[cfg(any(feature = "ssh", test))]
    pub(crate) async fn block_terminal_opens(
        &self,
        id: Uuid,
    ) -> Result<TerminalPromotionGuard, ()> {
        self.terminal_admission(id)?.block().await
    }
}
