//! Keep terminal opens and upgrades mutually safe without holding a lock across network calls.

use super::RemoteHosts;
#[cfg(any(feature = "mesh", test))]
use crate::embedded::EmbeddedAgent;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering as AtomicOrdering},
};
#[cfg(any(feature = "mesh", test))]
use tokio::sync::Mutex;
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
    /// Serializes the new enrollment's one-time restore across simultaneous shell opens.
    #[cfg(any(feature = "mesh", test))]
    login_restore: Mutex<()>,
}

/// Why a host's terminal admission turned an open away.
///
/// Only [`AdmissionRefused::Upgrading`] tells the person the host is being upgraded (D393), so it
/// must come from the promotion guard's own bit and nothing else: a broken admission map would
/// otherwise make every host look "being upgraded" for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionRefused {
    /// A root upgrade (D376) holds this host's admission closed. It reopens by itself when the
    /// promotion guard drops: on commit, rollback, failure or cancel.
    Upgrading,
    /// Any other refusal: the admission map's lock was poisoned, or the open counter is full.
    Unavailable,
}

/// Keeps a remote terminal open inside its admission window until its row is persisted.
pub(crate) struct TerminalOpenGuard {
    /// Its count keeps a promotion from passing the final session census.
    admission: Arc<TerminalAdmission>,
}

#[cfg(any(feature = "mesh", test))]
impl TerminalOpenGuard {
    /// A new, passkey-approved system enrollment can carry one durable restore.
    /// The host must have consumed the matching join receipt and acknowledged the
    /// restore before we spend it. An ordinary reconnect never creates a grant.
    pub(crate) async fn restore_approved_login(
        &self,
        pool: &sqlx::SqlitePool,
        host: Uuid,
        person: Uuid,
        actor: &EmbeddedAgent,
    ) -> Result<(), crate::embedded::AgentError> {
        use crate::embedded::AgentError;
        let _restore = self.admission.login_restore.lock().await;
        let owner = person.to_string();
        let pending: Option<bool> = sqlx::query_scalar(
            "SELECT login_restore_pending FROM remote_hosts h
             JOIN users u ON u.id=h.owner_id
             WHERE h.id=? AND h.owner_id=? AND h.revoked_at IS NULL AND u.removed_at IS NULL
               AND h.mode='rootful' AND h.device_approved=1
               AND NOT EXISTS(SELECT 1 FROM remote_login_cleanup q WHERE q.host_id=h.id AND q.confirmed=0)
               AND NOT EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id)
               AND EXISTS(SELECT 1 FROM remote_join_tokens j WHERE j.host_id=h.id AND j.consumed_at IS NOT NULL)",
        )
        .bind(host.as_bytes().as_slice())
        .bind(&owner)
        .fetch_optional(pool)
        .await
        .map_err(|_| AgentError::Unavailable)?;
        match pending {
            Some(false) => return Ok(()),
            Some(true) => {}
            None => return Err(AgentError::Unavailable),
        }
        actor.restore_login(person).await?;
        sqlx::query("UPDATE remote_hosts SET login_restore_pending=0 WHERE id=? AND owner_id=?")
            .bind(host.as_bytes().as_slice())
            .bind(owner)
            .execute(pool)
            .await
            .map_err(|_| AgentError::Unavailable)?;
        Ok(())
    }

    /// [`TerminalOpenGuard::restore_approved_login`] in a task of its own, awaited here.
    ///
    /// A browser that goes away drops its request's future. Dropped between the device's
    /// reply and the cleared flag, the restore would stay owed and be sent again on the next
    /// open. The task finishes the restore whatever happens to the caller, and holds its own
    /// admission so a root upgrade still waits for it (D393). It is bounded by the restore's
    /// own 10 s call time.
    ///
    /// # Errors
    /// [`AgentError::Unavailable`](crate::embedded::AgentError) when the admission closed for
    /// an upgrade or the task failed, else whatever the restore answered.
    #[cfg(feature = "mesh")]
    pub(crate) async fn restore_approved_login_to_completion(
        &self,
        pool: &sqlx::SqlitePool,
        host: Uuid,
        person: Uuid,
        actor: &EmbeddedAgent,
    ) -> Result<(), crate::embedded::AgentError> {
        use crate::embedded::AgentError;
        let guard = self
            .admission
            .admit()
            .map_err(|_| AgentError::Unavailable)?;
        let (pool, actor) = (pool.clone(), actor.clone());
        tokio::spawn(async move {
            guard
                .restore_approved_login(&pool, host, person, &actor)
                .await
        })
        .await
        .map_err(|_| AgentError::Unavailable)?
    }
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
            #[cfg(any(feature = "mesh", test))]
            login_restore: Mutex::new(()),
        });
        admissions.insert(id, Arc::downgrade(&admission));
        Ok(admission)
    }

    /// Refuse terminal opens while a promotion owns its admission window.
    ///
    /// The error says why (see [`AdmissionRefused`]); a poisoned admission map is `Unavailable`,
    /// never `Upgrading`. Callers check that the person owns the host first, so the upgrade state
    /// is only ever told to the host's owner.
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
