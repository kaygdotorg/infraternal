//! Count each device's in-flight terminal opens without holding a lock across network calls.
//!
//! Opens are admitted only where a browser terminal opens over the mesh (`session_permit`), so
//! this module is compiled with `mesh` (or tests).

use super::RemoteHosts;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering as AtomicOrdering},
};
use uuid::Uuid;

/// Tracks one device's in-flight opens.
///
/// The count is one atomic word, so admitting and releasing an open have a single
/// linearization point without a lock held over remote or database awaits.
pub(super) struct TerminalAdmission {
    /// The number of admitted opens.
    pub(super) state: AtomicUsize,
}

/// Why a device's terminal admission turned an open away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionRefused {
    /// The admission map's lock was poisoned, or the open counter is full.
    Unavailable,
}

/// Keeps a remote terminal open inside its admission window until its row is persisted.
pub(crate) struct TerminalOpenGuard {
    /// The device's admission whose count this open holds until it drops.
    admission: Arc<TerminalAdmission>,
}

/// A full counter: no further open is admitted until one drops.
pub(super) const OPEN_COUNT_MASK: usize = usize::MAX;

impl TerminalAdmission {
    /// Admit one open, refusing counter overflow as `Unavailable`.
    fn admit(self: &Arc<Self>) -> Result<TerminalOpenGuard, AdmissionRefused> {
        let mut current = self.state.load(AtomicOrdering::Acquire);
        loop {
            if current == OPEN_COUNT_MASK {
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
}

impl Drop for TerminalOpenGuard {
    /// Release this open.
    fn drop(&mut self) {
        self.admission.state.fetch_sub(1, AtomicOrdering::AcqRel);
    }
}

impl RemoteHosts {
    /// Find or create a host's admission state without keeping one per host forever.
    ///
    /// The map mutex protects only a lookup or insertion; no await happens while it is held.
    /// Weak entries let state disappear after its last open finishes.
    pub(super) fn terminal_admission(&self, id: Uuid) -> Result<Arc<TerminalAdmission>, ()> {
        let mut admissions = self.9.lock().map_err(|_| ())?;
        admissions.retain(|_, admission| admission.strong_count() > 0);
        if let Some(admission) = admissions.get(&id).and_then(std::sync::Weak::upgrade) {
            return Ok(admission);
        }
        let admission = Arc::new(TerminalAdmission {
            state: AtomicUsize::new(0),
        });
        admissions.insert(id, Arc::downgrade(&admission));
        Ok(admission)
    }

    /// Admit one terminal open on device `id`, counted until its guard drops.
    ///
    /// A poisoned admission map or a full counter is refused as
    /// [`AdmissionRefused::Unavailable`].
    pub(crate) fn admit_terminal_open(
        &self,
        id: Uuid,
    ) -> Result<TerminalOpenGuard, AdmissionRefused> {
        self.terminal_admission(id)
            .map_err(|()| AdmissionRefused::Unavailable)?
            .admit()
    }
}
