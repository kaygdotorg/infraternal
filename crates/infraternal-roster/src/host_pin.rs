//! A host's own verified copy of the roster (U5 slice S3, #801, D449, D491).
//!
//! A host trusts only what it verified itself. It starts from an anchor it got
//! at admission, over a path the server cannot forge: the deployment, the
//! genesis digest and a floor generation. From then on it keeps a
//! [`PinStore`] in its own data folder and moves forward only through changes
//! whose signatures verify from that anchor. The server carries the bytes; it
//! can withhold changes (the accepted D449 cost) but it cannot invent one.
//!
//! [`HostPin`] is the store plus the verifier. [`PinnedView`] is what the rest
//! of the host reads: its own record and roles, and which peer holds which
//! `WireGuard` key, all at the pinned generation.
//!
//! # Cost on a reconnect
//!
//! A reconnect compares head tuples ([`crate::gossip::compare`]). With equal
//! heads the host does nothing else: no extra round trip, no signature check,
//! no disk write. Only a newer generation costs a signature check per change
//! and one synced append to the store, and only after that does the view move.
//!
//! # What the host refuses
//!
//! - A genesis that does not match the anchor, a change that does not verify
//!   or does not extend the stored head (the [`crate::Verifier`] rules).
//! - At admission, a roster that does not hold this host's own record with
//!   its own identity key, or that stops below the floor. The generation
//!   where its own record appears is therefore the host's first floor: a
//!   server cannot later hand it a roster from before its admission.
//! - A stored roster of another deployment than the anchor's.

use std::path::PathBuf;
use std::sync::Arc;

use crate::error::RosterError;
use crate::gossip::{HeadTuple, Next, compare};
use crate::ids::InstallationId;
use crate::object::GenesisPin;
use crate::record::{CompositeKey, MachineRecord};
use crate::roles::HostRole;
use crate::state::RosterState;
use crate::store::{PinStore, StoreError};
use crate::verify::{Offer, Verifier};

/// What this host verified of the signed roster, at its pin.
///
/// Cheap to clone and share: the state is behind an `Arc`, and a new view is
/// made only when a new generation is verified and stored.
#[derive(Debug, Clone)]
pub struct PinnedView {
    /// Deployment, generation and generation ID of the pinned head.
    pub head: HeadTuple,
    /// The verified state at `head`.
    pub state: Arc<RosterState>,
    /// This host's installation ID (its roster record key).
    pub installation: InstallationId,
}

impl PinnedView {
    /// The pinned generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.head.generation
    }

    /// This host's own record at the pin. `None` means the roster no longer
    /// lists it (removed): it must then act as a host outside the roster.
    #[must_use]
    pub fn own_record(&self) -> Option<&MachineRecord> {
        self.state.machine(&self.installation)
    }

    /// The role tags on this host's own record at the pin, from the closed
    /// list compiled into this build. Other tags are plain labels and are
    /// skipped. Empty when the host is not in the roster.
    pub fn own_roles(&self) -> impl Iterator<Item = HostRole> + '_ {
        self.own_record()
            .into_iter()
            .flat_map(|record| record.tags.iter().filter_map(HostRole::from_tag))
    }

    /// The live host whose record holds exactly this `WireGuard` key, if any.
    /// A removed or rotated-out key finds nothing.
    #[must_use]
    pub fn peer_by_wireguard(&self, key: &[u8; 32]) -> Option<&MachineRecord> {
        self.state.machine_by_wireguard(key)
    }
}

/// Why a host refused a roster.
#[derive(Debug, thiserror::Error)]
pub enum HostPinError {
    /// Reading or writing the pin store failed, or its data did not verify.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A signature, digest, parent or deployment check failed.
    #[error(transparent)]
    Roster(#[from] RosterError),
    /// At admission, the verified roster has no record for this host with its
    /// own identity key.
    #[error("the roster does not list this host with its identity key")]
    NotAMember,
    /// The verified roster is older than the anchor's floor.
    #[error("roster generation {got} is older than the floor {floor}")]
    Rollback {
        /// The lowest generation this host accepts.
        floor: u64,
        /// The generation the offered roster reaches.
        got: u64,
    },
    /// The stored roster belongs to another deployment than the anchor.
    #[error("the stored roster belongs to another deployment")]
    WrongDeployment,
}

/// A host's verified roster and the store that keeps it across restarts.
#[derive(Debug)]
pub struct HostPin {
    /// The on-disk copy; written before the view moves.
    store: PinStore,
    /// The verified chain.
    verifier: Verifier,
    /// The view handed to readers, replaced only after a stored change.
    view: Arc<PinnedView>,
}

impl HostPin {
    /// Admit this host's roster: verify `genesis` against `anchor`, apply
    /// `changes` in order, require this host's own record with `identity` and
    /// a generation of at least `floor`, then store it in `dir`.
    ///
    /// Anything stored in `dir` before is replaced. Call this only at
    /// admission or for an explicit re-pair, never with a server's word alone.
    ///
    /// # Errors
    /// [`HostPinError::NotAMember`], [`HostPinError::Rollback`], a verify
    /// error, or a store error.
    pub fn admit(
        dir: impl Into<PathBuf>,
        installation: InstallationId,
        identity: &CompositeKey,
        anchor: &GenesisPin,
        floor: u64,
        genesis: &[u8],
        changes: &[&[u8]],
    ) -> Result<Self, HostPinError> {
        let mut verifier = Verifier::from_genesis(genesis, anchor)?;
        for change in changes {
            match verifier.offer(change)? {
                Offer::Applied | Offer::Known | Offer::Stale => {}
                Offer::Gap { .. } => break,
            }
        }
        let got = verifier.head().generation;
        if got < floor {
            return Err(HostPinError::Rollback { floor, got });
        }
        if !verifier.view().authorizes(&installation, identity) {
            return Err(HostPinError::NotAMember);
        }
        let mut store = PinStore::open(dir)?;
        store.initialize(&verifier)?;
        Ok(Self::with(store, verifier, installation))
    }

    /// Reopen the roster stored in `dir` at start-up. Every stored change is
    /// verified again ([`PinStore::load`]); the result must belong to the
    /// anchor's deployment.
    ///
    /// # Errors
    /// [`StoreError::Empty`] (inside [`HostPinError::Store`]) when this host
    /// was never admitted, [`HostPinError::WrongDeployment`], or a store or
    /// verify error.
    pub fn load(
        dir: impl Into<PathBuf>,
        installation: InstallationId,
        anchor: &GenesisPin,
    ) -> Result<Self, HostPinError> {
        let mut store = PinStore::open(dir)?;
        let verifier = store.load()?;
        if verifier.head().deployment != anchor.deployment {
            return Err(HostPinError::WrongDeployment);
        }
        Ok(Self::with(store, verifier, installation))
    }

    /// Wrap a verified chain and publish its first view.
    fn with(store: PinStore, verifier: Verifier, installation: InstallationId) -> Self {
        let view = Arc::new(PinnedView {
            head: verifier.head(),
            state: verifier.view(),
            installation,
        });
        Self {
            store,
            verifier,
            view,
        }
    }

    /// The head tuple this host sends on a reconnect.
    #[must_use]
    pub fn head(&self) -> HeadTuple {
        self.view.head
    }

    /// The current view. It changes only after [`HostPin::apply`] stored a
    /// newer generation.
    #[must_use]
    pub fn view(&self) -> Arc<PinnedView> {
        Arc::clone(&self.view)
    }

    /// What to do about a server's head: [`Next::InSync`] means nothing at
    /// all, with no signature check and no further message.
    #[must_use]
    pub fn next(&self, remote: &HeadTuple) -> Next {
        compare(&self.view.head, remote)
    }

    /// Verify and store changes a server sent after this host's head, in
    /// order. A change already known is skipped; the list may stop early (a
    /// server can withhold), and a change further ahead ends the list. Each
    /// applied change is stored before the view moves.
    ///
    /// Returns `true` when the head moved.
    ///
    /// # Errors
    /// The first change that does not verify (the view keeps every change
    /// verified and stored before it), or a store error. After a store error
    /// the in-memory chain may be ahead of the disk, so the pin reloads
    /// itself from the store before it returns.
    pub fn apply(&mut self, changes: &[&[u8]]) -> Result<bool, HostPinError> {
        let before = self.view.head;
        let mut result = Ok(());
        for change in changes {
            match self.store.offer(&mut self.verifier, change) {
                Ok(Offer::Applied | Offer::Known | Offer::Stale) => {}
                Ok(Offer::Gap { .. }) => break,
                Err(StoreError::Io(error)) => {
                    // The disk did not take the change: go back to what it holds.
                    self.verifier = self.store.load()?;
                    result = Err(StoreError::Io(error).into());
                    break;
                }
                Err(error) => {
                    result = Err(error.into());
                    break;
                }
            }
        }
        if self.store.should_compact() {
            self.store.compact(&self.verifier)?;
        }
        let head = self.verifier.head();
        if head != before {
            self.view = Arc::new(PinnedView {
                head,
                state: self.verifier.view(),
                installation: self.view.installation,
            });
        }
        result.map(|()| head != before)
    }
}
