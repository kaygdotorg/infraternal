//! The peer-side verifier: one per deployment, holding the pinned state.
//!
//! A [`Verifier`] starts from a genesis or checkpoint the caller already
//! trusts (by digest pin) and only ever moves forward:
//!
//! - a change at exactly the next generation, extending the head, is fully
//!   verified and applied ([`Offer::Applied`]);
//! - a change it already has is a no-op ([`Offer::Known`]);
//! - a change older than its retained history cannot be judged and is
//!   ignored ([`Offer::Stale`]); an older head never undoes the pin;
//! - a change further ahead is a gap ([`Offer::Gap`]): fetch the suffix and
//!   offer it in order. Unknown or unverified heads authorize nothing.
//!
//! **Forks.** Under owner choice Q1 a only the keeper orders changes, so two
//! valid children of one parent mean the keeper signed both. When the
//! verifier sees a second keeper-countersigned child of a parent in its
//! retained history, it records both as [`ForkEvidence`] and halts: it
//! keeps serving its pinned state for existing members but refuses every
//! further change until an explicit recovery or re-pair. A higher
//! generation number alone never resolves a fork. Offer changes through
//! [`crate::PinStore::offer`] so the evidence is stored and the halt
//! survives a restart.
//!
//! Publication: [`Verifier::view`] hands out `Arc<RosterState>` snapshots.
//! Applying a change uses copy-on-write, so readers keep a consistent view
//! and only pay for a copy when they still hold the old one.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::apply::{check_change, check_order, commit_change};
use crate::error::RosterError;
use crate::gossip::HeadTuple;
use crate::ids::Digest;
use crate::limits;
use crate::object::{Checkpoint, Delta, Genesis, GenesisPin, Pin, contexts, verify_with};
use crate::record::CompositeKey;
use crate::state::RosterState;

/// One change kept for serving suffixes and checking forks.
#[derive(Debug, Clone)]
pub struct RetainedDelta {
    /// Generation it produced.
    pub generation: u64,
    /// Its generation ID.
    pub digest: Digest,
    /// Its parent head.
    pub parent: Digest,
    /// The keeper key that ordered it, to verify a competing sibling.
    pub ordering_key: CompositeKey,
    /// The exact bytes, as received.
    pub bytes: Arc<[u8]>,
}

/// A retained change as saved on disk: the keeper key that ordered it and
/// its exact bytes.
pub(crate) type SavedChange = (CompositeKey, Arc<[u8]>);

/// What offering a change did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    /// Verified and applied; the head moved forward by one.
    Applied,
    /// Already part of the pinned chain.
    Known,
    /// Older than the retained history; ignored.
    Stale,
    /// Ahead of the head: request the changes after the local generation.
    Gap {
        /// Local head generation.
        local: u64,
        /// Generation the offered change claims.
        offered: u64,
    },
}

/// Two keeper-countersigned children of the same parent.
#[derive(Debug, Clone)]
pub struct ForkEvidence {
    /// Generation both children claim.
    pub generation: u64,
    /// The child in the pinned chain.
    pub ours: Arc<[u8]>,
    /// The competing child.
    pub theirs: Arc<[u8]>,
}

/// Verified roster state for one deployment. Cloning is cheap (the state
/// is shared); the keeper uses a clone to try a recovery before it commits.
#[derive(Debug, Clone)]
pub struct Verifier {
    /// Current state, published to readers by `Arc` clone.
    state: Arc<RosterState>,
    /// The most recent changes, oldest first.
    history: VecDeque<RetainedDelta>,
    /// Set once a fork is proven; every further change is refused.
    halted: Option<ForkEvidence>,
}

impl Verifier {
    /// Start from genesis checked against its out-of-band pin.
    ///
    /// # Errors
    ///
    /// Whatever [`Genesis::verify`] refuses.
    pub fn from_genesis(bytes: &[u8], pin: &GenesisPin) -> Result<Self, RosterError> {
        Ok(Self::from_state(Genesis::verify(bytes, pin)?))
    }

    /// Start from a checkpoint that matches a pin the caller trusts (its
    /// own stored pin, or one received out of band).
    ///
    /// # Errors
    ///
    /// Whatever [`Checkpoint::verify`] refuses.
    pub fn from_checkpoint(bytes: &[u8], pin: &Pin) -> Result<Self, RosterError> {
        Ok(Self::from_state(Checkpoint::verify(bytes, pin)?))
    }

    /// Wrap an already verified state.
    pub(crate) fn from_state(state: RosterState) -> Self {
        Self {
            state: Arc::new(state),
            history: VecDeque::new(),
            halted: None,
        }
    }

    /// A consistent read view of the current state.
    #[must_use]
    pub fn view(&self) -> Arc<RosterState> {
        Arc::clone(&self.state)
    }

    /// The head tuple to send on reconnect.
    #[must_use]
    pub fn head(&self) -> HeadTuple {
        self.state.head_tuple()
    }

    /// Fork evidence, when the verifier has halted.
    #[must_use]
    pub fn halted(&self) -> Option<&ForkEvidence> {
        self.halted.as_ref()
    }

    /// Retained changes, oldest first.
    pub fn retained(&self) -> impl Iterator<Item = &RetainedDelta> {
        self.history.iter()
    }

    /// Offer one change received from any source (coordinator, peer,
    /// keeper). The source is never trusted; only signatures and the pin
    /// decide.
    ///
    /// # Errors
    ///
    /// [`RosterError::Halted`] after a fork (the offer that proves the fork
    /// also returns it), or the rule that refused the change.
    pub fn offer(&mut self, bytes: &[u8]) -> Result<Offer, RosterError> {
        if self.halted.is_some() {
            return Err(RosterError::Halted);
        }
        let delta = Delta::from_bytes(bytes)?;
        if delta.header.deployment != self.state.deployment {
            return Err(RosterError::WrongDeployment);
        }
        let head = self.state.generation;
        let offered = delta.header.generation;
        if offered > head.saturating_add(1) {
            return Ok(Offer::Gap {
                local: head,
                offered,
            });
        }
        let digest = delta.digest();
        if offered <= head {
            return self.offer_older(&delta, &digest, bytes);
        }
        check_change(&self.state, &delta, &digest)?;
        check_order(&self.state, &delta, &digest)?;
        let ordering_key = self.state.keeper().key.clone();
        commit_change(Arc::make_mut(&mut self.state), &delta, digest);
        self.retain(RetainedDelta {
            generation: offered,
            digest,
            parent: delta.header.parent,
            ordering_key,
            bytes: Arc::from(bytes),
        });
        Ok(Offer::Applied)
    }

    /// Judge a change at or below the head against retained history.
    fn offer_older(
        &mut self,
        delta: &Delta,
        digest: &Digest,
        bytes: &[u8],
    ) -> Result<Offer, RosterError> {
        let generation = delta.header.generation;
        if generation == self.state.generation && *digest == self.state.head {
            return Ok(Offer::Known);
        }
        let Some(ours) = self.history.iter().find(|r| r.generation == generation) else {
            return Ok(Offer::Stale);
        };
        if ours.digest == *digest {
            return Ok(Offer::Known);
        }
        if ours.parent != delta.header.parent {
            // A different parent at the same generation: the offered change
            // belongs to another branch further back. Its ancestry is
            // unproven, so it authorizes nothing and proves nothing.
            return Err(RosterError::WrongParent);
        }
        let sig = delta.keeper_sig.as_ref().ok_or(RosterError::Signature(
            "change is not ordered by the keeper",
        ))?;
        verify_with(
            &ours.ordering_key,
            contexts::ORDER,
            &digest.0,
            sig,
            "keeper",
        )?;
        let evidence = ForkEvidence {
            generation,
            ours: Arc::clone(&ours.bytes),
            theirs: Arc::from(bytes),
        };
        self.halted = Some(evidence);
        Err(RosterError::Halted)
    }

    /// Keep a change, dropping the oldest past the retention limit.
    fn retain(&mut self, entry: RetainedDelta) {
        if self.history.len() == limits::RETAINED_DELTAS {
            self.history.pop_front();
        }
        self.history.push_back(entry);
    }

    /// The changes after `generation`, oldest first, to send a peer that is
    /// behind. `None` when the retained history no longer reaches back that
    /// far: that peer re-pairs through a trusted checkpoint instead.
    #[must_use]
    pub fn suffix_after(&self, generation: u64) -> Option<Vec<Arc<[u8]>>> {
        if generation >= self.state.generation {
            return Some(Vec::new());
        }
        let first = self.history.front()?;
        if first.generation > generation.saturating_add(1) {
            return None;
        }
        Some(
            self.history
                .iter()
                .filter(|r| r.generation > generation)
                .map(|r| Arc::clone(&r.bytes))
                .collect(),
        )
    }

    /// The changes to send a peer whose head is `peer`: the suffix when the
    /// retained history reaches back that far, otherwise every retained
    /// change, oldest first (#763 J1828f).
    ///
    /// A peer far behind cannot apply the retained changes, but a keeper
    /// restored from an old snapshot can still recognize changes it signed
    /// and halt (the keeper's `observe`), however deep the rollback.
    ///
    /// A peer on another branch also gets every retained change. That is
    /// the case when its head is at this generation with another digest
    /// ([`crate::Next::Conflict`]), or below it with a digest other than
    /// the retained change at that generation. The branches may have split
    /// several generations back, and only the change right after the fork
    /// point shares a parent with the peer's own history and proves the
    /// fork; a suffix or the tip alone would reach it as a wrong-parent
    /// refusal and neither side would halt (#763 REVIEW-K). Sending only
    /// the history back to the peer's generation is not enough for the same
    /// reason. (When the oldest retained change is right after the peer's
    /// generation, the suffix already is the whole retained history.)
    ///
    /// A peer ahead of this generation gets nothing: it is the one that
    /// answers, and its answer carries the same check. A peer of another
    /// deployment gets nothing.
    ///
    /// The answer is bounded by the retained history:
    /// [`limits::RETAINED_DELTAS`] (512) changes of at most
    /// [`limits::MAX_DELTA_BYTES`] (64 KiB) each, so up to 32 MiB. A peer
    /// restored from a compacted checkpoint keeps fewer. Callers send it
    /// only to authenticated members.
    #[must_use]
    pub fn changes_for_peer(&self, peer: &HeadTuple) -> Vec<Arc<[u8]>> {
        if peer.deployment != self.head().deployment {
            return Vec::new();
        }
        let all = || self.history.iter().map(|r| Arc::clone(&r.bytes)).collect();
        let forked = if peer.generation == self.state.generation {
            peer.digest != self.state.head
        } else {
            self.history
                .iter()
                .find(|r| r.generation == peer.generation)
                .is_some_and(|r| r.digest != peer.digest)
        };
        if forked {
            return all();
        }
        self.suffix_after(peer.generation).unwrap_or_else(all)
    }

    /// Restore retained changes saved with a checkpoint by
    /// [`crate::PinStore`], so a keeper-signed sibling of a recent change
    /// is still a proven fork after compaction or restart (#763 F4).
    ///
    /// `entries` are (ordering keeper key, change bytes), oldest first, and
    /// must end exactly at the current head. Each change's digest must be
    /// the next one's parent and the last one must be the head, so the
    /// bytes are bound to the pinned head. The ordering keys come from this
    /// peer's own disk, which the store trusts like its pin.
    ///
    /// # Errors
    ///
    /// [`RosterError::Refused`] when history is already present or the
    /// entries do not chain to the head.
    pub(crate) fn restore_history(&mut self, entries: Vec<SavedChange>) -> Result<(), RosterError> {
        if !self.history.is_empty() {
            return Err(RosterError::Refused("history is already present"));
        }
        let mut restored = VecDeque::with_capacity(entries.len());
        let mut previous: Option<(u64, Digest)> = None;
        for (ordering_key, bytes) in entries {
            let delta = Delta::from_bytes(&bytes)?;
            let digest = delta.digest();
            let generation = delta.header.generation;
            if delta.header.deployment != self.state.deployment
                || previous.is_some_and(|(g, d)| {
                    g.checked_add(1) != Some(generation) || d != delta.header.parent
                })
            {
                return Err(RosterError::Refused("stored history does not chain"));
            }
            previous = Some((generation, digest));
            restored.push_back(RetainedDelta {
                generation,
                digest,
                parent: delta.header.parent,
                ordering_key,
                bytes,
            });
        }
        if let Some((generation, digest)) = previous
            && (generation != self.state.generation || digest != self.state.head)
        {
            return Err(RosterError::Refused(
                "stored history does not end at the head",
            ));
        }
        while restored.len() > limits::RETAINED_DELTAS {
            restored.pop_front();
        }
        self.history = restored;
        Ok(())
    }

    /// Restore a halt from fork evidence saved by [`crate::PinStore`], so a
    /// proven fork still halts the verifier after a restart (#763 F3).
    ///
    /// The evidence came from this peer's own disk, which the pin store
    /// trusts for integrity like its pin; it is still checked for shape:
    /// two different changes of this deployment with one parent and one
    /// generation.
    ///
    /// # Errors
    ///
    /// [`RosterError::Refused`] when the evidence is not such a pair.
    pub(crate) fn restore_halt(&mut self, evidence: ForkEvidence) -> Result<(), RosterError> {
        let ours = Delta::from_bytes(&evidence.ours)?;
        let theirs = Delta::from_bytes(&evidence.theirs)?;
        if ours.header.deployment != self.state.deployment
            || theirs.header.deployment != self.state.deployment
            || ours.header.generation != evidence.generation
            || theirs.header.generation != evidence.generation
            || ours.header.parent != theirs.header.parent
            || ours.digest() == theirs.digest()
        {
            return Err(RosterError::Refused("stored fork evidence is not a fork"));
        }
        self.halted = Some(evidence);
        Ok(())
    }

    /// Encode the current state as a checkpoint with its pin.
    #[must_use]
    pub fn checkpoint(&self) -> (Vec<u8>, Pin) {
        Checkpoint::encode(&self.state)
    }
}
