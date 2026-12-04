//! Keep the old registration and restart list until the peer answers through the candidate.
//!
//! A link probe can answer even when the relay drops tunnel data. For the short delivery trial,
//! the existing shim sends and accepts tunnel packets on the published candidate.
//! An authenticated reply to the host's fresh echo then proves both legs of that
//! carrier. Neither a local queue write nor a packet on the old carrier can commit.
//! If policy forbids a check, the old registration stays in use.

use super::{
    Event, LinkId, Live, Path, Peer, PeerState, RelaySpec, Shared, advance_generation, emit, live,
    lock, publish, read,
};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

/// Keep the trial brief enough to return to a working prior carrier after a missed reply.
const PROOF_WINDOW: Duration = Duration::from_millis(800);
/// The next available check comes from traffic no sooner than this after a failed attempt.
const RETRY_DELAY: Duration = Duration::from_secs(2);

/// Record the exact connection, link and trial that can release the old slot.
struct Trial {
    /// The existing registration that owns the candidate link.
    carrier: Arc<Live>,
    /// The current pair link within that registration.
    link: LinkId,
    /// A new trial uses a different token even on the same link.
    token: u64,
    /// A reply about a previous list may not commit the current list.
    revision: u64,
}

impl Trial {
    /// A different registration, link or trial must always obtain its own proof.
    fn current(&self, state: &PeerState) -> bool {
        state.handoff_trial == Some(self.token)
            && state.active == Some((self.carrier.index, self.link))
    }
}

/// Reject alternate-carrier traffic during a trial, before it can reach the engine.
pub(super) fn accept(peer: &Peer, carrier: &Arc<Live>, id: LinkId) -> bool {
    !peer.handing_off.load(Ordering::Acquire)
        || read(&peer.active)
            .as_ref()
            .is_some_and(|(active, link)| Arc::ptr_eq(active, carrier) && *link == id)
}

/// A relay PONG admits one bounded delivery trial when the peer's policy permits it.
pub(super) fn start(
    shared: &Arc<Shared>,
    peer: &Arc<Peer>,
    previous: usize,
    index: usize,
    id: LinkId,
) {
    let now = shared.now();
    let Some(probe) = &peer.handoff_probe else {
        return;
    };
    {
        let mut state = lock(&peer.state);
        if state.retired || state.handoff_trial.is_some() || now < state.handoff_retry_after {
            return;
        }
        state.handoff_retry_after = now + RETRY_DELAY;
    }
    let (Some(proof), Some(carrier)) = (probe(), live(shared, index)) else {
        return;
    };
    let token = shared.tokens.fetch_add(1, Ordering::Relaxed);
    let revision = {
        let desired = read(&shared.desired);
        let mut state = lock(&peer.state);
        let leaving_previous = state.handoff_from == Some(previous)
            || state
                .active
                .is_some_and(|(slot, _)| slot == previous && shared.retiring(previous, &desired));
        if state.retired
            || !leaving_previous
            || state.handoff_trial.is_some()
            || state.links[index] != Some(id)
            || !carrier.listed(&desired)
        {
            return;
        }
        state.handoff_from = Some(previous);
        state.handoff_trial = Some(token);
        peer.handing_off.store(true, Ordering::Release);
        state.active = Some((index, id));
        state.selector.install(Some(Path::Relay(index)), now);
        advance_generation(peer);
        *shared.list_revision.borrow()
    };
    let shared = shared.clone();
    let peer = peer.clone();
    tokio::spawn(async move {
        let trial = Trial {
            carrier,
            link: id,
            token,
            revision,
        };
        publish(&shared, &peer, false).await;
        let published = {
            let state = lock(&peer.state);
            trial.current(&state)
                && read(&peer.active).as_ref().is_some_and(|(carrier, id)| {
                    Arc::ptr_eq(carrier, &trial.carrier) && *id == trial.link
                })
        };
        let delivered = published
            && tokio::time::timeout(PROOF_WINDOW, proof)
                .await
                .is_ok_and(|answer| answer.is_ok());
        finish(&shared, &peer, &trial, delivered).await;
    });
}

/// Commit a confirmed trial or return to the prior still-live link. If it went away,
/// keep the restart list protected and let later traffic try for proof again.
async fn finish(shared: &Arc<Shared>, peer: &Arc<Peer>, trial: &Trial, delivered: bool) {
    let reverted = {
        let desired = read(&shared.desired);
        let mut state = lock(&peer.state);
        if !trial.current(&state) {
            return;
        }
        state.handoff_trial = None;
        peer.handing_off.store(false, Ordering::Release);
        let confirmed = delivered
            && trial.revision == *shared.list_revision.borrow()
            && live(shared, trial.carrier.index)
                .is_some_and(|live| Arc::ptr_eq(&live, &trial.carrier))
            && state.links[trial.carrier.index] == Some(trial.link)
            && trial.carrier.listed(&desired);
        if confirmed {
            state.handoff_from = None;
            state.resume_slot = None;
            *lock(&shared.proved_revision) = Some(trial.revision);
            emit(shared, Event::CarriersChanged);
            shared.slot_changed.notify_one();
            false
        } else if let Some((previous, link)) = state.handoff_from.and_then(|previous| {
            let link = state.links[previous]?;
            live(shared, previous).map(|_| (previous, link))
        }) {
            state.handoff_from = None;
            state.active = Some((previous, link));
            state
                .selector
                .install(Some(Path::Relay(previous)), shared.now());
            advance_generation(peer);
            true
        } else {
            false
        }
    };
    if reverted {
        publish(shared, peer, false).await;
        shared.slot_changed.notify_one();
    }
}

/// Invalidate a trial on a link change without forgetting the proof the saved list needs.
pub(super) fn link_changed(
    shared: &Shared,
    peer: &Peer,
    state: &mut PeerState,
    desired: &[RelaySpec],
    active: Option<(usize, LinkId)>,
) {
    if state.active == active {
        return;
    }
    if state.handoff_from.is_none()
        && let Some((previous, _)) = state.active
        && shared.retiring(previous, desired)
    {
        state.handoff_from = Some(previous);
    }
    if state
        .handoff_from
        .is_some_and(|previous| active.is_some_and(|(slot, _)| slot == previous))
    {
        state.handoff_from = None;
    }
    if state.handoff_trial.take().is_some() {
        peer.handing_off.store(false, Ordering::Release);
    }
}
