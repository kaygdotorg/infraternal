//! Attribute ordinary tunnel data to one carrier without changing the wire or sending a probe.
//!
//! The tentative receive port is never installed as an engine endpoint. It receives only
//! nonempty WireGuard data from the selected carrier. An engine can learn that source only
//! by authenticating a packet from it. Direct traffic and older carrier packets cannot learn it.

use super::{
    Arc, Event, HostId, LinkId, Live, Peer, PeerState, RelayPaths, RelaySpec, Shared, ShimSocket,
    direct_probe, emit, live, lock, outbound, read,
};
use std::{
    net::SocketAddr,
    sync::{Weak, atomic::Ordering},
};
use tokio::task::JoinHandle;

/// Alternate receive sources for a pair. Retain the previous source while the engine roams.
#[derive(Default)]
pub(super) struct Sources {
    current: Option<Source>,
    previous: Option<Source>,
}

/// One address exclusively used to inject payload from the matching carrier and revision.
struct Source {
    socket: Arc<ShimSocket>,
    return_task: JoinHandle<()>,
    carrier: Weak<Live>,
    link: LinkId,
    revision: u64,
    proved: bool,
}

impl Drop for Source {
    fn drop(&mut self) {
        self.return_task.abort();
    }
}

impl Source {
    /// A slot number alone can name several connections during one peer registration.
    fn matches(&self, carrier: &Arc<Live>, link: LinkId, revision: u64) -> bool {
        self.revision == revision
            && self.link == link
            && self
                .carrier
                .upgrade()
                .is_some_and(|old| Arc::ptr_eq(&old, carrier))
    }
}

/// A live registration still counts as older even before its requested link comes up.
pub(super) fn older_carrier(shared: &Shared, state: &PeerState, desired: &[RelaySpec]) -> bool {
    let proved = read(&shared.proved_relays);
    state.links.iter().enumerate().any(|(slot, id)| {
        (id.is_some() || state.requested[slot])
            && live(shared, slot)
                .is_some_and(|carrier| carrier.listed(&proved) || !carrier.listed(desired))
    })
}

/// Give candidate payload a unique source. Keep the normal shim for handshakes and old links.
pub(super) fn source(
    shared: &Arc<Shared>,
    peer: &Arc<Peer>,
    carrier: &Arc<Live>,
    link: LinkId,
    payload: &[u8],
) -> Option<Arc<ShimSocket>> {
    // Atomic reads only until the full check: this runs for every relayed data packet.
    let revision = shared.list_revision_now.load(Ordering::Acquire);
    if revision == 0 || !direct_probe::is_traffic(payload) {
        return None;
    }
    // Lock-free exit for the steady state after a list change (#705 J1825, J1870 F1): with
    // no source for this list, only a carrier missing from the saved list can need one. A
    // saved carrier counts as an older carrier, so the full check would return `None` too.
    if peer.ingress_revision.load(Ordering::Acquire) != revision && saved(shared, carrier) {
        debug_assert!(
            active_link_fits(peer),
            "active relay link differs from its slot's link"
        );
        return None;
    }
    let desired = read(&shared.desired);
    let state = lock(&peer.state);
    if state.retired
        || state.on_direct()
        || state.active != Some((carrier.index, link))
        || !carrier.listed(&desired)
    {
        return None;
    }
    let mut sources = lock(&peer.ingress);
    if let Some(current) = &sources.current
        && current.matches(carrier, link, revision)
        && current.proved
    {
        return Some(current.socket.clone());
    }
    if older_carrier(shared, &state, &desired) {
        return None;
    }
    if let Some(current) = &sources.current
        && current.matches(carrier, link, revision)
    {
        return Some(current.socket.clone());
    }
    let socket = Arc::new(ShimSocket::bind(shared.wg_port).ok()?);
    let return_task = tokio::spawn(outbound(
        shared.clone(),
        Arc::downgrade(peer),
        socket.clone(),
    ));
    peer.ingress_revision.store(revision, Ordering::Release);
    let previous = sources.current.replace(Source {
        socket: socket.clone(),
        return_task,
        carrier: Arc::downgrade(carrier),
        link,
        revision,
        proved: false,
    });
    sources.previous = previous;
    Some(socket)
}

/// The lock-free exit in [`source`] matches the full check while the active link is its
/// slot's link: the full check then counts the carrier as an older one (J1870 N2). The
/// slot can also be empty for a moment: an Unlinked notice clears it before `settle` moves
/// `active`, and a datagram already in flight can arrive in between. There the full check
/// could start a source on a carrier that just lost its link; `None` is the better answer.
/// A different link in the slot is never valid. Only debug builds take the lock to check.
fn active_link_fits(peer: &Peer) -> bool {
    let state = lock(&peer.state);
    state.active.is_none_or(|(slot, link)| {
        state
            .links
            .get(slot)
            .is_some_and(|current| current.is_none_or(|current| current == link))
    })
}

/// Whether `carrier` is in the saved list. The answer is cached on the carrier and read
/// again only after the saved list changes, so the usual packet takes no lock here.
fn saved(shared: &Shared, carrier: &Live) -> bool {
    let generation = shared.proved_generation.load(Ordering::Acquire);
    let cached = carrier.saved.load(Ordering::Relaxed);
    if cached >> 1 == generation {
        return cached & 1 == 1;
    }
    // Tagged with the generation read before the list: a concurrent write leaves an older
    // tag, which the next packet reads again.
    let saved = carrier.listed(&read(&shared.proved_relays));
    carrier
        .saved
        .store(generation << 1 | u64::from(saved), Ordering::Relaxed);
    saved
}

impl RelayPaths {
    /// Enable passive proof when the first pool already starts with a replayed candidate.
    pub fn prove_startup_replacement(&self) {
        let mut proved = super::write(&self.shared.proved_relays);
        proved.clear();
        self.shared
            .proved_generation
            .fetch_add(1, Ordering::Release);
        drop(proved);
        self.shared.set_list_revision(1);
    }

    /// Remember the carrier specs that the manager has committed to its durable list.
    pub fn record_saved_list(&self) {
        let desired = read(&self.shared.desired);
        let mut proved = super::write(&self.shared.proved_relays);
        proved.clone_from(&desired);
        self.shared
            .proved_generation
            .fetch_add(1, Ordering::Release);
    }

    /// Read an engine's authenticated endpoint only for a peer with a live pending source.
    pub fn awaits_replacement_input(&self, host: HostId) -> bool {
        read(&self.shared.peers).get(&host).is_some_and(|peer| {
            lock(&peer.ingress)
                .current
                .as_ref()
                .is_some_and(|source| !source.proved)
        })
    }

    /// Accept a receive-only address learned by the engine after decrypting tunnel data.
    pub fn confirm_replacement_input(&self, host: HostId, endpoint: SocketAddr) {
        let shared = &self.shared;
        let desired = read(&shared.desired);
        let peers = read(&shared.peers);
        let Some(peer) = peers.get(&host) else {
            return;
        };
        let mut state = lock(&peer.state);
        let mut sources = lock(&peer.ingress);
        let Some(source) = sources.current.as_mut() else {
            return;
        };
        let Some(carrier) = source.carrier.upgrade() else {
            return;
        };
        if source.proved
            || source.socket.local_addr().ok() != Some(endpoint)
            || source.revision != *shared.list_revision.borrow()
            || state.active != Some((carrier.index, source.link))
            || !carrier.listed(&desired)
            || older_carrier(shared, &state, &desired)
            || !live(shared, carrier.index).is_some_and(|active| Arc::ptr_eq(&active, &carrier))
        {
            return;
        }
        source.proved = true;
        state.handoff_from = None;
        state.resume_slot = None;
        *lock(&shared.proved_revision) = Some(source.revision);
        sources.previous = None;
        emit(shared, Event::CarriersChanged);
        shared.slot_changed.notify_one();
    }
}
