//! Drive the connection in one relay slot and update its pair links.

use super::{
    BACKOFF, BACKOFF_MAX, BACKOFF_RECENT_MAX, BACKOFF_WITH_STANDBY_MAX, CONNECT,
    CONNECT_BEFORE_TCP, CONNECT_RECENT, Dialed, Event, Live, MAX_CONNECTED_RELAYS,
    MOBILE_BACKOFF_MAX, Peer, RECENT_HEALTH, RelaySpec, STALE_WINDOW, Session, SessionNotices,
    Shared, StreamAuth, carry, emit, inbound, live, lock, millis, read, request_everywhere,
    resolve_udp, rotation, settle, slots, stale, stale_backoff, watch_relay_mtu, write,
};
use infraternal_plugin_relay::{client::Client, stream, wire::Notice};
use std::{
    collections::HashMap,
    future::{Future, pending},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedMutexGuard, watch};

/// An unused candidate gets one attempt to link and prove delivery.
const STAGED_WINDOW: Duration = Duration::from_secs(2);

/// Delays for failed candidates are timestamps. Only actual traffic wakes the slots.
pub(super) struct StageTraffic {
    waiting: AtomicU8,
    ready: [AtomicU64; MAX_CONNECTED_RELAYS],
    wakes: [Notify; MAX_CONNECTED_RELAYS],
}

impl Default for StageTraffic {
    fn default() -> Self {
        Self {
            waiting: AtomicU8::new(0),
            ready: std::array::from_fn(|_| AtomicU64::new(u64::MAX)),
            wakes: std::array::from_fn(|_| Notify::new()),
        }
    }
}

impl StageTraffic {
    /// A packet wakes each parked slot whose retry time has arrived.
    pub(super) fn wake(&self, epoch: Instant) {
        self.wake_at(|| epoch.elapsed());
    }

    /// Read the clock only when a staged relay has a retry waiting.
    fn wake_at(&self, now: impl FnOnce() -> Duration) {
        let waiting = self.waiting.load(Ordering::Acquire);
        if waiting == 0 {
            return;
        }
        let now = millis(now());
        for index in 0..MAX_CONNECTED_RELAYS {
            if waiting & (1 << index) == 0 {
                continue;
            }
            let ready = self.ready[index].load(Ordering::Relaxed);
            if now >= ready
                && self.ready[index]
                    .compare_exchange(ready, u64::MAX, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                self.wakes[index].notify_one();
            }
        }
    }

    /// Wait until fresh traffic after the retry time, with no scheduled wake.
    async fn wait(&self, index: usize, ready: Duration) {
        let _stage = StageWait {
            traffic: self,
            index,
        };
        self.ready[index].store(millis(ready), Ordering::Relaxed);
        self.waiting.fetch_or(1 << index, Ordering::Release);
        while self.ready[index].load(Ordering::Relaxed) != u64::MAX {
            self.wakes[index].notified().await;
        }
    }
}

/// Disarm a traffic wait if a list or network change wakes the driver first.
struct StageWait<'a> {
    traffic: &'a StageTraffic,
    index: usize,
}

impl Drop for StageWait<'_> {
    fn drop(&mut self) {
        self.traffic
            .waiting
            .fetch_and(!(1 << self.index), Ordering::Release);
        self.traffic.ready[self.index].store(u64::MAX, Ordering::Relaxed);
    }
}

/// Keep HTTPS registration ownership with the dial and then with the live carrier.
#[derive(Default)]
pub(super) struct HttpsRegistrations(Mutex<HashMap<String, Weak<AsyncMutex<()>>>>);

impl HttpsRegistrations {
    /// A contending slot waits without dialing or replacing an existing registration.
    async fn acquire(&self, relay: &str) -> OwnedMutexGuard<()> {
        let owner = {
            let mut registrations = lock(&self.0);
            registrations.retain(|_, owner| owner.strong_count() > 0);
            if let Some(owner) = registrations.get(relay).and_then(Weak::upgrade) {
                owner
            } else {
                let owner = Arc::new(AsyncMutex::new(()));
                registrations.insert(relay.to_owned(), Arc::downgrade(&owner));
                owner
            }
        };
        owner.lock_owned().await
    }
}

/// A connection keeps its HTTPS registration until the driver closes the carrier.
struct Connected {
    client: Session,
    notices: SessionNotices,
    https: Option<OwnedMutexGuard<()>>,
}

/// Keep one relay connected, apply its notices, and repair pairs when it goes.
pub(super) async fn drive(shared: Arc<Shared>, index: usize) {
    let mut failures = 0_u32;
    let mut stale_replaces = 0_u32;
    let mut last_stale: Option<Instant> = None;
    let mut last_healthy = None;
    let mut udp_unreachable_until = None;
    let mut underlay = shared.underlay.clone();
    let mut changes = shared.network.subscribe();
    let mut lists = shared.list_revision.subscribe();
    let mut target = shared.relays[index].subscribe();
    let mut dialed_udp = false;
    loop {
        let selected = target.borrow_and_update().clone();
        let _ = lists.borrow_and_update();
        let Some(selected) = selected else {
            if target.changed().await.is_err() {
                return;
            }
            continue;
        };
        if let Some(underlay) = &mut underlay
            && (underlay.has_changed().is_err()
                || underlay.wait_for(|available| *available).await.is_err())
        {
            return;
        }
        let recently_healthy =
            last_healthy.is_some_and(|healthy: Instant| healthy.elapsed() < RECENT_HEALTH);
        let connect_deadline = if recently_healthy {
            CONNECT_RECENT
        } else {
            CONNECT
        };
        let try_udp = udp_unreachable_until.is_none_or(|until| Instant::now() >= until);
        // Initial pool selection already resolved the name. Reconnects or a
        // change between selection and this first dial need a current answer.
        let refresh_address =
            try_udp && (std::mem::replace(&mut dialed_udp, true) || changes.borrow().changes != 0);
        let dialed = Dialed::now(&shared, index);
        let connection = tokio::select! {
            biased;
            Ok(()) = target.changed() => {
                failures = 0;
                continue;
            }
            () = underlay_changed(&mut underlay) => {
                failures = 0;
                stale_replaces = 0;
                last_stale = None;
                continue;
            }
            () = stale(&shared, &mut changes, dialed) => {
                // The new path may carry UDP again; retry soon while it comes up,
                // backing off if stale replacements repeat rapidly (J1551 P1).
                failures = 0;
                udp_unreachable_until = None;
                last_healthy = Some(Instant::now());
                stale_replaces = if last_stale.is_some_and(|at| at.elapsed() < STALE_WINDOW) {
                    stale_replaces.saturating_add(1)
                } else {
                    1
                };
                last_stale = Some(Instant::now());
                let wait = stale_backoff(stale_replaces);
                if !wait.is_zero() {
                    tokio::select! {
                        () = underlay_changed(&mut underlay) => {
                            stale_replaces = 0;
                            last_stale = None;
                        }
                        () = tokio::time::sleep(wait) => {}
                    }
                }
                continue;
            }
            connection = dial_target(&shared, &selected, connect_deadline, try_udp, refresh_address) => connection,
        };
        if let Some(mut connection) = connection {
            // A wake during the dial must still leave this carrier stale.
            let mut wakes = dialed.wakes;
            // A registered replacement address is served at once, with no dial or backoff.
            let ended = loop {
                let (
                    Connected {
                        client,
                        notices,
                        https: _registration,
                    },
                    dialed_target,
                ) = connection;
                if matches!(client, Session::Tcp(_)) && try_udp {
                    udp_unreachable_until = Some(Instant::now() + RECENT_HEALTH);
                }
                // The route check follows the address actually dialed, which can be a fresh
                // DNS answer rather than the list's address.
                let dialed = client.remote_address().map_or_else(
                    || Dialed::for_target(&shared, Some(&dialed_target)),
                    |address| Dialed {
                        wakes,
                        ..Dialed::toward(&shared, Some(address))
                    },
                );
                let replaced = async {
                    tokio::select! {
                        () = stale(&shared, &mut changes, dialed) => {}
                        _ = target.wait_for(|next| next.as_ref().is_none_or(|next| next.spec != selected.spec)) => {}
                    }
                };
                match serve(
                    &shared,
                    index,
                    client,
                    notices,
                    dialed_target,
                    &mut underlay,
                    replaced,
                )
                .await
                {
                    Ended::Rotated(next) => {
                        connection = *next;
                        wakes = shared.network.borrow().wakes;
                    }
                    ended => break ended,
                }
            };
            let stale_connection = matches!(ended, Ended::Moved);
            if stale_connection {
                udp_unreachable_until = None;
                stale_replaces = if last_stale.is_some_and(|at| at.elapsed() < STALE_WINDOW) {
                    stale_replaces.saturating_add(1)
                } else {
                    1
                };
                last_stale = Some(Instant::now());
                let wait = stale_backoff(stale_replaces);
                if !wait.is_zero() {
                    tokio::select! {
                        () = underlay_changed(&mut underlay) => {
                            stale_replaces = 0;
                            last_stale = None;
                        }
                        () = tokio::time::sleep(wait) => {}
                    }
                }
            } else {
                stale_replaces = 0;
                last_stale = None;
            }
            // A staged registration can close before it ever carries a pair. Park
            // it on the same events as a failed dial instead of retrying while idle.
            if stale_connection || !target.borrow().as_ref().is_some_and(|slot| slot.staged) {
                last_healthy = Some(Instant::now());
                failures = 0;
                continue;
            }
        }
        failures = failures.saturating_add(1);
        let backoff = if underlay.is_some() {
            exponential_backoff(failures, MOBILE_BACKOFF_MAX)
        } else {
            retry_after(failures, recently_healthy, standby_live(&shared, index))
        };
        tokio::select! {
            Ok(()) = target.changed() => failures = 0,
            () = underlay_changed(&mut underlay) => failures = 0,
            Ok(()) = lists.changed(), if selected.staged => failures = 0,
            // Any change may be the one that brought the network up.
            Ok(()) = changes.changed() => {
                failures = 0;
                udp_unreachable_until = None;
            }
            () = async {
                if selected.staged {
                    shared.stage_traffic.wait(index, shared.now() + backoff).await;
                } else {
                    tokio::time::sleep(backoff).await;
                }
            } => {}
        }
    }
}

/// A retained carrier keeps its connection. On a later redial, try the newly listed
/// address for that same relay first, with the previous working address as fallback.
///
/// When the new address fails and the old one works, the new one is skipped until the list
/// changes. When both fail, the failure may be this node's own network, so the new address
/// is allowed again: a relay that really moved must not stay stuck on its dead old address.
async fn dial_target(
    shared: &Shared,
    target: &slots::Target,
    deadline: Duration,
    try_udp: bool,
    refresh_address: bool,
) -> Option<(Connected, slots::Target)> {
    let revision = *shared.list_revision.borrow();
    let next = rotation::newer_address(shared, &target.spec, target.spec.address);
    if let Some(address) = next {
        let mut preferred = target.clone();
        preferred.spec.address = Some(address);
        // The list's new address itself is the one to try, not a fresh lookup.
        if let Some(connection) = connect(shared, &preferred.spec, deadline, try_udp, false).await {
            return Some((connection, preferred));
        }
    }
    let Some(connection) = connect(shared, &target.spec, deadline, try_udp, refresh_address).await
    else {
        rotation::forget_unreachable(shared, &target.spec.name);
        return None;
    };
    if let Some(address) = next {
        rotation::mark_unreachable(shared, revision, &target.spec.name, address);
    }
    Some((connection, target.clone()))
}

/// Wake on an underlay change or when the provider retires. Desktop relays have no monitor.
async fn underlay_changed(underlay: &mut Option<watch::Receiver<bool>>) {
    if let Some(underlay) = underlay {
        let _ = underlay.changed().await;
    } else {
        pending::<()>().await;
    }
}

/// How long a relay slot waits after `failures` failed connection attempts in a row.
///
/// The wait doubles from [`BACKOFF`]. It is capped at [`BACKOFF_RECENT_MAX`] just after a
/// healthy session (fast failover), at [`BACKOFF_WITH_STANDBY_MAX`] while the slot's TCP
/// standby already carries its pairs, and at [`BACKOFF_MAX`] otherwise.
pub(super) fn retry_after(failures: u32, recently_healthy: bool, standby_live: bool) -> Duration {
    let cap = if recently_healthy {
        BACKOFF_RECENT_MAX
    } else if standby_live {
        BACKOFF_WITH_STANDBY_MAX
    } else {
        BACKOFF_MAX
    };
    exponential_backoff(failures, cap)
}

/// Double the retry delay until the chosen transport's maximum wait.
fn exponential_backoff(failures: u32, cap: Duration) -> Duration {
    let exponent = failures.saturating_sub(1).min(8);
    (BACKOFF * 2_u32.pow(exponent)).min(cap)
}

/// Whether the TCP standby slot of QUIC slot `index` is connected.
fn standby_live(shared: &Shared, index: usize) -> bool {
    (0..shared.relays.len())
        .find(|slot| shared.primary(*slot) == Some(index))
        .is_some_and(|slot| live(shared, slot).is_some())
}

/// Try the preferred UDP relay first, or go straight to HTTPS without a usable UDP endpoint.
///
/// With `refresh_address`, a relay listed by name is looked up again for this dial, so a
/// reconnect follows a changed DNS answer.
async fn connect(
    shared: &Shared,
    spec: &RelaySpec,
    deadline: Duration,
    try_udp: bool,
    refresh_address: bool,
) -> Option<Connected> {
    let fallback = shared.fallback.as_ref().filter(|_| spec.websocket);
    if try_udp && shared.quic.is_some() {
        let deadline = if fallback.is_some() {
            deadline.min(CONNECT_BEFORE_TCP)
        } else {
            deadline
        };
        let address = match spec.lookup_port.filter(|_| refresh_address) {
            Some(port) => resolve_udp(&spec.name, port).await,
            None => spec.address,
        };
        if let Some(connection) = connect_quic(shared, &spec.name, address, deadline).await {
            return Some(connection);
        }
    }
    let fallback = fallback?;
    let registration = shared.https_registrations.acquire(&spec.name).await;
    let (client, notices) = match &fallback.auth {
        StreamAuth::Leaf(credentials) => {
            let credentials = credentials().ok()?;
            stream::Client::connect_with_signer(&fallback.open, credentials, &spec.name, CONNECT)
                .await
                .ok()?
        }
        StreamAuth::OwnRelay => stream::Client::connect_own_relay(&fallback.open, CONNECT)
            .await
            .ok()?,
    };
    Some(Connected {
        client: Session::Tcp(client),
        notices: SessionNotices::Tcp(notices),
        https: Some(registration),
    })
}

/// Register over QUIC with relay `name` at `address`, if there is one and this node can dial
/// QUIC.
async fn connect_quic(
    shared: &Shared,
    name: &str,
    address: Option<SocketAddr>,
    deadline: Duration,
) -> Option<Connected> {
    let address = address?;
    let quic = shared.quic.as_ref()?;
    let config = (quic.config)().ok()?;
    let (client, notices) = Client::connect(&quic.endpoint, config, address, name, deadline)
        .await
        .ok()?;
    Some(Connected {
        client: Session::Quic(Box::new(client)),
        notices: SessionNotices::Quic(notices),
        https: None,
    })
}

/// Dial the address the list now names for this carrier's relay while the carrier keeps
/// serving. A failed dial marks the address unreachable until the list changes, so the
/// stall check cannot ask for it again and the working carrier stays (#705 J1825 F2).
async fn dial_replacement(shared: &Shared, live: &Live) -> Option<(Connected, slots::Target)> {
    let address = rotation::newer_address(shared, &live.target.spec, live.dialed)?;
    let revision = *shared.list_revision.borrow();
    let mut next = live.target.clone();
    next.spec.address = Some(address);
    if let Some(connection) = connect_quic(shared, &next.spec.name, Some(address), CONNECT).await {
        return Some((connection, next));
    }
    rotation::mark_unreachable(shared, revision, &next.spec.name, address);
    None
}

/// Apply control notices until the stream ends or its underlay is replaced.
async fn receive_notices(shared: &Arc<Shared>, live: &Live, mut notices: SessionNotices) {
    let index = live.index;
    while let Some(notice) = notices.next().await {
        carry::note_arrival(shared, live);
        let (token, link) = match notice {
            Notice::Linked { token, id } => (token, Some(id)),
            Notice::Unlinked { token } => (token, None),
        };
        let host = read(&live.requested).get(&token).copied();
        let peer = host
            .and_then(|host| read(&shared.peers).get(&host).cloned())
            .filter(|peer| shared.secret.token(&peer.key, &live.target.spec.name) == Some(token));
        let Some(peer) = peer else {
            // A link for a peer this node no longer relays: withdraw it.
            if link.is_some() {
                let _ = live.client.unlink(token).await;
            }
            continue;
        };
        let host = peer.host;
        {
            let mut links = write(&live.links);
            links.retain(|_, linked| *linked != host);
            if let Some(id) = link {
                links.insert(id, host);
            }
        }
        {
            let mut state = lock(&peer.state);
            if state.retired {
                // Removed while this notice waited; its replacement asks for its own link.
                continue;
            }
            if link.is_none() {
                state.note_peer_unlinked(index);
                // A link we still held ended from the peer's side, so our
                // request stays pending at the relay. A link we already
                // dropped is the echo of our own withdrawal: nothing pending.
                state.requested[index] = state.links[index].is_some();
            }
            if state.links[index] != link {
                state.link_changed(index);
                state.links[index] = link;
                if link.is_some() {
                    // Use the new link on the next traffic-driven round.
                    peer.next_round_ms.store(0, Ordering::Relaxed);
                }
            }
        }
        settle(shared, &peer).await;
    }
}

/// Drop an unselected candidate after the trial window. The driver then parks on traffic.
async fn unused_stage(shared: &Shared, live: &Live) {
    if live.target.staged {
        wait_for_unused_stage(shared.usage_changed.subscribe(), || {
            shared
                .target(live.index)
                .filter(|target| target.staged)
                .map(|_| {
                    read(&shared.peers).values().any(|peer| {
                        read(&peer.active)
                            .as_ref()
                            .is_some_and(|(carrier, _)| std::ptr::eq(carrier.as_ref(), live))
                    })
                })
        })
        .await;
        return;
    }
    pending::<()>().await;
}

/// After the one-shot trial window, a staged connection wakes only on a carrier change.
async fn wait_for_unused_stage(mut usage: watch::Receiver<()>, current: impl Fn() -> Option<bool>) {
    // sleep: allow link setup and its single delivery proof before parking the carrier.
    tokio::time::sleep(STAGED_WINDOW).await;
    loop {
        match current() {
            Some(false) => return,
            Some(true) if usage.changed().await.is_ok() => {}
            _ => pending::<()>().await,
        }
    }
}

/// Why [`serve`] stopped serving a connection.
enum Ended {
    /// The control stream closed, or an unused candidate parked.
    Closed,
    /// `replaced` or an underlay change finished under the connection.
    Moved,
    /// A dial to the relay's newly listed address registered. The driver serves it next,
    /// with no new dial and no backoff.
    Rotated(Box<(Connected, slots::Target)>),
}

/// A replacement dial running next to the live carrier.
type ReplacementDial<'a> =
    Pin<Box<dyn Future<Output = Option<(Connected, slots::Target)>> + Send + 'a>>;

/// Serve one relay connection until its control stream closes, watching path MTU changes too.
///
/// A [`Live::rotate`] request starts one dial to the relay's newly listed address while this
/// connection keeps serving. The relay closes this registration as soon as the new one is up,
/// so a control stream that ends during that dial waits for the dial before giving up.
async fn serve(
    shared: &Arc<Shared>,
    index: usize,
    client: Session,
    notices: SessionNotices,
    target: slots::Target,
    underlay: &mut Option<watch::Receiver<bool>>,
    replaced: impl Future<Output = ()>,
) -> Ended {
    let live = Arc::new(Live::new(index, client, target));
    *write(&shared.live[index]) = Some(live.clone());
    emit(shared, Event::RelayUp { relay: index });
    let reader = tokio::spawn(inbound(shared.clone(), live.clone()));
    let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
    for peer in &peers {
        request_everywhere(shared, peer).await;
    }
    let notices = receive_notices(shared, &live, notices);
    let unused = unused_stage(shared, &live);
    // Never ends by itself. As part of this future it stops with the connection, also
    // when the driver itself is aborted.
    let mtu = watch_relay_mtu(shared, &live);
    tokio::pin!(notices, unused, mtu, replaced);
    let mut dial: Option<ReplacementDial<'_>> = None;
    let mut closed = false;
    let ended = loop {
        tokio::select! {
            biased;
            () = underlay_changed(underlay) => break Ended::Moved,
            () = &mut replaced => break Ended::Moved,
            next = async {
                match dial.as_mut() {
                    Some(dial) => dial.await,
                    None => pending().await,
                }
            } => {
                dial = None;
                match next {
                    Some(next) => break Ended::Rotated(Box::new(next)),
                    None if closed => break Ended::Closed,
                    None => {}
                }
            }
            () = live.rotate.notified(), if dial.is_none() && !closed => {
                dial = Some(Box::pin(dial_replacement(shared, &live)));
            }
            () = &mut notices, if !closed => {
                if dial.is_none() {
                    break Ended::Closed;
                }
                closed = true;
            }
            () = &mut unused => break Ended::Closed,
            () = &mut mtu => break Ended::Closed,
        }
    };
    live.client.close();
    reader.abort();
    if let Session::Tcp(client) = &live.client {
        client.wait_closed().await;
    }
    *write(&shared.live[index]) = None;
    shared.slot_changed.notify_one();
    carry::connection_ended(shared);
    emit(shared, Event::RelayDown { relay: index });
    let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
    for peer in &peers {
        {
            let mut state = lock(&peer.state);
            state.links[index] = None;
            state.requested[index] = false;
            if state.resume_slot == Some(index) {
                state.resume_slot = None;
            }
            state.link_changed(index);
        }
        // Settling also asks the remaining live relays for any link still missing.
        settle(shared, peer).await;
    }
    ended
}

#[cfg(test)]
mod tests {
    //! Registration ownership lasts through the carrier's lifetime.

    use super::*;

    /// A candidate used at its deadline parks when its last pair leaves it.
    #[tokio::test(start_paused = true)]
    async fn stage_parks_after_its_late_last_pair_leaves() {
        let (usage, changes) = watch::channel(());
        let used = std::sync::atomic::AtomicBool::new(true);
        let check = wait_for_unused_stage(changes, || Some(used.load(Ordering::Relaxed)));
        tokio::pin!(check);
        assert!(
            tokio::time::timeout(STAGED_WINDOW + BACKOFF, &mut check)
                .await
                .is_err()
        );
        used.store(false, Ordering::Relaxed);
        usage.send_modify(|()| {});
        assert!(tokio::time::timeout(BACKOFF, check).await.is_ok());
    }

    /// A second slot cannot dial the same HTTPS relay while the live owner holds it.
    #[tokio::test]
    async fn another_slot_waits_for_the_https_registration() {
        let owners = HttpsRegistrations::default();
        let live = owners.acquire("relay").await;
        let other_relay = owners.acquire("other").await;
        let competing = owners.acquire("relay");
        tokio::pin!(competing);
        tokio::select! {
            biased;
            _ = &mut competing => panic!("the live relay still owns HTTPS"),
            () = std::future::ready(()) => {}
        }
        drop(live);
        drop(competing.await);
        drop(other_relay);
    }

    /// A failed candidate stays parked past its retry time until a packet arrives.
    #[tokio::test]
    async fn staged_retry_waits_for_traffic_after_backoff() {
        let traffic = StageTraffic::default();
        let ready = Duration::from_secs(2);
        let wait = traffic.wait(0, ready);
        tokio::pin!(wait);
        tokio::select! {
            biased;
            () = &mut wait => panic!("a staged retry must wait for traffic"),
            () = std::future::ready(()) => {}
        }
        traffic.wake_at(|| Duration::from_secs(1));
        tokio::select! {
            biased;
            () = &mut wait => panic!("the backoff must elapse before traffic retries"),
            () = std::future::ready(()) => {}
        }
        traffic.wake_at(|| ready);
        wait.await;
    }

    /// Closing the control stream after registration must park the candidate.
    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn staged_connection_that_closes_waits_for_traffic() -> std::io::Result<()> {
        use crate::relay_path::{PairSecret, RelayPaths, quinn};
        use infraternal_plugin_relay::{
            testing::{Authority, Purpose},
            tls,
            wire::HostId,
        };
        use std::{io, net::Ipv4Addr};

        let mut authority = Authority::new();
        let name = "candidate.example.org";
        let server = quinn::Endpoint::server(
            tls::server_config(authority.issue(Purpose::Relay(name)))?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let (events, mut notices) = tokio::sync::mpsc::channel(16);
        let paths = RelayPaths::start(
            PairSecret::from_private(&[17; 32])?,
            51820,
            Vec::new(),
            authority.issue(Purpose::Host(HostId([1; 16]))),
            events,
        )?;
        let spec = RelaySpec {
            lookup_port: None,
            name: name.to_owned(),
            address: Some(server.local_addr()?),
            websocket: false,
        };
        write(&paths.shared.desired).push(spec.clone());
        paths.shared.relays[0].send_replace(Some(slots::Target {
            spec,
            standby_for: None,
            staged: true,
        }));
        tokio::time::timeout(Duration::from_secs(4), async {
            let connection = server.accept().await.ok_or(io::ErrorKind::NotConnected)?;
            let connection = connection.await.map_err(io::Error::other)?;
            let (mut send, mut recv) = connection.accept_bi().await.map_err(io::Error::other)?;
            let mut hello = [0; tls::HELLO.len()];
            recv.read_exact(&mut hello)
                .await
                .map_err(io::Error::other)?;
            assert_eq!(hello, tls::HELLO);
            assert!(matches!(
                notices.recv().await,
                Some(Event::RelayUp { relay: 0, .. })
            ));
            send.finish().map_err(io::Error::other)?;
            assert!(matches!(
                notices.recv().await,
                Some(Event::RelayDown { relay: 0 })
            ));
            Ok::<(), io::Error>(())
        })
        .await??;
        assert!(
            tokio::time::timeout(BACKOFF * 2, server.accept())
                .await
                .is_err(),
            "a closed candidate redialed without an event"
        );
        paths.shared.stage_traffic.wake(paths.shared.epoch);
        let next = tokio::time::timeout(Duration::from_secs(1), server.accept())
            .await
            .map_err(io::Error::other)?
            .ok_or(io::ErrorKind::NotConnected)?;
        let connection = next.await.map_err(io::Error::other)?;
        connection.close(0_u32.into(), b"fixture complete");
        assert!(
            tokio::time::timeout(BACKOFF * 2, server.accept())
                .await
                .is_err(),
            "one traffic wake must produce one attempt"
        );
        paths.shutdown(false).await;
        Ok(())
    }
}
