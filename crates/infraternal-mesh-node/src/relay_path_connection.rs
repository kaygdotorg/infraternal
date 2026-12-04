//! Drive the connection in one relay slot and update its pair links.

use super::{
    BACKOFF, BACKOFF_MAX, BACKOFF_RECENT_MAX, BACKOFF_WITH_STANDBY_MAX, CONNECT,
    CONNECT_BEFORE_TCP, CONNECT_RECENT, Dialed, Event, Live, MOBILE_BACKOFF_MAX, Peer,
    RECENT_HEALTH, RelaySpec, STALE_WINDOW, Session, SessionNotices, Shared, carry, emit, inbound,
    live, lock, read, request_everywhere, settle, slots, stale, stale_backoff, watch_relay_mtu,
    write,
};
use infraternal_plugin_relay::{client::Client, stream, wire::Notice};
use std::{
    future::pending,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// Keep one relay connected, apply its notices, and repair pairs when it goes.
pub(super) async fn drive(shared: Arc<Shared>, index: usize) {
    let mut failures = 0_u32;
    let mut stale_replaces = 0_u32;
    let mut last_stale: Option<Instant> = None;
    let mut last_healthy = None;
    let mut udp_unreachable_until = None;
    let mut underlay = shared.underlay.clone();
    let mut changes = shared.network.subscribe();
    let mut target = shared.relays[index].subscribe();
    loop {
        let selected = target.borrow_and_update().clone();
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
            () = stale(&shared, index, &mut changes, dialed) => {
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
            connection = dial_target(&shared, &selected, connect_deadline, try_udp) => connection,
        };
        if let Some((client, notices, dialed_target)) = connection {
            if matches!(client, Session::Tcp(_)) && try_udp {
                udp_unreachable_until = Some(Instant::now() + RECENT_HEALTH);
            }
            let dialed = Dialed::for_target(&shared, Some(&dialed_target));
            let replaced = async {
                tokio::select! {
                    () = stale(&shared, index, &mut changes, dialed) => {}
                    _ = target.wait_for(|next| next.as_ref().is_none_or(|next| next.spec != selected.spec)) => {}
                }
            };
            if serve(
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
            last_healthy = Some(Instant::now());
            failures = 0;
            continue;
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
            // Any change may be the one that brought the network up.
            Ok(()) = changes.changed() => {
                failures = 0;
                udp_unreachable_until = None;
            }
            () = tokio::time::sleep(backoff) => {}
        }
    }
}

/// A retained carrier keeps its connection. On a later redial, try the newly listed
/// address for that same relay first, with the previous working address as fallback.
async fn dial_target(
    shared: &Shared,
    target: &slots::Target,
    deadline: Duration,
    try_udp: bool,
) -> Option<(Session, SessionNotices, slots::Target)> {
    let next = read(&shared.desired)
        .iter()
        .find(|entry| entry.name == target.spec.name)
        .and_then(|entry| entry.address)
        .filter(|address| {
            target
                .spec
                .address
                .is_some_and(|current| current != *address)
        });
    if let Some(address) = next {
        let mut preferred = target.clone();
        preferred.spec.address = Some(address);
        if let Some((session, notices)) = connect(shared, &preferred.spec, deadline, try_udp).await
        {
            return Some((session, notices, preferred));
        }
    }
    let (session, notices) = connect(shared, &target.spec, deadline, try_udp).await?;
    Some((session, notices, target.clone()))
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
async fn connect(
    shared: &Shared,
    spec: &RelaySpec,
    deadline: Duration,
    try_udp: bool,
) -> Option<(Session, SessionNotices)> {
    let fallback = shared.fallback.as_ref().filter(|_| spec.websocket);
    if try_udp
        && let Some(address) = spec.address
        && let Some(quic) = &shared.quic
        && let Ok(config) = (quic.config)()
    {
        let deadline = if fallback.is_some() {
            deadline.min(CONNECT_BEFORE_TCP)
        } else {
            deadline
        };
        if let Ok((client, notices)) =
            Client::connect(&quic.endpoint, config, address, &spec.name, deadline).await
        {
            return Some((
                Session::Quic(Box::new(client)),
                SessionNotices::Quic(notices),
            ));
        }
    }
    let fallback = fallback?;
    let credentials = (fallback.credentials)().ok()?;
    let (client, notices) =
        stream::Client::connect_with_signer(&fallback.open, credentials, &spec.name, CONNECT)
            .await
            .ok()?;
    Some((Session::Tcp(client), SessionNotices::Tcp(notices)))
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

/// Serve one relay connection until its control stream closes, watching path MTU changes too.
/// Returns whether it ended because `replaced` or an underlay change finished under it.
async fn serve(
    shared: &Arc<Shared>,
    index: usize,
    client: Session,
    notices: SessionNotices,
    target: slots::Target,
    underlay: &mut Option<watch::Receiver<bool>>,
    replaced: impl std::future::Future<Output = ()>,
) -> bool {
    let live = Arc::new(Live::new(index, client, target));
    *write(&shared.live[index]) = Some(live.clone());
    emit(shared, Event::RelayUp { relay: index });
    let reader = tokio::spawn(inbound(shared.clone(), live.clone()));
    let peers: Vec<Arc<Peer>> = read(&shared.peers).values().cloned().collect();
    for peer in &peers {
        request_everywhere(shared, peer).await;
    }
    let moved = tokio::select! {
        biased;
        () = underlay_changed(underlay) => true,
        () = replaced => true,
        () = receive_notices(shared, &live, notices) => false,
        // Never ends by itself. As part of this future it stops with the connection, also
        // when the driver itself is aborted.
        () = watch_relay_mtu(shared, &live) => false,
    };
    live.client.close();
    reader.abort();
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
            state.link_changed(index);
        }
        // Settling also asks the remaining live relays for any link still missing.
        settle(shared, peer).await;
    }
    moved
}
