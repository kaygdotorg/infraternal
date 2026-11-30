//! The Mac node's user-mode plumbing (#146, D203 C2 as amended 2026-11-20).
//!
//! In user mode the node runs as the logged-in person and the root helper
//! ([`crate::macos_helper`]) makes the host changes: the utun's addresses and MTU, the mesh
//! prefix routes, and the resolver files. These functions turn the node's snapshot into
//! helper requests, attach the utun so the helper changes only the utun this node holds, and
//! skip a request identical to the last one that took effect on it.

use super::{Config, MacUtun};
use std::io;
#[cfg(feature = "relay")]
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    os::fd::{AsFd, BorrowedFd},
    sync::Arc,
    time::Duration,
};

/// Check that a failed helper clear is retried while its route is still stale.
#[cfg(all(test, feature = "relay"))]
mod relay_retry_tests {
    use super::retry_stale_relay_routes;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Retry a failed clear after it becomes eligible, and stop once it succeeds.
    #[tokio::test]
    async fn failed_relay_host_route_clear_is_retried() {
        let calls = AtomicUsize::new(0);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                retry_stale_relay_routes(|| {
                    std::future::ready(calls.fetch_add(1, Ordering::Relaxed) == 0)
                }),
            )
            .await
            .is_ok(),
            "retry stops after a successful clear"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }
}

/// The helper requests that already took effect on one utun.
#[derive(Default)]
pub(super) struct HelperApplied {
    /// The last `address` or `mtu` request.
    pub(super) interface: Option<crate::macos_user_mode::Request>,
    /// The last `resolver` request.
    pub(super) resolver: Option<crate::macos_user_mode::Request>,
    /// Metrics the helper has accepted on this utun. A failed update remains eligible to retry.
    #[cfg(feature = "relay")]
    relay_routes: BTreeMap<IpAddr, u16>,
    /// The current relayed peers, checked again before every retried clear.
    #[cfg(feature = "relay")]
    relay_wanted: BTreeSet<IpAddr>,
    /// One retry task is waiting or making a helper request.
    #[cfg(feature = "relay")]
    relay_clear_retry: bool,
}

/// Add or update relayed host metrics and remove them when the peer returns to direct.
///
/// Direct peers keep using the helper's shared mesh prefix. An older or busy helper can refuse
/// an override, but the packet adapter still returns PMTU feedback at the real relay limit.
#[cfg(feature = "relay")]
pub(super) async fn sync_relay_host_routes(utun: &MacUtun, limits: &BTreeMap<IpAddr, u16>) {
    let tunnel = utun.clone();
    let limits = limits.clone();
    match tokio::task::spawn_blocking(move || apply_relay_host_routes(&tunnel, &limits)).await {
        Ok(true) => {
            // A sleeping retry must not keep the interface or its routes alive after stop.
            let socket = Arc::downgrade(&utun.fd);
            let state = Arc::downgrade(&utun.helper_applied);
            tokio::spawn(retry_stale_relay_routes(move || {
                let socket = socket.clone();
                let state = state.clone();
                async move {
                    match tokio::task::spawn_blocking(move || {
                        let (Some(socket), Some(state)) = (socket.upgrade(), state.upgrade())
                        else {
                            return false;
                        };
                        let Ok(mut state) = state.lock() else {
                            return false;
                        };
                        let pending = clear_stale_host_routes(&mut state, socket.get_ref().as_fd());
                        state.relay_clear_retry = pending;
                        pending
                    })
                    .await
                    {
                        Ok(pending) => pending,
                        Err(error) => {
                            tracing::warn!(%error, "mesh relay host-route retry could not finish");
                            true
                        }
                    }
                }
            }));
        }
        Ok(false) => {}
        Err(error) => tracing::warn!(%error, "mesh relay host-route update could not finish"),
    }
}

/// Run the initial helper requests. Return whether a new clear retry task must start.
#[cfg(feature = "relay")]
fn apply_relay_host_routes(utun: &MacUtun, limits: &BTreeMap<IpAddr, u16>) -> bool {
    use crate::macos_user_mode::{MAX_MTU, MIN_MTU, Request};
    let Ok(mut applied) = utun.helper_applied.lock() else {
        return false;
    };
    let descriptor = utun.fd.get_ref().as_fd();
    applied.relay_wanted = limits.keys().copied().collect();
    let stale = clear_stale_host_routes(&mut applied, descriptor);
    for (&address, &budget) in limits {
        let mtu = if address.is_ipv4() {
            budget.clamp(576, MIN_MTU)
        } else {
            budget.clamp(MIN_MTU, MAX_MTU)
        };
        if applied.relay_routes.get(&address) == Some(&mtu) {
            continue;
        }
        let request = Request::RelayHostRoute {
            address,
            mtu: Some(mtu),
        };
        match crate::macos_helper::request(&request, Some(descriptor)) {
            Ok(_) => {
                applied.relay_routes.insert(address, mtu);
            }
            Err(error) => {
                tracing::warn!(%error, "mesh relay host-route metric could not be applied");
            }
        }
    }
    if stale && !applied.relay_clear_retry {
        applied.relay_clear_retry = true;
        return true;
    }
    false
}

/// Clear only overrides that the latest path choices no longer want.
#[cfg(feature = "relay")]
fn clear_stale_host_routes(applied: &mut HelperApplied, descriptor: BorrowedFd<'_>) -> bool {
    let mut stale = false;
    applied.relay_routes.retain(|&address, _| {
        if applied.relay_wanted.contains(&address) {
            return true;
        }
        let request = crate::macos_user_mode::Request::RelayHostRoute { address, mtu: None };
        match crate::macos_helper::request(&request, Some(descriptor)) {
            Ok(_) => false,
            Err(error) => {
                tracing::warn!(%error, "mesh relay host-route metric could not be cleared");
                stale = true;
                true
            }
        }
    });
    stale
}

/// Retry only pending clears with bounded backoff. The callback stops when its utun closes.
#[cfg(feature = "relay")]
async fn retry_stale_relay_routes<F>(mut attempt: impl FnMut() -> F)
where
    F: std::future::Future<Output = bool>,
{
    let mut delay = Duration::from_millis(100);
    loop {
        tokio::time::sleep(delay).await;
        if !attempt().await {
            return;
        }
        delay = delay.saturating_mul(2).min(Duration::from_secs(5));
    }
}

/// Ask the user-mode helper to set the utun's MTU and, with a snapshot, its addresses and
/// mesh routes (#146).
///
/// The utun's own descriptor goes with the request, so the helper changes only the utun this
/// node holds. The IPv4 route covers this node and its peers ([`covering_ipv4_prefix`]); the
/// IPv6 route is the deployment's `/48`.
///
/// [`covering_ipv4_prefix`]: crate::macos_user_mode::covering_ipv4_prefix
/// # Errors
/// Reports the helper's refusal, such as a local network that overlaps the mesh.
pub(super) fn configure_through_helper(
    utun: &MacUtun,
    config: Option<&Config>,
    mtu: u16,
) -> io::Result<()> {
    use crate::macos_user_mode::{MAX_MTU, MIN_MTU, Request, covering_ipv4_prefix};
    let mtu = mtu.clamp(MIN_MTU, MAX_MTU);
    let request = match config {
        Some(config) => Request::Address {
            ipv4: config.addresses.ipv4,
            ipv4_prefix: covering_ipv4_prefix(
                config.addresses.ipv4,
                config
                    .peers
                    .values()
                    .map(|policy| policy.peer.addresses.ipv4),
            ),
            ipv6: config.addresses.ipv6,
            mtu,
        },
        None => Request::Mtu { mtu },
    };
    helper_request_once(utun, request, |applied| &mut applied.interface).map(|_| ())
}

/// Send `request` for `utun` unless the same request already took effect on it.
///
/// `slot` picks which kind of request is remembered. A failed request clears the memory, so
/// the next snapshot asks again.
/// # Errors
/// Reports the helper's refusal or an unreachable helper.
fn helper_request_once(
    utun: &MacUtun,
    request: crate::macos_user_mode::Request,
    slot: impl Fn(&mut HelperApplied) -> &mut Option<crate::macos_user_mode::Request>,
) -> io::Result<crate::macos_user_mode::Reply> {
    use std::os::fd::AsFd;
    let mut applied = utun
        .helper_applied
        .lock()
        .map_err(|_| io::Error::other("mesh helper state is poisoned"))?;
    if slot(&mut applied).as_ref() == Some(&request) {
        return Ok(crate::macos_user_mode::Reply {
            ok: true,
            ..crate::macos_user_mode::Reply::default()
        });
    }
    *slot(&mut applied) = None;
    let (reply, _) = crate::macos_helper::request(&request, Some(utun.fd.get_ref().as_fd()))?;
    *slot(&mut applied) = Some(request);
    Ok(reply)
}

/// The utun MTU in user mode: the smallest peer budget, kept within what the helper sets.
///
/// Root mode gives each peer its own host route MTU and lets the interface take the largest
/// budget. User mode has one prefix route and no per-peer MTU (#146), so the interface must
/// fit the narrowest path instead, or packets to that peer would fragment outside the tunnel.
/// IPv6 needs at least 1280 bytes on the link, so a narrower path still fragments.
pub(super) fn user_mode_interface_mtu(peer_mtus: &[u16]) -> u16 {
    peer_mtus
        .iter()
        .copied()
        .min()
        .unwrap_or(crate::macos_user_mode::MIN_MTU)
        .clamp(
            crate::macos_user_mode::MIN_MTU,
            crate::macos_user_mode::MAX_MTU,
        )
}

/// Point the system resolver for the mesh suffixes at this node's DNS.
///
/// Root mode writes `/etc/resolver` itself, naming its listener on the mesh address. User mode
/// answers the mesh resolver address from the tunnel instead (#146, J1027 F2): this publishes
/// that address, derived from `own_ipv6`, and `records` to the utun's receive path, then asks
/// the helper to point the resolver files at it, attaching the utun so the helper can check the
/// address is routed into it. Suffixes outside the reserved private-use names are refused there
/// and logged here.
/// # Errors
/// Reports a failed resolver write or helper request.
#[cfg(feature = "mesh-dns")]
pub(super) fn configure_host_dns(
    integration: &mut crate::dns_integration::DnsIntegration,
    utun: &MacUtun,
    records: &crate::dns::Records,
    own_ipv6: std::net::Ipv6Addr,
) -> io::Result<()> {
    if crate::macos_helper::user_mode() {
        let resolver = infraternal_mesh::address::resolver_address(own_ipv6);
        *utun
            .tunnel_dns
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((resolver, records.clone()));
        let request = crate::macos_user_mode::Request::Resolver {
            suffixes: records.suffixes().to_vec(),
        };
        let reply = helper_request_once(utun, request, |applied| &mut applied.resolver)?;
        if !reply.refused_suffixes.is_empty() {
            tracing::warn!(
                refused = ?reply.refused_suffixes,
                "user mode points only internal and home.arpa names at the mesh resolver"
            );
        }
        return Ok(());
    }
    let _ = own_ipv6;
    integration.configure(utun.name(), records, nix::unistd::Uid::effective().as_raw())
}
