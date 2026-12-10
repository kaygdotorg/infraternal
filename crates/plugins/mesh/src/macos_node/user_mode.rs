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
    collections::BTreeMap,
    net::IpAddr,
    os::fd::AsFd,
    sync::{Arc, OnceLock},
    time::Duration,
};
#[cfg(feature = "relay")]
use tokio::sync::watch;

/// The helper requests that already took effect on one utun.
#[derive(Default)]
pub(super) struct HelperApplied {
    /// The last address or interface MTU request.
    pub(super) interface: Option<crate::macos_user_mode::Request>,
    /// The last resolver request.
    pub(super) resolver: Option<crate::macos_user_mode::Request>,
}

/// The current desired host-route metrics. Only the worker holds the applied copy.
#[cfg(feature = "relay")]
type RouteMetrics = BTreeMap<IpAddr, u16>;

/// Coalesce relay route requests onto one worker for this utun.
#[cfg(feature = "relay")]
#[derive(Default)]
pub(super) struct RelayHostRoutes(OnceLock<watch::Sender<RouteMetrics>>);

#[cfg(feature = "relay")]
impl RelayHostRoutes {
    /// Publish the latest routes without waiting for the helper or its timeout.
    pub(super) fn publish(&self, utun: &MacUtun, limits: &RouteMetrics) {
        use crate::macos_user_mode::{MAX_MTU, MIN_MTU};
        let desired = limits
            .iter()
            .map(|(&address, &budget)| {
                let mtu = if address.is_ipv4() {
                    budget.clamp(576, MIN_MTU)
                } else {
                    budget.clamp(MIN_MTU, MAX_MTU)
                };
                (address, mtu)
            })
            .collect();
        let updates = self.0.get_or_init(|| {
            let (send, receive) = watch::channel(RouteMetrics::new());
            let socket = Arc::downgrade(&utun.fd);
            tokio::spawn(maintain_relay_host_routes(receive, move |address, mtu| {
                let socket = socket.clone();
                async move {
                    tokio::task::spawn_blocking(move || {
                        let socket = socket.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                        let request =
                            crate::macos_user_mode::Request::RelayHostRoute { address, mtu };
                        crate::macos_helper::request(&request, Some(socket.get_ref().as_fd()))
                            .map(|_| ())
                    })
                    .await
                    .map_err(io::Error::other)?
                }
            }));
            send
        });
        updates.send_if_modified(|current| {
            if *current == desired {
                return false;
            }
            *current = desired;
            true
        });
    }
}

/// Retry additions and clears in one order. A new wanted set interrupts backoff.
/// A failed write may have reached the helper before it lost the reply, so a removed
/// address still gets a clear request if any earlier attempt may have set its metric.
#[cfg(feature = "relay")]
async fn maintain_relay_host_routes<F>(
    mut updates: watch::Receiver<RouteMetrics>,
    mut apply: impl FnMut(IpAddr, Option<u16>) -> F,
) where
    F: std::future::Future<Output = io::Result<()>>,
{
    let mut installed = BTreeMap::new();
    let first_delay = Duration::from_millis(100);
    let mut delay = first_delay;
    loop {
        let wanted = updates.borrow_and_update().clone();
        let clears: Vec<_> = installed
            .keys()
            .filter(|address| !wanted.contains_key(address))
            .copied()
            .collect();
        let changes: Vec<_> = wanted
            .into_iter()
            .filter(|(address, mtu)| installed.get(address) != Some(&Some(*mtu)))
            .map(|(address, mtu)| (address, Some(mtu)))
            .collect();
        let mut failed = false;
        for (address, mtu) in clears
            .into_iter()
            .map(|address| (address, None))
            .chain(changes)
        {
            if updates.has_changed().unwrap_or(true) {
                break;
            }
            match apply(address, mtu).await {
                Ok(()) if mtu.is_none() => {
                    installed.remove(&address);
                }
                Ok(()) => {
                    installed.insert(address, mtu);
                }
                Err(error) => {
                    tracing::warn!(%error, "mesh relay host-route metric update failed");
                    installed.insert(address, None);
                    failed = true;
                }
            }
        }
        if failed {
            tokio::select! {
                () = tokio::time::sleep(delay) => {
                    delay = delay.saturating_mul(2).min(Duration::from_secs(5));
                }
                notice = updates.changed() => {
                    if notice.is_err() { return; }
                    delay = first_delay;
                }
            }
        } else {
            if updates.changed().await.is_err() {
                return;
            }
            delay = first_delay;
        }
    }
}

/// Exercise the same asynchronous queue with a helper that can refuse or stall.
#[cfg(all(test, feature = "relay"))]
mod relay_retry_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Retry each refused update, including a clear, without a new publication.
    #[tokio::test(start_paused = true)]
    async fn failed_add_and_clear_are_retried() {
        let address = IpAddr::from([10, 254, 0, 2]);
        let (desired, wanted) = watch::channel(RouteMetrics::from([(address, 1104)]));
        let (observed, mut calls) = tokio::sync::mpsc::unbounded_channel();
        let mut attempts = 0;
        let worker = tokio::spawn(maintain_relay_host_routes(wanted, move |address, mtu| {
            observed.send((address, mtu)).unwrap();
            attempts += 1;
            std::future::ready(if attempts % 2 == 0 {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            })
        }));
        for expected in [Some(1104), Some(1104)] {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), calls.recv())
                    .await
                    .unwrap(),
                Some((address, expected))
            );
        }
        desired.send_replace(RouteMetrics::new());
        for _ in 0..2 {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), calls.recv())
                    .await
                    .unwrap(),
                Some((address, None))
            );
        }
        drop(desired);
        worker.await.unwrap();
        assert!(calls.try_recv().is_err());
    }

    /// Publish two changes during a stalled write. Apply only the latest desired metric.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_add_reconciles_to_the_latest_routes() {
        let address = IpAddr::from([10, 254, 0, 2]);
        let (desired, wanted) = watch::channel(RouteMetrics::from([(address, 1104)]));
        let (observed, mut calls) = tokio::sync::mpsc::unbounded_channel();
        let (release, blocked) = tokio::sync::oneshot::channel();
        let mut first = Some(blocked);
        let worker = tokio::spawn(maintain_relay_host_routes(wanted, move |address, mtu| {
            let observed = observed.clone();
            let blocked = first.take();
            async move {
                observed.send((address, mtu)).unwrap();
                if let Some(wait) = blocked {
                    wait.await.unwrap();
                }
                Ok(())
            }
        }));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), calls.recv())
                .await
                .unwrap(),
            Some((address, Some(1104)))
        );
        desired.send_replace(RouteMetrics::from([(address, 1152)]));
        desired.send_replace(RouteMetrics::new());
        release.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), calls.recv())
                .await
                .unwrap(),
            Some((address, None))
        );
        drop(desired);
        worker.await.unwrap();
        assert!(calls.try_recv().is_err());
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

/// Point the system resolver for the mesh suffixes at this node's in-tunnel DNS (#146, #580).
///
/// Both root mode and user mode answer the mesh resolver address (`fd<id>:ffff::53`, port 53)
/// straight from the utun receive path (J1027 F2, #580): macOS routes packets to a utun's own
/// mesh IPv4 address back into the utun instead of delivering them to a local socket. This
/// publishes `(resolver, records)` to `utun.tunnel_dns`. User mode asks the helper to write
/// `/etc/resolver` files (checked against the helper's reserved-suffix allowlist and protected
/// server/relay host names); root mode installs the `/128` host route for `resolver` on `utun`
/// and writes `/etc/resolver` itself.
/// # Errors
/// Reports a failed resolver write, refused suffix set, or helper request.
#[cfg(feature = "mesh-dns")]
pub(super) fn configure_host_dns(
    integration: &mut crate::dns_integration::DnsIntegration,
    utun: &MacUtun,
    records: &crate::dns::Records,
    own_ipv6: std::net::Ipv6Addr,
) -> io::Result<()> {
    let resolver = infraternal_mesh::address::resolver_address(own_ipv6);
    let configured = configure_resolver_route(integration, utun, records, resolver);
    let mut snapshot = utun
        .tunnel_dns
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // A committed node view can revoke names even if host resolver setup failed.
    // Retire the earlier view so a rolled-back route cannot expose those names.
    *snapshot = configured
        .as_ref()
        .ok()
        .map(|()| std::sync::Arc::new((resolver, records.clone())));
    infraternal_mesh_node::upstream_dns::invalidate();
    configured
}

/// Updates the host route and files before the receive path publishes the new view.
#[cfg(feature = "mesh-dns")]
fn configure_resolver_route(
    integration: &mut crate::dns_integration::DnsIntegration,
    utun: &MacUtun,
    records: &crate::dns::Records,
    resolver: std::net::Ipv6Addr,
) -> io::Result<()> {
    if crate::macos_helper::user_mode() {
        let protected = crate::dns_integration::protected_server_hosts();
        let allowed =
            match crate::dns_integration::resolve_safe_suffixes(records.suffixes(), &protected) {
                Ok(allowed) => allowed,
                Err(error) => {
                    let _ = helper_request_once(
                        utun,
                        crate::macos_user_mode::Request::ClearResolver,
                        |applied| &mut applied.resolver,
                    );
                    return Err(error);
                }
            };
        let request = crate::macos_user_mode::Request::Resolver { suffixes: allowed };
        let reply = helper_request_once(utun, request, |applied| &mut applied.resolver)?;
        if !reply.refused_suffixes.is_empty() {
            tracing::warn!(
                refused = ?reply.refused_suffixes,
                "user mode points only internal and home.arpa names at the mesh resolver"
            );
        }
    } else {
        integration.configure_macos_tunnel(
            utun.name(),
            resolver,
            records,
            nix::unistd::Uid::effective().as_raw(),
        )?;
    }
    Ok(())
}
