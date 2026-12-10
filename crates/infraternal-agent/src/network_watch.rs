//! Host network-change watcher for the infraternal agent (#580).
//!
//! Subscribes to kernel network notifications in the caller's network namespace
//! and publishes [`NetworkChangeKind`] events onto a [`NetworkChanges`] bus so
//! the agent's server link can drop stale connections immediately instead of
//! waiting for transport timers.
//!
//! - **Linux:** one `NETLINK_ROUTE` multicast socket (`RTMGRP_LINK`,
//!   `RTMGRP_IPV4_IFADDR`, `RTMGRP_IPV6_IFADDR`, `RTMGRP_IPV4_ROUTE`,
//!   `RTMGRP_IPV6_ROUTE`). Loopback, unchanged link flags, address lifetime
//!   refreshes, local-table routes, cloned routes, and our own mesh peer routes
//!   (protocol 250) are filtered out so idle hosts and mesh applies do not tear
//!   down a healthy server link.
//! - **macOS:** one `PF_ROUTE` routing socket (`RTM_NEWADDR`, `RTM_DELADDR`,
//!   `RTM_ADD`, `RTM_DELETE`, `RTM_CHANGE`, `RTM_IFINFO`, ignoring lookups,
//!   misses, failed requests, and ARP/cloned routes). Sleep, wake, and path
//!   notices from `infraternal-power-events` are published onto the same
//!   [`NetworkChanges`] bus by `infraternal_plugin_mesh::macos_node::underlay`.
//!
//! Rapid kernel bursts (for example `ip link set up` followed milliseconds
//! later by `ip addr add` and a connected route) are coalesced over a short
//! [`COALESCE_QUIET`] window bounded by [`COALESCE_MAX_DELAY`] so one network
//! transition produces one recovery event rather than cancelling an in-flight
//! dial mid-burst.

use infraternal_plugin_api::network_change::{NetworkChangeKind, NetworkChanges};
use std::time::Duration;
use tokio::task::JoinHandle;

/// Quiet period used to merge a single kernel transition's burst of messages
/// (for example link-up + address-add + route-add) into one event.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
const COALESCE_QUIET: Duration = Duration::from_millis(25);

/// Upper bound on how long coalescing may delay the first message of a burst.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
const COALESCE_MAX_DELAY: Duration = Duration::from_millis(50);

/// Owns the background network-change watcher task and aborts it on drop.
pub(crate) struct NetworkWatcher {
    task: Option<JoinHandle<()>>,
}

impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Start watching host network changes in the current network namespace and
/// publish them onto `bus`.
///
/// If opening the kernel socket fails (for example inside a restricted sandbox),
/// the watcher stays idle rather than failing agent startup; the agent then
/// falls back to its ordinary transport timers.
#[must_use]
pub(crate) fn start(bus: NetworkChanges) -> NetworkWatcher {
    #[cfg(target_os = "linux")]
    let task = linux::spawn(bus);
    #[cfg(target_os = "macos")]
    let task = macos::spawn(bus);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let task = {
        let _ = bus;
        None
    };
    NetworkWatcher { task }
}

/// Wait until a recovery-triggering event (`Wake` or `NetworkChange`) arrives
/// on `rx` and return it. Pends forever if the bus is closed so `tokio::select!`
/// callers never busy-loop.
pub(crate) async fn wait_recovery_event(
    rx: &mut infraternal_plugin_api::network_change::NetworkChangeReceiver,
) -> infraternal_plugin_api::network_change::NetworkChange {
    while let Some(event) = rx.recv().await {
        if event.kind.is_recovery_trigger() {
            return event;
        }
    }
    std::future::pending().await
}

/// Wait until a recovery-triggering event (`Wake` or `NetworkChange`) arrives
/// on `rx`. Pends forever if the bus is closed so `tokio::select!` callers
/// never busy-loop.
pub(crate) async fn wait_recovery_change(
    rx: &mut infraternal_plugin_api::network_change::NetworkChangeReceiver,
) {
    let _ = wait_recovery_event(rx).await;
}

/// Tracks a pending coalesced kernel burst before publishing one event.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[derive(Default)]
struct BurstCoalescer {
    pending: Option<PendingBurst>,
}

/// One pending coalesced burst: its quiet deadline, hard cap, and merged source flag.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
struct PendingBurst {
    deadline: tokio::time::Instant,
    cap: tokio::time::Instant,
    source_changed: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
impl BurstCoalescer {
    /// Record a kernel change observed at `now`.
    fn record(&mut self, now: tokio::time::Instant, source_changed: bool) {
        match &mut self.pending {
            Some(burst) => {
                burst.source_changed |= source_changed;
                burst.deadline = (now + COALESCE_QUIET).min(burst.cap);
            }
            None => {
                self.pending = Some(PendingBurst {
                    deadline: now + COALESCE_QUIET,
                    cap: now + COALESCE_MAX_DELAY,
                    source_changed,
                });
            }
        }
    }

    /// Next flush deadline, if a burst is pending.
    fn deadline(&self) -> Option<tokio::time::Instant> {
        self.pending.as_ref().map(|burst| burst.deadline)
    }

    /// Take the pending burst's `source_changed` flag and clear the burst.
    fn take(&mut self) -> Option<bool> {
        self.pending.take().map(|burst| burst.source_changed)
    }
}

/// Linux `NETLINK_ROUTE` multicast watcher and message filter.
#[cfg(any(target_os = "linux", test))]
mod linux_filter {
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };

    /// Netlink message type for link additions and flag updates.
    pub(super) const RTM_NEWLINK: u16 = 16;
    /// Netlink message type for link removals.
    pub(super) const RTM_DELLINK: u16 = 17;
    /// Netlink message type for interface address additions and refreshes.
    pub(super) const RTM_NEWADDR: u16 = 20;
    /// Netlink message type for interface address removals.
    pub(super) const RTM_DELADDR: u16 = 21;
    /// Netlink message type for route additions and replacements.
    pub(super) const RTM_NEWROUTE: u16 = 24;
    /// Netlink message type for route removals.
    pub(super) const RTM_DELROUTE: u16 = 25;

    /// Interface is administratively up.
    const IFF_UP: u32 = 0x1;
    /// Loopback interface flag (ignored by the watcher).
    const IFF_LOOPBACK: u32 = 0x8;
    /// Interface carrier is running.
    const IFF_RUNNING: u32 = 0x40;
    /// Bitmask of link flags whose transitions indicate a real link state change.
    const TRACKED_LINK_FLAGS: u32 = IFF_UP | IFF_RUNNING;

    /// `ifaddrmsg` attribute carrying the peer/interface address.
    const IFA_ADDRESS: u16 = 1;
    /// `ifaddrmsg` attribute carrying the local interface address.
    const IFA_LOCAL: u16 = 2;

    /// `rtmsg` protocol 250 is our own mesh peer-route protocol (ignored).
    const MESH_ROUTE_PROTOCOL: u8 = 250;
    /// Kernel local routing table (ignored).
    const RT_TABLE_LOCAL: u8 = 255;
    /// Unicast route type; non-unicast routes are ignored.
    const RTN_UNICAST: u8 = 1;
    /// Cloned route cache flag (ignored).
    const RTM_F_CLONED: u32 = 0x200;

    /// IPv4 address family constant.
    const AF_INET: u8 = 2;
    /// IPv6 address family constant.
    const AF_INET6: u8 = 10;

    /// Minimal state used to suppress duplicate link flags and address lifetime
    /// refreshes while still detecting removals of addresses that existed before
    /// the watcher started.
    #[derive(Default)]
    pub(super) struct WatchState {
        links: HashMap<i32, u32>,
        addrs: HashMap<(u32, IpAddr, u8), bool>,
    }

    impl WatchState {
        /// Clear tracked state after a kernel notification overflow (`ENOBUFS`).
        #[cfg(target_os = "linux")]
        pub(super) fn clear(&mut self) {
            self.links.clear();
            self.addrs.clear();
        }
    }

    /// Inspect one netlink datagram (which may hold multiple aligned messages).
    /// Returns `Some(source_changed)` if any message represents a real network
    /// change, or `None` if all messages were ignored or no-ops.
    pub(super) fn classify_datagram(datagram: &[u8], state: &mut WatchState) -> Option<bool> {
        let mut offset = 0usize;
        let mut changed = false;
        let mut source_changed = false;
        while offset + 16 <= datagram.len() {
            let nlmsg_len =
                u32::from_ne_bytes(datagram[offset..offset + 4].try_into().unwrap_or([0; 4]))
                    as usize;
            if nlmsg_len < 16 || offset + nlmsg_len > datagram.len() {
                break;
            }
            let nlmsg_type = u16::from_ne_bytes(
                datagram[offset + 4..offset + 6]
                    .try_into()
                    .unwrap_or([0; 2]),
            );
            let payload = &datagram[offset + 16..offset + nlmsg_len];
            if let Some(src) = classify_message(nlmsg_type, payload, state) {
                changed = true;
                source_changed |= src;
            }
            let aligned = (nlmsg_len + 3) & !3;
            offset = offset.saturating_add(aligned);
        }
        changed.then_some(source_changed)
    }

    /// Classify one netlink message payload.
    fn classify_message(nlmsg_type: u16, payload: &[u8], state: &mut WatchState) -> Option<bool> {
        match nlmsg_type {
            RTM_NEWLINK | RTM_DELLINK => {
                if payload.len() < 16 {
                    return None;
                }
                let ifindex = i32::from_ne_bytes(payload[4..8].try_into().unwrap_or([0; 4]));
                let flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap_or([0; 4]));
                if flags & IFF_LOOPBACK != 0 {
                    return None;
                }
                let tracked = flags & TRACKED_LINK_FLAGS;
                if nlmsg_type == RTM_DELLINK {
                    let prev = state.links.remove(&ifindex);
                    // A link vanishing (whether seen before or not) is a real change.
                    return (prev != Some(0)).then_some(false);
                }
                let prev = state.links.insert(ifindex, tracked);
                (prev != Some(tracked)).then_some(false)
            }
            RTM_NEWADDR | RTM_DELADDR => {
                if payload.len() < 8 {
                    return None;
                }
                let family = payload[0];
                let prefixlen = payload[1];
                let ifindex = u32::from_ne_bytes(payload[4..8].try_into().unwrap_or([0; 4]));
                let addr = extract_addr(family, &payload[8..])?;
                if addr.is_loopback() || is_ipv6_link_local(addr) {
                    return None;
                }
                let present = nlmsg_type == RTM_NEWADDR;
                let prev = state.addrs.insert((ifindex, addr, prefixlen), present);
                // Keep tombstones bounded when IPv6 privacy addresses rotate (J1552 P3-7).
                if !present && state.addrs.len() > 256 {
                    state.addrs.retain(|_, &mut alive| alive);
                }
                (prev != Some(present)).then_some(true)
            }
            RTM_NEWROUTE | RTM_DELROUTE => {
                if payload.len() < 12 {
                    return None;
                }
                let table = payload[4];
                let protocol = payload[5];
                let rtm_type = payload[7];
                let flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap_or([0; 4]));
                if protocol == MESH_ROUTE_PROTOCOL
                    || table == RT_TABLE_LOCAL
                    || rtm_type != RTN_UNICAST
                    || (flags & RTM_F_CLONED) != 0
                {
                    return None;
                }
                Some(false)
            }
            _ => None,
        }
    }

    /// Extract `IFA_LOCAL` (preferred) or `IFA_ADDRESS` from `rtattr` bytes.
    fn extract_addr(family: u8, attrs: &[u8]) -> Option<IpAddr> {
        let mut offset = 0usize;
        let mut fallback = None;
        while offset + 4 <= attrs.len() {
            let rta_len =
                u16::from_ne_bytes(attrs[offset..offset + 2].try_into().unwrap_or([0; 2])) as usize;
            if rta_len < 4 || offset + rta_len > attrs.len() {
                break;
            }
            let rta_type =
                u16::from_ne_bytes(attrs[offset + 2..offset + 4].try_into().unwrap_or([0; 2]))
                    & 0x3fff;
            let value = &attrs[offset + 4..offset + rta_len];
            let parsed = match (family, value.len()) {
                (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                ))),
                (AF_INET6, 16) => {
                    let bytes: [u8; 16] = value.try_into().ok()?;
                    Some(IpAddr::V6(Ipv6Addr::from(bytes)))
                }
                _ => None,
            };
            if let Some(ip) = parsed {
                if rta_type == IFA_LOCAL {
                    return Some(ip);
                }
                if rta_type == IFA_ADDRESS {
                    fallback = Some(ip);
                }
            }
            let aligned = (rta_len + 3) & !3;
            offset = offset.saturating_add(aligned);
        }
        fallback
    }

    /// Whether `ip` is an IPv6 link-local address (`fe80::/10`).
    const fn is_ipv6_link_local(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => false,
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        }
    }
}

/// Linux `NETLINK_ROUTE` async socket task.
#[cfg(target_os = "linux")]
mod linux {
    use super::{BurstCoalescer, NetworkChangeKind, NetworkChanges, linux_filter};
    use nix::sys::socket::{
        AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recv, socket,
    };
    use std::os::fd::{AsRawFd, OwnedFd};
    use tokio::{io::unix::AsyncFd, task::JoinHandle};

    /// Multicast groups: links, IPv4/IPv6 addresses, and IPv4/IPv6 routes.
    const GROUPS: u32 = 0x1 | 0x10 | 0x100 | 0x40 | 0x400;

    /// Open a non-blocking `NETLINK_ROUTE` multicast socket in the current
    /// network namespace.
    fn open_socket() -> std::io::Result<OwnedFd> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            SockProtocol::NetlinkRoute,
        )?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, GROUPS))?;
        Ok(fd)
    }

    /// Spawn the Linux netlink watcher task on the current Tokio runtime.
    pub(super) fn spawn(bus: NetworkChanges) -> Option<JoinHandle<()>> {
        let fd = open_socket().ok()?;
        // `infraternal-agent` denies `unsafe_code`; `OwnedFd` keeps the descriptor
        // open until `AsyncFd` deregisters and drops it.
        #[allow(deprecated)]
        let async_fd = AsyncFd::new(fd).ok()?;
        Some(tokio::spawn(async move {
            let mut state = linux_filter::WatchState::default();
            let mut coalescer = BurstCoalescer::default();
            let mut buffer = vec![0u8; 65_536];
            loop {
                if let Some(deadline) = coalescer.deadline() {
                    tokio::select! {
                        biased;
                        // Poll the coalescing deadline before socket readability so a
                        // sustained route burst cannot starve the 50 ms cap (J1552 P2-4).
                        () = tokio::time::sleep_until(deadline) => {
                            if let Some(source_changed) = coalescer.take() {
                                bus.publish(NetworkChangeKind::NetworkChange { source_changed });
                            }
                        }
                        ready = async_fd.readable() => {
                            let Ok(mut guard) = ready else { return; };
                            let hit_cap = drain(&async_fd, &mut buffer, &mut state, &mut coalescer);
                            if !hit_cap {
                                guard.clear_ready();
                            }
                        }
                    }
                } else {
                    let Ok(mut guard) = async_fd.readable().await else {
                        return;
                    };
                    let hit_cap = drain(&async_fd, &mut buffer, &mut state, &mut coalescer);
                    if !hit_cap {
                        guard.clear_ready();
                    }
                }
            }
        }))
    }

    /// Drain immediately available datagrams from the netlink socket, stopping
    /// early if the coalescing deadline has already been reached.
    fn drain(
        async_fd: &AsyncFd<OwnedFd>,
        buffer: &mut [u8],
        state: &mut linux_filter::WatchState,
        coalescer: &mut BurstCoalescer,
    ) -> bool {
        let raw = async_fd.get_ref().as_raw_fd();
        loop {
            match recv(raw, buffer, MsgFlags::MSG_DONTWAIT) {
                Ok(len @ 1..) => {
                    let now = tokio::time::Instant::now();
                    if let Some(source_changed) =
                        linux_filter::classify_datagram(&buffer[..len], state)
                    {
                        coalescer.record(now, source_changed);
                    }
                    if coalescer.deadline().is_some_and(|deadline| now >= deadline) {
                        return true;
                    }
                }
                Err(nix::errno::Errno::ENOBUFS) => {
                    let now = tokio::time::Instant::now();
                    state.clear();
                    coalescer.record(now, true);
                    if coalescer.deadline().is_some_and(|deadline| now >= deadline) {
                        return true;
                    }
                }
                Err(nix::errno::Errno::EINTR) => {}
                Ok(0) | Err(_) => return false,
            }
        }
    }
}

/// macOS `PF_ROUTE` async socket task.
#[cfg(target_os = "macos")]
mod macos {
    use super::{BurstCoalescer, NetworkChangeKind, NetworkChanges};
    use nix::{
        fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
        libc,
        sys::socket::{AddressFamily, MsgFlags, SockFlag, SockType, recv, socket},
    };
    use std::os::fd::{AsRawFd, OwnedFd};
    use tokio::{io::unix::AsyncFd, task::JoinHandle};

    /// Open a non-blocking `PF_ROUTE` socket.
    fn open_route_socket() -> std::io::Result<OwnedFd> {
        let fd = socket(AddressFamily::Route, SockType::Raw, SockFlag::empty(), None)?;
        fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        let flags = fcntl(&fd, FcntlArg::F_GETFL)?;
        let mut oflags = OFlag::from_bits_truncate(flags);
        oflags.insert(OFlag::O_NONBLOCK);
        fcntl(&fd, FcntlArg::F_SETFL(oflags))?;
        Ok(fd)
    }

    /// Classify one macOS routing-socket message header.
    ///
    /// Returns `Some(source_changed)` for address, route, and interface state
    /// changes; ignores lookups (`RTM_GET`), misses, failed requests, and
    /// ARP/cloned routes.
    fn classify_route_message(bytes: &[u8]) -> Option<bool> {
        if bytes.len() < 4 {
            return None;
        }
        let rtm_type = i32::from(bytes[3]);
        match rtm_type {
            libc::RTM_NEWADDR | libc::RTM_DELADDR => Some(true),
            libc::RTM_IFINFO => Some(false),
            libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE => {
                // `rt_msghdr` has `rtm_flags` at offset 8..12 and `rtm_errno` at 16..20.
                if bytes.len() < 20 {
                    return None;
                }
                let rtm_flags = i32::from_ne_bytes(bytes[8..12].try_into().unwrap_or([0; 4]));
                let rtm_errno = i32::from_ne_bytes(bytes[16..20].try_into().unwrap_or([0; 4]));
                if rtm_errno != 0 || (rtm_flags & (libc::RTF_LLINFO | libc::RTF_WASCLONED)) != 0 {
                    return None;
                }
                Some(false)
            }
            _ => None,
        }
    }

    /// Spawn the macOS `PF_ROUTE` watcher task on the current Tokio runtime.
    pub(super) fn spawn(bus: NetworkChanges) -> Option<JoinHandle<()>> {
        let fd = match open_route_socket() {
            Ok(fd) => fd,
            Err(error) => {
                infraternal_plugin_api::log_line!(
                    "infraternal agent: macOS PF_ROUTE network-change watcher could not open socket: {error}; recovery will rely on power events and transport timers"
                );
                return None;
            }
        };
        // `infraternal-agent` denies `unsafe_code`; `OwnedFd` keeps the descriptor
        // open until `AsyncFd` deregisters and drops it.
        #[allow(deprecated)]
        let async_fd = match AsyncFd::new(fd) {
            Ok(async_fd) => async_fd,
            Err(error) => {
                infraternal_plugin_api::log_line!(
                    "infraternal agent: macOS PF_ROUTE network-change watcher could not register socket: {error}; recovery will rely on power events and transport timers"
                );
                return None;
            }
        };
        Some(tokio::spawn(async move {
            let mut coalescer = BurstCoalescer::default();
            let mut buffer = vec![0u8; 4096];
            loop {
                if let Some(deadline) = coalescer.deadline() {
                    tokio::select! {
                        biased;
                        // Poll the coalescing deadline before socket readability so a
                        // sustained route burst cannot starve the 50 ms cap (J1552 P2-4).
                        () = tokio::time::sleep_until(deadline) => {
                            if let Some(source_changed) = coalescer.take() {
                                bus.publish(NetworkChangeKind::NetworkChange { source_changed });
                            }
                        }
                        ready = async_fd.readable() => {
                            let Ok(mut guard) = ready else { return; };
                            let hit_cap = drain(&async_fd, &mut buffer, &mut coalescer);
                            if !hit_cap {
                                guard.clear_ready();
                            }
                        }
                    }
                } else {
                    let Ok(mut guard) = async_fd.readable().await else {
                        return;
                    };
                    let hit_cap = drain(&async_fd, &mut buffer, &mut coalescer);
                    if !hit_cap {
                        guard.clear_ready();
                    }
                }
            }
        }))
    }

    /// Drain immediately available routing messages from the socket, stopping
    /// early if the coalescing deadline has already been reached.
    fn drain(
        async_fd: &AsyncFd<OwnedFd>,
        buffer: &mut [u8],
        coalescer: &mut BurstCoalescer,
    ) -> bool {
        let raw = async_fd.get_ref().as_raw_fd();
        loop {
            match recv(raw, buffer, MsgFlags::MSG_DONTWAIT) {
                Ok(len @ 1..) => {
                    let now = tokio::time::Instant::now();
                    if let Some(source_changed) = classify_route_message(&buffer[..len]) {
                        coalescer.record(now, source_changed);
                    }
                    if coalescer.deadline().is_some_and(|deadline| now >= deadline) {
                        return true;
                    }
                }
                Err(nix::errno::Errno::EINTR) => {}
                Ok(0) | Err(_) => return false,
            }
        }
    }
}

/// Unit tests for Linux netlink message filtering and burst coalescing.
#[cfg(test)]
mod tests {
    use super::{BurstCoalescer, linux_filter};
    use std::time::Duration;

    /// Build a synthetic aligned netlink message header + payload.
    fn nlmsg(nlmsg_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(16 + payload.len()).unwrap();
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&nlmsg_type.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes()); // flags
        out.extend_from_slice(&0u32.to_ne_bytes()); // seq
        out.extend_from_slice(&0u32.to_ne_bytes()); // pid
        out.extend_from_slice(payload);
        out
    }

    /// Build a synthetic `ifinfomsg` payload for link tests.
    fn ifinfomsg(ifindex: i32, flags: u32) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        p[8..12].copy_from_slice(&flags.to_ne_bytes());
        p
    }

    /// Build a synthetic IPv4 `ifaddrmsg` payload with an `IFA_LOCAL` attribute.
    fn ifaddrmsg_v4(ifindex: u32, prefixlen: u8, ip: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 8];
        p[0] = 2; // AF_INET
        p[1] = prefixlen;
        p[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        // rtattr: len=8, type=IFA_LOCAL(2), value=ip
        p.extend_from_slice(&8u16.to_ne_bytes());
        p.extend_from_slice(&2u16.to_ne_bytes());
        p.extend_from_slice(&ip);
        p
    }

    /// Build a synthetic `rtmsg` payload for route filtering tests.
    fn rtmsg(table: u8, protocol: u8, rtm_type: u8, flags: u32) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p[0] = 2; // AF_INET
        p[4] = table;
        p[5] = protocol;
        p[7] = rtm_type;
        p[8..12].copy_from_slice(&flags.to_ne_bytes());
        p
    }

    /// Loopback, mesh peer routes, local table routes and address refreshes are ignored;
    /// real unicast routes and address adds/removals are classified accurately.
    #[test]
    fn linux_filter_ignores_loopback_mesh_routes_and_refreshes() {
        let mut state = linux_filter::WatchState::default();

        // Loopback link and address are ignored.
        let lo_link = nlmsg(linux_filter::RTM_NEWLINK, &ifinfomsg(1, 0x1 | 0x8 | 0x40));
        assert_eq!(linux_filter::classify_datagram(&lo_link, &mut state), None);
        let lo_addr = nlmsg(
            linux_filter::RTM_NEWADDR,
            &ifaddrmsg_v4(1, 8, [127, 0, 0, 1]),
        );
        assert_eq!(linux_filter::classify_datagram(&lo_addr, &mut state), None);

        // Mesh peer routes (protocol 250) and local table routes (255) are ignored.
        let mesh_route = nlmsg(linux_filter::RTM_NEWROUTE, &rtmsg(254, 250, 1, 0));
        assert_eq!(
            linux_filter::classify_datagram(&mesh_route, &mut state),
            None
        );
        let local_route = nlmsg(linux_filter::RTM_NEWROUTE, &rtmsg(255, 2, 1, 0));
        assert_eq!(
            linux_filter::classify_datagram(&local_route, &mut state),
            None
        );

        // A real unicast route counts as a non-source change.
        let main_route = nlmsg(linux_filter::RTM_NEWROUTE, &rtmsg(254, 4, 1, 0));
        assert_eq!(
            linux_filter::classify_datagram(&main_route, &mut state),
            Some(false)
        );

        // Removing an address that existed before startup counts as source_changed=true.
        let del_old = nlmsg(
            linux_filter::RTM_DELADDR,
            &ifaddrmsg_v4(2, 24, [10, 9, 0, 2]),
        );
        assert_eq!(
            linux_filter::classify_datagram(&del_old, &mut state),
            Some(true)
        );
        // Repeating the same removal is a no-op.
        assert_eq!(linux_filter::classify_datagram(&del_old, &mut state), None);

        // Adding a new address counts once; a DHCP refresh of the same address is ignored.
        let add_new = nlmsg(
            linux_filter::RTM_NEWADDR,
            &ifaddrmsg_v4(2, 24, [10, 9, 0, 3]),
        );
        assert_eq!(
            linux_filter::classify_datagram(&add_new, &mut state),
            Some(true)
        );
        assert_eq!(linux_filter::classify_datagram(&add_new, &mut state), None);
    }

    /// Rapid kernel events merge into one burst, preserve `source_changed`, and never exceed 50 ms.
    #[tokio::test(start_paused = true)]
    async fn burst_coalescer_merges_and_preserves_source_changed_up_to_cap() {
        let mut coalescer = BurstCoalescer::default();
        let t0 = tokio::time::Instant::now();
        coalescer.record(t0, false);
        assert_eq!(coalescer.deadline(), Some(t0 + Duration::from_millis(25)));

        // Second event 10 ms later extends deadline by 25 ms and upgrades source_changed.
        let t1 = t0 + Duration::from_millis(10);
        coalescer.record(t1, true);
        assert_eq!(coalescer.deadline(), Some(t1 + Duration::from_millis(25)));

        // Continuous events cannot push the deadline past the 50 ms cap.
        let t2 = t0 + Duration::from_millis(40);
        coalescer.record(t2, false);
        assert_eq!(coalescer.deadline(), Some(t0 + Duration::from_millis(50)));
        assert_eq!(coalescer.take(), Some(true));
        assert_eq!(coalescer.deadline(), None);
    }
}
