//! Direct-path candidates: which underlay addresses a node tries for a peer, and in which order
//! (#515, D391, the first slice of D316's path finding).
//!
//! Before this slice the coordinator published one address per node: the source IP it saw on the
//! node's control connection, joined to the node's *local* mesh UDP port. A NAT that changes the
//! port (carrier-grade NAT, a home router behind one, a symmetric NAT) makes every peer aim at a
//! dead port, and two nodes behind one router without hairpin cannot reach each other at all.
//! Three kinds of candidate fix that, without touching the `WireGuard` handshake:
//!
//! - **LAN**: the private address a node's kernel picks for its default route, with its mesh port.
//!   Only a peer whose control connection comes from the *same* public address gets it, so private
//!   addresses never leave the site they belong to.
//! - **Server-reflexive**: the public address *and port* the server's own mesh device sees the
//!   node's mesh packets come from (`presence.rs` observes it). For an endpoint-independent NAT that
//!   is exactly the mapping every peer must aim at.
//! - **Guess**: the older control-IP-plus-local-port address, kept last. It is still right for a
//!   port-preserving NAT before the server has observed the node, and for older servers.
//!
//! Two more kinds came with #1085, so two devices behind carrier-grade NAT can still go direct:
//!
//! - **Global IPv6**: the node's own stable global unicast IPv6 address on its default IPv6 route,
//!   with its mesh port ([`global_addresses`]). IPv6 needs no NAT, so two nodes that both have one
//!   reach each other directly; both sides send at once (each walks when it applies the snapshot),
//!   which opens stateful IPv6 firewalls the same way it opens an IPv4 NAT. A peer gets it only when
//!   it has one of its own, because a node without IPv6 would spend a whole [`STEP`] on an address
//!   it cannot send to. Temporary (privacy) addresses are never offered: they rotate, and they
//!   exist so that remote sites cannot follow a host. The node names the address itself, so the
//!   coordinator publishes it only while the server saw the node from the same `/64`
//!   ([`vouched_global`]); a node the server knows over IPv4 only keeps to its IPv4 candidates.
//! - **Relay-reflexive**: the public address and port the node's home relay sees its mesh packets
//!   come from (D196: "each node learns its public address from the server and relays"). The node
//!   asks the relay itself and reports the answer; the coordinator publishes it only when its IP is
//!   one the server saw for that node ([`vouched_relay_reflexive`]), so a member cannot aim its
//!   peers at a third party. It helps a node the server's mesh device has not observed yet.
//!
//! The coordinator puts them in the order LAN, global IPv6, server-reflexive, relay-reflexive,
//! guess ([`order`]); a node that accepts the list
//! ([`crate::dataplane::Peer::candidates`]) walks it with a [`Rotation`] until a packet comes back.
//! Choices, and the alternatives rejected:
//! - LAN addresses come from the default route, not from every interface: an interface list carries
//!   container bridges and VPN addresses, and a peer would aim at its own container bridge.
//! - The walk stops on anything coming back (bytes, a handshake, or the engine roaming to a packet's
//!   source), not on a handshake alone: an established session does not handshake again for two
//!   minutes, so a handshake test would walk away from a working address.
//! - The walk ends after [`ROUNDS`] rounds on the first candidate, so an unreachable peer costs
//!   nothing forever; a new list (the coordinator republishes on any change) starts a new walk.
//! - No ICE engine yet: D316 puts full path finding in its chosen ICE engine. These are the same host
//!   and server-reflexive candidates it would gather, so this slice carries over unchanged.

use std::net::{IpAddr, SocketAddr};

/// The most LAN addresses a node reports: one per address family.
pub const MAX_LAN: usize = 2;

/// Everything the coordinator knows about where one node can be reached.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeCandidates {
    /// The control connection's source IP with the node's own listen port (the pre-#515 address).
    pub guess: Option<SocketAddr>,
    /// The public address and port the server's mesh device last saw this node's packets come from.
    pub reflexive: Option<SocketAddr>,
    /// The node's own private addresses with its listen port, at most [`MAX_LAN`].
    pub lan: Vec<SocketAddr>,
    /// The node's stable global IPv6 address with its listen port, published only while the
    /// server saw the node from the same `/64` ([`vouched_global`]) and offered only to peers that
    /// have one too (#1085).
    pub global: Option<SocketAddr>,
    /// The public address and port the node's relay saw its mesh packets come from, kept only
    /// when its IP matches one the server saw for the node ([`vouched_relay_reflexive`], #1085).
    pub relay_reflexive: Option<SocketAddr>,
}

/// What a node said about its own candidates when the coordinator asked (#515, #1085), before the
/// coordinator's checks: [`valid_lan`], [`valid_global`] and [`valid_relay_reflexive`] decide
/// what of it is stored, and [`vouched_global`] and [`vouched_relay_reflexive`] what of that is
/// published.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reported {
    /// The node's private default-route addresses, at most [`MAX_LAN`] on the wire.
    pub lan: Vec<SocketAddr>,
    /// The node's stable global IPv6 address, if it has one ([`global_addresses`]).
    pub global: Option<SocketAddr>,
    /// What its relay last saw as the source of its mesh packets, if it asked one.
    pub relay_reflexive: Option<SocketAddr>,
}

impl NodeCandidates {
    /// Whether this node and `other` sit behind one public address, so each may learn the
    /// other's LAN addresses ([`order`]).
    ///
    /// Two signals must agree:
    /// - **The control connection's source** (the guess's IP), which must be known for both and
    ///   match. That connection is TCP, so its source cannot be forged without completing a
    ///   handshake from that address. On its own it is not enough: behind a TCP proxy that sends
    ///   no forwarding header (an L4 or SNI router, a container port proxy) every node shows the
    ///   proxy's address, and the whole mesh would be one site (J602 F3).
    /// - **The server-reflexive IP**, when both nodes have one: it comes from the mesh UDP path,
    ///   which no TCP proxy touches. It only ever narrows the rule. On its own it would be
    ///   spoofable: one authenticated mesh packet with a forged source moves it, so a member could
    ///   claim another site and read its LAN addresses (J585 F2).
    ///
    /// IPv6 addresses match on their /64: a dual-stack home whose nodes reach the server over
    /// IPv6 shows one global address per host but one prefix per LAN. Nodes behind one
    /// carrier-grade NAT share both signals and count as one site; their LAN candidates then fail
    /// to answer and the walk moves on, which is acceptable inside one mesh. Before the server
    /// has observed both nodes, the control source decides alone.
    #[must_use]
    pub fn same_site(&self, other: &Self) -> bool {
        let control = match (self.guess, other.guess) {
            (Some(own), Some(theirs)) => same_network(own.ip(), theirs.ip()),
            _ => false,
        };
        let reflexive = match (self.reflexive, other.reflexive) {
            (Some(own), Some(theirs)) => same_network(own.ip(), theirs.ip()),
            _ => true,
        };
        control && reflexive
    }

    /// The one address an older node gets, which cannot take a list: reflexive first.
    #[must_use]
    pub fn primary(&self) -> Option<SocketAddr> {
        self.reflexive.or(self.guess)
    }
}

/// Whether two public addresses belong to one network: equal IPv4 addresses, or IPv6 addresses
/// in one /64. An IPv4-mapped IPv6 address counts as its IPv4 address.
fn same_network(own: IpAddr, theirs: IpAddr) -> bool {
    match (own.to_canonical(), theirs.to_canonical()) {
        (IpAddr::V4(own), IpAddr::V4(theirs)) => own == theirs,
        (IpAddr::V6(own), IpAddr::V6(theirs)) => own.segments()[..4] == theirs.segments()[..4],
        _ => false,
    }
}

/// The addresses `viewer` should try for `peer`, best first, without duplicates.
///
/// LAN addresses come first, and only when both nodes sit behind one public address
/// ([`NodeCandidates::same_site`]): a shared router that does not hairpin can only be crossed on
/// the LAN, and the LAN is the shortest path anyway.
///
/// Then the peer's global IPv6 address, but only when the viewer reported one too: with IPv6 on
/// both ends no NAT sits in the way, so it beats any IPv4 mapping, while a viewer without IPv6
/// would lose a whole [`STEP`] on it. Then the server-reflexive address, the relay-reflexive one
/// (usually the same and dropped as a duplicate), and the guess.
#[must_use]
pub fn order(viewer: &NodeCandidates, peer: &NodeCandidates) -> Vec<SocketAddr> {
    let mut list = Vec::with_capacity(MAX_LAN + 4);
    let lan: &[SocketAddr] = if viewer.same_site(peer) {
        &peer.lan
    } else {
        &[]
    };
    let global = peer.global.filter(|_| viewer.global.is_some());
    for address in lan
        .iter()
        .copied()
        .chain(global)
        .chain(peer.reflexive)
        .chain(peer.relay_reflexive)
        .chain(peer.guess)
    {
        if !list.contains(&address) {
            list.push(address);
        }
    }
    list
}

/// Whether `ip` is a private address that only makes sense on a LAN: RFC 1918, the shared
/// carrier range `100.64.0.0/10` (RFC 6598), or an IPv6 unique local address (`fc00::/7`).
#[must_use]
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private() || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(ip) => (ip.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Whether `ip` only means something inside one network, so it must not be published to a peer
/// the Access policy keeps apart (J699 P2-1, D164): every [`is_lan`] range, plus link-local
/// (`169.254.0.0/16`, `fe80::/10`), loopback and the unspecified address. An IPv4-mapped IPv6
/// address is judged as its IPv4 address, because a dual-stack listener reports IPv4 sources
/// that way.
///
/// This is wider than [`is_lan`] on purpose: `is_lan` picks addresses worth *offering* as a LAN
/// candidate, while this decides what must *never leak*. A public address returns false.
#[must_use]
pub fn is_private_scope(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    is_lan(ip)
        || ip.is_loopback()
        || ip.is_unspecified()
        || match ip {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => (ip.segments()[0] & 0xffc0) == 0xfe80,
        }
}

/// Keep only LAN addresses that can be sent to another node: the first of each address family,
/// so at most [`MAX_LAN`].
///
/// The coordinator applies this to what a node reports, so a node cannot make its peers aim at
/// a public host, a loopback or a link-local address in the name of a LAN candidate, nor make
/// them walk a long list of its addresses.
#[must_use]
pub fn valid_lan(reported: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut lan: Vec<SocketAddr> = Vec::new();
    for address in reported {
        if let Ok(address) = crate::policy::discovery::usable_address(*address)
            && is_lan(address.ip())
            && !lan.iter().any(|kept| kept.is_ipv4() == address.is_ipv4())
        {
            lan.push(address);
        }
    }
    lan
}

/// This node's LAN candidates: the private source address its kernel picks for the default
/// IPv4 and IPv6 routes, each with the mesh `port`. `exclude` holds the node's own mesh
/// addresses, which are never LAN candidates.
///
/// A UDP socket that is only connected, never written to, asks the kernel for the route's
/// source address; no packet leaves the machine. The destinations are documentation addresses
/// (RFC 5737, RFC 3849), so the answer follows the default route whatever the network is.
#[cfg(feature = "engine")]
#[must_use]
pub fn lan_addresses(port: u16, exclude: &[IpAddr]) -> Vec<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
    let probes = [
        (
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 9)),
        ),
        (
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9)),
        ),
    ];
    let found: Vec<SocketAddr> = probes
        .iter()
        .filter_map(|(bind, probe)| {
            let socket = UdpSocket::bind(bind).ok()?;
            socket.connect(probe).ok()?;
            let ip = socket.local_addr().ok()?.ip();
            (!exclude.contains(&ip)).then(|| SocketAddr::new(ip, port))
        })
        .collect();
    valid_lan(&found)
}

/// Whether the documentation prefix `2001:db8::/32` counts as global: only in test builds.
///
/// This is the test-only seam the NAT matrix and the unit tests use (#1085): their "public"
/// IPv6 internet is `2001:db8::/32`, like their IPv4 one is `198.51.100.0/24`. The matrix runs
/// the product binary built with `mesh-transport-proof`, which turns on `test-support` here; a
/// release build has neither, so it refuses documentation addresses like any other unroutable
/// range.
const DOCUMENTATION_IS_GLOBAL: bool = cfg!(any(test, feature = "test-support"));

/// Whether `ip` is a global unicast IPv6 address a peer anywhere can send to: inside `2000::/3`
/// and outside every special-purpose block there that the internet does not route to a host.
///
/// Refused: 6to4 (`2002::/16`) and Teredo (`2001::/32`), which carry IPv6 over IPv4 through
/// public relay routers we do not run, so they are no better than the IPv4 candidates;
/// benchmarking (`2001:2::/48`); the overlay identifier blocks (`2001:10::/28`,
/// `2001:20::/28`); and documentation (`2001:db8::/32`, `3fff::/20`), except for
/// `2001:db8::/32` in test builds ([`DOCUMENTATION_IS_GLOBAL`]). Unique local, link-local,
/// loopback and multicast addresses all sit outside `2000::/3`.
#[must_use]
pub const fn is_global_ipv6(ip: std::net::Ipv6Addr) -> bool {
    global_ipv6(ip, DOCUMENTATION_IS_GLOBAL)
}

/// [`is_global_ipv6`] with the documentation seam as an argument, so tests can check the
/// release answer (`documentation` false) as well as their own.
const fn global_ipv6(ip: std::net::Ipv6Addr, documentation: bool) -> bool {
    let segments = ip.segments();
    match segments[0] {
        0x2002 => false,
        0x2001 => {
            let block = segments[1] & 0xfff0;
            !(segments[1] == 0
                || (segments[1] == 0x0002 && segments[2] == 0)
                || block == 0x0010
                || block == 0x0020
                || (segments[1] == 0x0db8 && !documentation))
        }
        0x3fff => segments[1] >= 0x1000,
        first => (first & 0xe000) == 0x2000,
    }
}

/// Keep the one global IPv6 candidate a node may publish: the first reported address that is
/// sendable and [`is_global_ipv6`]. An IPv4-mapped address is IPv4 and does not count.
///
/// The coordinator applies this to what a node reports (#1085), before it stores it, so a node
/// can offer its peers at most one public IPv6 address and never an IPv4 one under this name.
/// Like the server-reflexive address it is a public coordinate, so the Access policy filter for
/// private scopes does not apply to it. Whether it is published is up to [`vouched_global`].
#[must_use]
pub fn valid_global(reported: &[SocketAddr]) -> Option<SocketAddr> {
    reported.iter().find_map(|address| {
        crate::policy::discovery::usable_address(*address)
            .ok()
            .filter(|address| matches!(address.ip(), IpAddr::V6(ip) if is_global_ipv6(ip)))
    })
}

/// Publish a stored global IPv6 candidate only while the server can vouch for it (#1085): the
/// node's control connection source (`guess`) or the address the server's mesh device saw
/// (`reflexive`) is an IPv6 address in the same `/64`.
///
/// A node names its global address itself, and every IPv6 peer sends handshakes there first, so
/// without this check a member could aim the whole mesh at any IPv6 host on the internet. A
/// `/64` is one link's prefix: a node the server saw from inside it owns an address there, and
/// the addresses it could name are its neighbours' at most. A node the server only knows over
/// IPv4 publishes no global address; proving it holds one would take a probe of its own, which
/// is later work. The coordinator checks on every load, so a node whose IPv6 prefix moved stops
/// publishing the old address at once.
#[must_use]
pub fn vouched_global(
    global: Option<SocketAddr>,
    guess: Option<SocketAddr>,
    reflexive: Option<SocketAddr>,
) -> Option<SocketAddr> {
    let address = global?;
    let IpAddr::V6(ip) = address.ip() else {
        return None;
    };
    let same_link = |known: Option<SocketAddr>| {
        known.is_some_and(|known| {
            matches!(known.ip().to_canonical(),
                IpAddr::V6(known) if known.segments()[..4] == ip.segments()[..4])
        })
    };
    (same_link(guess) || same_link(reflexive)).then_some(address)
}

/// Keep a relay-reflexive address a node reported (#1085) only when it could be one: a
/// sendable, public IPv4 address. The coordinator applies this before it stores the address, so
/// a node reporting garbage changes nothing and republishes nothing; whether a kept address is
/// published is up to [`vouched_relay_reflexive`].
#[must_use]
pub fn valid_relay_reflexive(reported: Option<SocketAddr>) -> Option<SocketAddr> {
    crate::policy::discovery::usable_address(reported?)
        .ok()
        .filter(|address| address.is_ipv4() && !is_private_scope(address.ip()))
}

/// Publish a stored relay-reflexive address only while the server can vouch for its IP: it
/// equals the node's control connection source (`guess`) or the address the server's mesh device
/// saw (`reflexive`).
///
/// The node learns it by asking its relay, which today always runs on the server's machine
/// (D402 Q4 slice 1), so an honest answer carries the same public IP the server already sees and
/// only the port is new. Without this check a member could make every peer send handshakes to any
/// host on the internet. A relay on another machine behind a NAT that maps per destination IP
/// would be refused here; that needs the relay itself to report, which is later work. The
/// coordinator checks on every load, so a node whose public IP moved stops publishing it.
#[must_use]
pub fn vouched_relay_reflexive(
    relay_reflexive: Option<SocketAddr>,
    guess: Option<SocketAddr>,
    reflexive: Option<SocketAddr>,
) -> Option<SocketAddr> {
    let address = relay_reflexive?;
    let vouched = |known: Option<SocketAddr>| {
        known.is_some_and(|known| known.ip().to_canonical() == address.ip().to_canonical())
    };
    (vouched(guess) || vouched(reflexive)).then_some(address)
}

/// `/proc/net/if_inet6` flags that make an address unfit to publish: temporary (privacy, `0x01`),
/// failed duplicate detection (`0x08`), deprecated (`0x20`) and still tentative (`0x40`). The
/// kernel prints the low byte of the address flags, which holds all four.
const UNSTABLE_IPV6: u8 = 0x01 | 0x08 | 0x20 | 0x40;

/// One `/proc/net/if_inet6` row as [`stable_global`] reads it: address, flags and interface
/// name. The scope column is not needed: [`is_global_ipv6`] only passes global-scope addresses.
type IfInet6Row<'a> = (std::net::Ipv6Addr, u8, &'a str);

/// Parse one `/proc/net/if_inet6` line: 32 hex digits of address, then the interface index,
/// prefix length, scope and flags in hex, then the interface name. `None` for anything else.
fn if_inet6_row(line: &str) -> Option<IfInet6Row<'_>> {
    let mut fields = line.split_whitespace();
    let address = u128::from_str_radix(fields.next()?, 16).ok()?;
    let mut fields = fields.skip(3);
    let flags = u8::from_str_radix(fields.next()?, 16).ok()?;
    Some((address.into(), flags, fields.next()?))
}

/// The stable global IPv6 address to publish, read from a `/proc/net/if_inet6` table.
///
/// `source` is the address the kernel picks for the default IPv6 route. With privacy extensions
/// on it is a temporary address, so this looks up its interface and takes a stable global
/// address on that same interface instead: `source` itself when it is stable, otherwise the lowest
/// one, so repeated reads agree. Only the default route's interface counts, for the same reason
/// as [`lan_addresses`]: other interfaces carry container bridges and VPN addresses. Rows the
/// table cannot parse are skipped.
#[must_use]
pub fn stable_global(table: &str, source: std::net::Ipv6Addr) -> Option<std::net::Ipv6Addr> {
    let rows: Vec<IfInet6Row<'_>> = table.lines().filter_map(if_inet6_row).collect();
    let interface = rows.iter().find(|row| row.0 == source)?.2;
    rows.iter()
        .filter(|row| row.2 == interface && row.1 & UNSTABLE_IPV6 == 0 && is_global_ipv6(row.0))
        .map(|row| row.0)
        .min_by_key(|address| (*address != source, *address))
}

/// This node's global IPv6 candidate (#1085): a stable global address on the default IPv6
/// route's interface ([`stable_global`]), with the mesh `port`, or nothing. `exclude` holds the
/// node's own mesh addresses.
///
/// Linux reads the address flags from `/proc/net/if_inet6`. Other systems offer nothing yet:
/// without the flags a temporary address cannot be told from a stable one, and publishing a
/// privacy address is what this must never do.
#[cfg(feature = "engine")]
#[must_use]
pub fn global_addresses(port: u16, exclude: &[IpAddr]) -> Vec<SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        use std::net::{Ipv6Addr, UdpSocket};
        let source = || {
            let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
            socket
                .connect((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9))
                .ok()?;
            match socket.local_addr().ok()?.ip() {
                IpAddr::V6(ip) => Some(ip),
                IpAddr::V4(_) => None,
            }
        };
        let Some(source) = source() else {
            return Vec::new();
        };
        let Ok(table) = std::fs::read_to_string("/proc/net/if_inet6") else {
            return Vec::new();
        };
        stable_global(&table, source)
            .filter(|ip| !exclude.contains(&IpAddr::V6(*ip)))
            .map(|ip| SocketAddr::new(ip.into(), port))
            .into_iter()
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (port, exclude);
        Vec::new()
    }
}

/// How long one candidate gets before the next: one `WireGuard` handshake retry interval
/// (`REKEY_TIMEOUT`), so every retry lands on a fresh address.
pub const STEP: std::time::Duration = std::time::Duration::from_secs(5);

/// How many times a walk goes round its list before it settles on the first candidate.
pub const ROUNDS: usize = 3;

/// How long a session lasts without a new handshake: `WireGuard`'s `REJECT_AFTER_TIME`. An idle
/// peer with a persistent keepalive handshakes again about every two minutes, so a handshake older
/// than this means the path carries nothing any more.
pub const SILENT: std::time::Duration = std::time::Duration::from_secs(180);

/// A peer's last handshake time as a walk reads it: `handshake` while it is younger than
/// [`SILENT`] at `unix_now` (both in Unix seconds), else `0`, the same as no handshake at all.
///
/// The engine keeps the time of the last handshake forever, so without this a session that died
/// minutes ago would look exactly like a live one.
#[must_use]
pub const fn live_handshake(handshake: u64, unix_now: u64) -> u64 {
    if handshake != 0 && unix_now.saturating_sub(handshake) < SILENT.as_secs() {
        handshake
    } else {
        0
    }
}

/// Whether a handshake time read as `now` (Unix seconds) shows a later handshake than one read
/// earlier as `before`.
///
/// The engine reports a handshake's time as "wall clock minus its age", truncated to seconds, and
/// the two clocks are read a moment apart, so the same handshake reads as either of two adjacent
/// seconds. Only a time more than one second later is a new handshake. Real handshakes are
/// seconds apart (one retry interval at least), so none is missed. The walk ([`Rotation::tick`])
/// and the server's presence tracker (`presence.rs`, J602 F4) both judge by this rule.
#[must_use]
pub const fn newer_handshake(now: u64, before: u64) -> bool {
    now > before.saturating_add(1)
}

/// What the engine reports for one peer, as far as a walk needs it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The received-bytes counter. `GotaTun` counts handshakes and data, not keepalives.
    pub received: u64,
    /// The last handshake's time, `0` before the first. Callers read it through
    /// [`live_handshake`], so a session that has gone [`SILENT`] reads as none.
    pub handshake: u64,
    /// Where the engine sends the peer's packets now. A caller that just moved the engine to the
    /// list's first candidate (an applied snapshot re-installed the peer) passes `None`: the live
    /// session was made elsewhere, so [`Rotation::new`] must not take it as proof for the first
    /// candidate (J602 F1).
    pub endpoint: Option<SocketAddr>,
}

/// A node's walk through one peer's candidate list.
///
/// It starts where the engine sends now, or on the first candidate when that is not on the list.
/// While nothing has come back from the peer, each [`STEP`] moves it to the next one, wrapping,
/// for [`ROUNDS`] rounds; then it returns to the first and stops. Anything coming back stops it:
/// new bytes, a newer handshake, or the engine's address moving away from the walk's (`WireGuard`
/// roams to the source of every authenticated packet, keepalives included). The engine then
/// already sends to a working address.
///
/// The node sends a handshake to the walk's address when the walk starts and at every step, and
/// the engine sends it even over a live session (`GotaTun`'s `rehandshake_all`, J604, J1253). So each
/// address is really tried, and an address that works answers within one round trip, while the
/// live session keeps carrying data until the new one is up.
///
/// A stopped walk is kept, not dropped (J585 F4, #515). The node starts a new one only when the
/// peer's list changes, or when a walk that found the peer later sees its path go silent
/// ([`Self::went_silent`]). So an idle, working peer is never walked off its address, and a
/// republished mesh does not restart every walk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    list: Vec<SocketAddr>,
    index: usize,
    /// Where the last step moved from, so a failed install can be undone ([`Self::install_failed`]).
    from: usize,
    since: std::time::Instant,
    start: Seen,
    steps_left: usize,
    settled: bool,
    /// The walk stopped because the peer answered, not because its rounds ran out.
    found: bool,
}

impl Rotation {
    /// Start a walk over `list` at `now`, from what the engine reports for the peer. `None` when
    /// there is nothing to walk (fewer than two candidates).
    ///
    /// A peer that already has a live session on the first candidate needs no walk: the walk
    /// starts stopped, as found. Moving such a peer would send an idle peer's next packets to an
    /// address that may be dead, until its next keepalive roams it back.
    ///
    /// Otherwise the walk starts at the engine's address when that is on the list, so its first
    /// tick does not read the engine's position as the peer having roamed (J602 F2: a walk
    /// restarted for a silent peer whose engine sits where the last walk left it). The caller
    /// installs [`Self::current`] when the engine is anywhere else.
    #[must_use]
    pub fn new(list: Vec<SocketAddr>, now: std::time::Instant, seen: Seen) -> Option<Self> {
        let established = seen.handshake != 0 && seen.endpoint == list.first().copied();
        let index = list
            .iter()
            .position(|address| Some(*address) == seen.endpoint)
            .unwrap_or(0);
        (list.len() >= 2).then(|| Self {
            steps_left: ROUNDS * list.len() - 1,
            list,
            index,
            from: index,
            since: now,
            start: seen,
            settled: established,
            found: established,
        })
    }

    /// The candidate list this walk covers, first candidate first.
    #[must_use]
    pub fn list(&self) -> &[SocketAddr] {
        &self.list
    }

    /// The address the walk is on: where the engine should be sending the peer's packets.
    #[must_use]
    pub fn current(&self) -> SocketAddr {
        self.list[self.index]
    }

    /// Whether the walk has stopped: a packet came back, or every round is spent.
    #[must_use]
    pub const fn settled(&self) -> bool {
        self.settled
    }

    /// Whether this walk found the peer (or started on a live session) and the peer has since
    /// gone silent: no handshake within [`SILENT`], read through [`live_handshake`]. The node
    /// then walks the same list again. A walk that ran out of rounds never restarts this way, so
    /// an unreachable peer costs nothing until its list changes.
    #[must_use]
    pub const fn went_silent(&self, seen: Seen) -> bool {
        self.settled && self.found && seen.handshake == 0
    }

    /// When the walk next needs a [`Self::tick`], if it has not stopped.
    #[must_use]
    pub fn due(&self) -> Option<std::time::Instant> {
        (!self.settled).then(|| self.since + STEP)
    }

    /// Advance the walk at `now` with what the engine reports for the peer. Returns the address
    /// to install when the node should switch, else `None`.
    pub fn tick(&mut self, now: std::time::Instant, seen: Seen) -> Option<SocketAddr> {
        if self.settled {
            return None;
        }
        // Any change of the byte counter, including a reset after a rebuild, means packets
        // flowed; so does a handshake newer than the one the walk started with. The engine reports
        // a handshake's time as "now minus its age", which can read one second apart for the same
        // handshake, so only a later second counts. A handshake that only aged past `SILENT` reads
        // as 0 and is not news either. An address other than the one the walk installed can only
        // come from an authenticated packet.
        let roamed = seen
            .endpoint
            .is_some_and(|endpoint| endpoint != self.list[self.index]);
        let newer = newer_handshake(seen.handshake, self.start.handshake);
        if seen.received != self.start.received || newer || roamed {
            self.settled = true;
            self.found = true;
            return None;
        }
        if now.saturating_duration_since(self.since) < STEP {
            return None;
        }
        self.since = now;
        self.from = self.index;
        if self.steps_left == 0 {
            self.settled = true;
            return (self.index != 0).then(|| {
                self.index = 0;
                self.list[0]
            });
        }
        self.steps_left -= 1;
        self.index = (self.index + 1) % self.list.len();
        Some(self.list[self.index])
    }

    /// The address the last [`Self::tick`] returned could not be installed, so the engine still
    /// sends to the previous one. Step back, so the walk does not read that as the peer having
    /// roamed, and the next step after [`STEP`] tries the same address again.
    pub const fn install_failed(&mut self) {
        self.index = self.from;
        if self.settled {
            // The failed move was the last one, back to the first candidate.
            self.settled = false;
        } else {
            self.steps_left += 1;
        }
    }
}

/// Candidate ordering, LAN filtering and the walk.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::time::{Duration, Instant};

    /// Parse a fixture address.
    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// What the coordinator knows about one fixture node.
    fn node(guess: &str, reflexive: Option<&str>, lan: &[&str]) -> NodeCandidates {
        NodeCandidates {
            guess: Some(at(guess)),
            reflexive: reflexive.map(at),
            lan: lan.iter().map(|address| at(address)).collect(),
            ..NodeCandidates::default()
        }
    }

    /// A fixture node behind carrier-grade NAT that also has global IPv6 `global` (#1085).
    fn dual(reflexive: &str, global: Option<&str>) -> NodeCandidates {
        NodeCandidates {
            global: global.map(at),
            ..node(reflexive, Some(reflexive), &[])
        }
    }

    /// #1085: two nodes that both have global IPv6 try each other's IPv6 address first, before
    /// any IPv4 mapping, so a pair behind two carrier NATs goes direct with no traversal at all.
    #[test]
    fn both_sides_with_global_ipv6_try_it_first() {
        let viewer = dual("198.51.100.22:30254", Some("[2001:db8:22::5]:10254"));
        let peer = dual("198.51.100.21:30254", Some("[2001:db8:21::7]:10254"));
        assert_eq!(
            order(&viewer, &peer),
            [at("[2001:db8:21::7]:10254"), at("198.51.100.21:30254")]
        );
    }

    /// #1085: a viewer without IPv6 never gets the peer's IPv6 address, so it loses no step on
    /// an address it cannot send to; a peer without one changes nothing for a viewer that has one.
    #[test]
    fn global_ipv6_goes_only_to_viewers_that_have_it() {
        let peer = dual("198.51.100.21:30254", Some("[2001:db8:21::7]:10254"));
        let v4_only = dual("198.51.100.22:30254", None);
        assert_eq!(order(&v4_only, &peer), [at("198.51.100.21:30254")]);
        let viewer = dual("198.51.100.22:30254", Some("[2001:db8:22::5]:10254"));
        let v4_peer = dual("198.51.100.21:30254", None);
        assert_eq!(order(&viewer, &v4_peer), [at("198.51.100.21:30254")]);
    }

    /// #1085: a shared site's LAN address still comes first; the global address comes next.
    #[test]
    fn lan_comes_before_global_ipv6() {
        let peer = NodeCandidates {
            global: Some(at("[2001:db8:21::7]:10254")),
            ..node(
                "198.51.100.21:10254",
                Some("198.51.100.21:10255"),
                &["10.9.0.3:10254"],
            )
        };
        let neighbour = NodeCandidates {
            global: Some(at("[2001:db8:21::8]:10254")),
            ..node("198.51.100.21:10254", Some("198.51.100.21:10254"), &[])
        };
        assert_eq!(
            order(&neighbour, &peer),
            [
                at("10.9.0.3:10254"),
                at("[2001:db8:21::7]:10254"),
                at("198.51.100.21:10255"),
                at("198.51.100.21:10254"),
            ]
        );
    }

    /// #1085: the relay-reflexive address sits after the server-reflexive one and before the
    /// guess; when both observers saw the same mapping it appears once.
    #[test]
    fn relay_reflexive_comes_after_server_reflexive_and_once() {
        let viewer = node("198.51.100.22:10254", None, &[]);
        let mut peer = node("198.51.100.21:10254", Some("198.51.100.21:30254"), &[]);
        peer.relay_reflexive = Some(at("198.51.100.21:30999"));
        assert_eq!(
            order(&viewer, &peer),
            [
                at("198.51.100.21:30254"),
                at("198.51.100.21:30999"),
                at("198.51.100.21:10254"),
            ]
        );
        peer.relay_reflexive = peer.reflexive;
        assert_eq!(
            order(&viewer, &peer),
            [at("198.51.100.21:30254"), at("198.51.100.21:10254")]
        );
        let unobserved = NodeCandidates {
            relay_reflexive: Some(at("198.51.100.21:30999")),
            ..node("198.51.100.21:10254", None, &[])
        };
        assert_eq!(
            order(&viewer, &unobserved),
            [at("198.51.100.21:30999"), at("198.51.100.21:10254")],
            "a relay observation helps a node the server has not observed yet"
        );
    }

    /// #1085: only global unicast IPv6 counts; ULA, link-local, mapped IPv4, 6to4 and Teredo do
    /// not, and only the first good one is kept.
    #[test]
    fn only_one_global_unicast_ipv6_address_is_published() {
        let reported = [
            at("203.0.113.4:10254"),
            at("[::ffff:203.0.113.4]:10254"),
            at("[fd00::2]:10254"),
            at("[fe80::2]:10254"),
            at("[2002:cb00:7104::1]:10254"),
            at("[2001:0:4136:e378::1]:10254"),
            at("[ff02::1]:10254"),
            at("[2001:db8:21::7]:0"),
            at("[2001:db8:21::7]:10254"),
            at("[2a01:db8::9]:10254"),
        ];
        assert_eq!(valid_global(&reported), Some(at("[2001:db8:21::7]:10254")));
        assert_eq!(valid_global(&reported[..8]), None);
        assert!(is_global_ipv6("2400:cb00::1".parse().unwrap()));
        assert!(!is_global_ipv6("4000::1".parse().unwrap()));
        assert!(!is_global_ipv6("1fff::1".parse().unwrap()));
    }

    /// #1085: the special-purpose blocks inside `2000::/3` that route to no host are refused,
    /// with their neighbours on both sides still global. `documentation` false is the release
    /// answer; test builds accept `2001:db8::/32` only, for the NAT matrix and these tests.
    #[test]
    fn special_purpose_ipv6_blocks_are_not_global() {
        let release = |text: &str| global_ipv6(text.parse().unwrap(), false);
        for refused in [
            "2001::1",
            "2001:0:ffff::1",
            "2001:2::1",
            "2001:2:0:ffff::1",
            "2001:10::1",
            "2001:1f:ffff::1",
            "2001:20::1",
            "2001:2f:ffff::1",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "2002:cb00:7104::1",
        ] {
            assert!(!release(refused), "{refused}");
        }
        for global in [
            "2001:1::1",
            "2001:2:1::1",
            "2001:3::1",
            "2001:f:ffff::1",
            "2001:30::1",
            "2001:db7:ffff::1",
            "2001:db9::1",
            "3ffe:ffff::1",
            "3fff:1000::1",
            "2003::1",
            "2400:cb00::1",
        ] {
            assert!(release(global), "{global}");
        }
        assert!(global_ipv6("2001:db8::1".parse().unwrap(), true));
        assert!(!global_ipv6("3fff::1".parse().unwrap(), true));
        assert!(
            is_global_ipv6("2001:db8::1".parse().unwrap()),
            "the test seam"
        );
    }

    /// #1085: a global IPv6 candidate is published only while the server saw the node from the
    /// same `/64`, on its control connection or its mesh packets; a node known over IPv4 only,
    /// or from another prefix, publishes none, so it cannot aim its peers at a third party.
    #[test]
    fn global_ipv6_is_published_only_from_a_prefix_the_server_saw() {
        let global = Some(at("[2001:db8:21:7::9]:10254"));
        let check = |guess: Option<&str>, reflexive: Option<&str>| {
            vouched_global(global, guess.map(at), reflexive.map(at))
        };
        assert_eq!(check(Some("[2001:db8:21:7::2]:51000"), None), global);
        assert_eq!(
            check(
                Some("198.51.100.21:10254"),
                Some("[2001:db8:21:7:ffff::1]:3000")
            ),
            global
        );
        assert_eq!(check(Some("198.51.100.21:10254"), None), None, "IPv4 only");
        assert_eq!(
            check(Some("[2001:db8:21:8::9]:10254"), None),
            None,
            "another /64"
        );
        assert_eq!(
            check(Some("[2001:db8:22:7::9]:10254"), None),
            None,
            "another site"
        );
        assert_eq!(check(Some("[::ffff:198.51.100.21]:10254"), None), None);
        assert_eq!(check(None, None), None);
        assert_eq!(
            vouched_global(None, Some(at("[2001:db8:21:7::2]:51000")), None),
            None
        );
    }

    /// #1085: only a sendable, public IPv4 relay-reflexive address is worth storing; private,
    /// IPv6 and port-zero answers are dropped before they reach the store.
    #[test]
    fn a_relay_reflexive_report_must_be_public_ipv4() {
        let check = |reported: &str| valid_relay_reflexive(Some(at(reported)));
        assert_eq!(
            check("198.51.100.21:41000"),
            Some(at("198.51.100.21:41000"))
        );
        assert_eq!(
            check("[::ffff:198.51.100.21]:41000"),
            Some(at("198.51.100.21:41000"))
        );
        assert_eq!(check("198.51.100.21:0"), None);
        assert_eq!(check("10.0.0.5:41000"), None, "private is never public");
        assert_eq!(check("127.0.0.1:41000"), None);
        assert_eq!(check("[2001:db8::5]:41000"), None);
        assert_eq!(valid_relay_reflexive(None), None);
    }

    /// #1085: a relay-reflexive address is published only when its IP is one the server saw for
    /// the node, so a member cannot aim its peers at a third party.
    #[test]
    fn relay_reflexive_must_match_an_ip_the_server_saw() {
        let guess = Some(at("198.51.100.21:10254"));
        let reflexive = Some(at("198.51.100.23:30254"));
        let check = |reported: &str| vouched_relay_reflexive(Some(at(reported)), guess, reflexive);
        assert_eq!(
            check("198.51.100.21:41000"),
            Some(at("198.51.100.21:41000"))
        );
        assert_eq!(
            check("198.51.100.23:41000"),
            Some(at("198.51.100.23:41000"))
        );
        assert_eq!(check("203.0.113.9:41000"), None, "a third party");
        assert_eq!(
            vouched_relay_reflexive(
                Some(at("198.51.100.21:41000")),
                Some(at("[::ffff:198.51.100.21]:10254")),
                None
            ),
            Some(at("198.51.100.21:41000")),
            "a control source seen on a dual-stack socket"
        );
        assert_eq!(vouched_relay_reflexive(None, guess, reflexive), None);
        assert_eq!(
            vouched_relay_reflexive(Some(at("198.51.100.21:41000")), None, None),
            None,
            "nothing vouches before the server has seen the node"
        );
    }

    /// A `/proc/net/if_inet6` table from a host with privacy extensions on `wlan0`: a temporary
    /// address (flags `01`), a deprecated one (`20`), a tentative one (`40`), a stable one (`00`),
    /// a unique local and a link-local one, plus a container bridge with two global addresses, one
    /// of them lower than every `wlan0` address.
    const IF_INET6: &str = "\
20010db8002100000000000000000099 03 40 00 01    wlan0
20010db80021000000000000000000aa 03 40 00 20    wlan0
20010db80021000000000000000000bb 03 40 00 40    wlan0
20010db8002100000000000000000007 03 40 00 00    wlan0
20010db8002100000000000000000009 03 40 00 80    wlan0
fd000000000000000000000000000002 03 40 00 00    wlan0
fe800000000000000000000000000001 03 40 20 80    wlan0
20010db8009900000000000000000001 04 40 00 80  docker0
20010db8000100000000000000000001 04 40 00 80  docker0
00000000000000000000000000000001 01 80 10 80       lo
garbage
";

    /// #1085: the stable address on the default route's interface is published, never a
    /// temporary, deprecated or tentative one, nor one from another interface.
    #[test]
    fn the_stable_global_address_of_the_default_interface_is_chosen() {
        let ip = |text: &str| text.parse::<std::net::Ipv6Addr>().unwrap();
        assert_eq!(
            stable_global(IF_INET6, ip("2001:db8:21::99")),
            Some(ip("2001:db8:21::7")),
            "a temporary source is swapped for the lowest stable address"
        );
        assert_eq!(
            stable_global(IF_INET6, ip("2001:db8:21::9")),
            Some(ip("2001:db8:21::9")),
            "a stable source is kept"
        );
        assert_eq!(
            stable_global(IF_INET6, ip("2001:db8:99::1")),
            Some(ip("2001:db8:99::1")),
            "the bridge is its own interface"
        );
        assert_eq!(stable_global(IF_INET6, ip("2001:db8:77::1")), None);
        let only_unstable = "\
20010db8002100000000000000000099 03 40 00 01    wlan0
20010db80021000000000000000000aa 03 40 00 20    wlan0
20010db80021000000000000000000bb 03 40 00 40    wlan0
20010db80021000000000000000000cc 03 40 00 08    wlan0
fd000000000000000000000000000002 03 40 00 00    wlan0
";
        assert_eq!(
            stable_global(only_unstable, ip("2001:db8:21::99")),
            None,
            "no stable global address means no candidate"
        );
    }

    /// Behind a port-translating NAT the reflexive address comes before the stale guess.
    #[test]
    fn reflexive_comes_before_the_guess() {
        let viewer = node("198.51.100.22:10254", Some("198.51.100.22:30254"), &[]);
        let peer = node(
            "198.51.100.21:10254",
            Some("198.51.100.21:30254"),
            &["10.1.0.2:10254"],
        );
        assert_eq!(
            order(&viewer, &peer),
            [at("198.51.100.21:30254"), at("198.51.100.21:10254")]
        );
    }

    /// A peer behind the same public address gets the LAN address first; others never see it.
    #[test]
    fn lan_addresses_go_only_to_peers_behind_the_same_public_address() {
        let peer = node(
            "198.51.100.21:10254",
            Some("198.51.100.21:10255"),
            &["10.9.0.3:10254"],
        );
        let neighbour = node("198.51.100.21:10254", Some("198.51.100.21:10254"), &[]);
        assert_eq!(
            order(&neighbour, &peer),
            [
                at("10.9.0.3:10254"),
                at("198.51.100.21:10255"),
                at("198.51.100.21:10254")
            ]
        );
        let stranger = node("203.0.113.9:10254", None, &[]);
        assert!(
            !order(&stranger, &peer).contains(&at("10.9.0.3:10254")),
            "a private address must not leave its site"
        );
    }

    /// J602 F3's P3 (#515): nodes that reach the server over IPv6 from one LAN show different
    /// host addresses in one /64, and that is one site; another /64 is not. Two nodes behind one
    /// proxy that share their reflexive IP too are one site.
    #[test]
    fn ipv6_control_connections_match_on_their_prefix() {
        let peer = node("[2001:db8:1:2::b]:10254", None, &["192.168.1.7:10254"]);
        let neighbour = node("[2001:db8:1:2::a]:10254", None, &[]);
        assert_eq!(order(&neighbour, &peer)[0], at("192.168.1.7:10254"));
        let elsewhere = node("[2001:db8:1:3::a]:10254", None, &[]);
        assert!(!order(&elsewhere, &peer).contains(&at("192.168.1.7:10254")));
        let mixed = node("198.51.100.21:10254", None, &[]);
        assert!(!order(&mixed, &peer).contains(&at("192.168.1.7:10254")));

        let proxied = |reflexive, lan: &[&str]| node("172.17.0.1:10254", Some(reflexive), lan);
        let peer = proxied("198.51.100.21:30254", &["10.9.0.3:10254"]);
        let same_lan = proxied("198.51.100.21:41000", &[]);
        assert_eq!(order(&same_lan, &peer)[0], at("10.9.0.3:10254"));
    }

    /// Before any observation the list is the guess alone, exactly the pre-#515 address.
    #[test]
    fn an_unobserved_peer_keeps_the_older_address() {
        let viewer = node("198.51.100.22:10254", None, &[]);
        let peer = node("198.51.100.21:10254", None, &[]);
        assert_eq!(order(&viewer, &peer), [at("198.51.100.21:10254")]);
        assert_eq!(peer.primary(), Some(at("198.51.100.21:10254")));
    }

    /// Reported LAN addresses must be private, sendable and few.
    #[test]
    fn only_private_sendable_addresses_count_as_lan() {
        let reported = [
            at("10.1.0.2:10254"),
            at("198.51.100.4:10254"),
            at("127.0.0.1:10254"),
            at("169.254.1.1:10254"),
            at("100.64.11.2:10254"),
            at("[fd00::2]:10254"),
            at("10.1.0.2:10254"),
        ];
        assert_eq!(
            valid_lan(&reported),
            [at("10.1.0.2:10254"), at("[fd00::2]:10254")]
        );
        assert_eq!(
            valid_lan(&[at("100.64.11.2:10254")]),
            [at("100.64.11.2:10254")],
            "carrier-grade NAT space counts as LAN"
        );
        assert!(is_lan("172.16.0.1".parse().unwrap()));
        assert!(is_lan("fd12::1".parse().unwrap()));
        assert!(!is_lan("100.128.0.1".parse().unwrap()));
        assert!(!is_lan("2001:db8::1".parse().unwrap()));
    }

    /// J699 P2-1 (#515): every scope that must stay inside its network counts as private, mapped
    /// IPv4 included, and public addresses do not.
    #[test]
    fn private_scope_covers_lan_cgnat_link_local_and_ula() {
        for private in [
            "10.0.0.1",
            "192.168.1.2",
            "172.31.0.9",
            "100.100.7.9",
            "169.254.3.4",
            "127.0.0.1",
            "0.0.0.0",
            "fd12::1",
            "fe80::1",
            "::1",
            "::ffff:192.168.1.2",
        ] {
            assert!(is_private_scope(private.parse().unwrap()), "{private}");
        }
        for public in [
            "203.0.113.4",
            "100.128.0.1",
            "2001:db8::1",
            "::ffff:203.0.113.4",
        ] {
            assert!(!is_private_scope(public.parse().unwrap()), "{public}");
        }
    }

    /// J585 F9b (#515): [`MAX_LAN`] promises one LAN address per address family, so a second
    /// IPv4 address must not displace the node's IPv6 one.
    #[test]
    fn lan_addresses_are_one_per_address_family() {
        let reported = [
            at("10.1.0.2:10254"),
            at("192.168.1.2:10254"),
            at("[fd00::2]:10254"),
            at("[fd00::3]:10254"),
        ];
        assert_eq!(
            valid_lan(&reported),
            [at("10.1.0.2:10254"), at("[fd00::2]:10254")]
        );
    }

    /// The walk moves every step, wraps, and settles on the first candidate after its rounds.
    #[test]
    fn a_silent_peer_is_walked_round_then_left_on_the_first_candidate() {
        let start = Instant::now();
        let list = vec![at("10.9.0.3:10254"), at("198.51.100.21:10255")];
        let quiet = |at: SocketAddr| Seen {
            received: 7,
            handshake: 0,
            endpoint: Some(at),
        };
        let mut walk = Rotation::new(list.clone(), start, quiet(list[0])).unwrap();
        assert_eq!(
            walk.tick(start + Duration::from_secs(4), quiet(list[0])),
            None
        );
        let mut installed = Vec::new();
        let mut current = list[0];
        let mut now = start;
        for _ in 0..10 {
            now += STEP;
            if let Some(next) = walk.tick(now, quiet(current)) {
                installed.push(next);
                current = next;
            }
        }
        assert_eq!(
            installed,
            [list[1], list[0], list[1], list[0], list[1], list[0]]
        );
        assert!(walk.settled());
        assert_eq!(walk.due(), None);
    }

    /// Bytes, a handshake or a roamed address coming back each end the walk where it is.
    #[test]
    fn anything_coming_back_stops_the_walk() {
        let start = Instant::now();
        let list = vec![at("10.9.0.3:10254"), at("198.51.100.21:10255")];
        let first = Seen {
            endpoint: Some(list[0]),
            ..Seen::default()
        };
        let second = Seen {
            endpoint: Some(list[1]),
            ..Seen::default()
        };
        for back in [
            Seen {
                received: 92,
                ..second
            },
            Seen {
                handshake: 1_800_000_000,
                ..second
            },
            Seen {
                endpoint: Some(at("198.51.100.21:41000")),
                ..second
            },
        ] {
            let mut walk = Rotation::new(list.clone(), start, first).unwrap();
            assert_eq!(walk.tick(start + STEP, first), Some(list[1]));
            assert_eq!(walk.tick(start + STEP * 2, back), None, "{back:?}");
            assert!(walk.settled());
            assert_eq!(walk.tick(start + STEP * 9, back), None);
        }
    }

    /// J585 F4 (#515): `step_walks` drops a settled walk and `refresh_walks` starts a new one for
    /// every peer missing from `walks`, so each later snapshot apply walks every settled peer again.
    /// An idle established peer (a handshake, no data in the next 5 s; keepalives add no bytes)
    /// sitting on its working first candidate must not be moved to the next one: that sends its
    /// traffic to a dead address until the peer's next keepalive roams it back (up to 25 s).
    #[test]
    fn an_established_idle_peer_is_not_walked_off_its_working_address() {
        let start = Instant::now();
        let list = vec![at("198.51.100.21:30254"), at("198.51.100.21:10254")];
        let established = Seen {
            received: 4_096,
            handshake: 1_800_000_000,
            endpoint: Some(list[0]),
        };
        let walk = Rotation::new(list.clone(), start, established);
        let moved = walk.and_then(|mut walk| walk.tick(start + STEP, established));
        assert_eq!(
            moved, None,
            "an established session on the first candidate was walked to {moved:?}"
        );
    }

    /// A walk that found its peer starts again only once that peer goes silent; one that ran out
    /// of rounds does not, so an unreachable peer is not walked again and again.
    #[test]
    fn only_a_found_peer_that_goes_silent_is_walked_again() {
        let start = Instant::now();
        let list = vec![at("198.51.100.21:30254"), at("198.51.100.21:10254")];
        let live = Seen {
            received: 4_096,
            handshake: 1_800_000_000,
            endpoint: Some(list[0]),
        };
        let found = Rotation::new(list.clone(), start, live).unwrap();
        assert!(found.settled());
        assert!(!found.went_silent(live));
        assert!(found.went_silent(Seen {
            handshake: 0,
            ..live
        }));
        // The engine follows every address the walk installs, and nothing ever comes back.
        let quiet = |address| Seen {
            endpoint: Some(address),
            ..Seen::default()
        };
        let mut exhausted = Rotation::new(list.clone(), start, quiet(list[0])).unwrap();
        let (mut now, mut current) = (start, list[0]);
        while !exhausted.settled() {
            now += STEP;
            if let Some(next) = exhausted.tick(now, quiet(current)) {
                current = next;
            }
        }
        assert!(!exhausted.went_silent(quiet(current)));
    }

    /// A handshake older than [`SILENT`] reads as none; a fresh one reads as itself.
    #[test]
    fn a_stale_handshake_reads_as_none() {
        assert_eq!(live_handshake(0, 1_000), 0);
        assert_eq!(live_handshake(1_000, 1_179), 1_000);
        assert_eq!(live_handshake(1_000, 1_180), 0);
    }

    /// A session made before the peer got a new first address is no proof for that address:
    /// the caller passes no endpoint, and the walk runs.
    #[test]
    fn a_session_on_an_old_address_does_not_stop_a_new_walk() {
        let start = Instant::now();
        let list = vec![at("198.51.100.21:41000"), at("198.51.100.21:10254")];
        let old_session = Seen {
            received: 4_096,
            handshake: 1_800_000_000,
            endpoint: None,
        };
        let mut walk = Rotation::new(list.clone(), start, old_session).unwrap();
        assert!(!walk.settled());
        let on_first = Seen {
            endpoint: Some(list[0]),
            ..old_session
        };
        assert_eq!(walk.tick(start + STEP, on_first), Some(list[1]));
    }

    /// J585 F7 (#515): an address that could not be installed is tried again on the next step,
    /// instead of the old address being read as the peer having roamed.
    #[test]
    fn a_failed_install_is_tried_again() {
        let start = Instant::now();
        let list = vec![at("10.9.0.3:10254"), at("198.51.100.21:10255")];
        let on = |address| Seen {
            endpoint: Some(address),
            ..Seen::default()
        };
        let mut walk = Rotation::new(list.clone(), start, on(list[0])).unwrap();
        assert_eq!(walk.tick(start + STEP, on(list[0])), Some(list[1]));
        walk.install_failed();
        assert_eq!(walk.tick(start + STEP * 2, on(list[0])), Some(list[1]));
        assert!(!walk.settled());
    }

    /// A single candidate needs no walk.
    #[test]
    fn one_candidate_has_nothing_to_walk() {
        let seen = Seen::default();
        assert!(Rotation::new(vec![at("198.51.100.21:10255")], Instant::now(), seen).is_none());
    }

    /// J602 F2 (#515): a walk restarted because its peer went silent must walk.
    ///
    /// `refresh_walks` restarts a found walk once the peer has had no handshake for [`SILENT`].
    /// The peer is unchanged, so `apply` installed nothing, and the engine still sends where the
    /// first walk left it or where the peer last roamed it: here the second candidate, now dead.
    /// The restarted walk is handed exactly that reading (no live handshake, the engine on
    /// `list[1]`). Its first tick compares the engine's address with `list[0]`, reads the
    /// difference as "the peer roamed", and stops as found without moving. The node stays on the
    /// dead address, and every later apply repeats the same no-op restart.
    #[test]
    fn a_walk_restarted_for_a_silent_peer_moves_off_the_dead_address() {
        let start = Instant::now();
        let list = vec![at("10.9.0.3:10254"), at("198.51.100.21:30254")];
        // The silent path: no handshake within SILENT, the engine still on the second candidate.
        let silent = Seen {
            received: 4_096,
            handshake: 0,
            endpoint: Some(list[1]),
        };
        let mut walk = Rotation::new(list.clone(), start, silent).unwrap();
        assert!(!walk.settled(), "fixture: a silent peer starts a walk");
        let mut now = start;
        let mut moved = Vec::new();
        while !walk.settled() && moved.is_empty() {
            now += STEP;
            moved.extend(walk.tick(now, silent));
        }
        assert!(
            !moved.is_empty(),
            "the restarted walk stopped as found without trying any address (settled={})",
            walk.settled()
        );
    }

    /// J602 F3 (#515): one control-connection source is no proof of one site when the server
    /// sees every node from the same address.
    ///
    /// A server behind a TCP proxy (an L4 or SNI router, a container port proxy, a trusted proxy
    /// that sends no forwarding header) sees every control connection come from the proxy. Every
    /// node's guess then has the same IP, and `site_ip` puts the whole mesh on one site: each
    /// granted peer learns every other node's LAN addresses and walks them first. Before J587 the
    /// reflexive address decided, and two nodes on different sites have different ones. Using the
    /// control source alone closes the spoofing hole (J585 F3) but opens this one; requiring the
    /// reflexive IPs to agree as well, when both are known, closes both.
    #[test]
    fn nodes_seen_through_one_proxy_are_not_one_site() {
        for proxy in ["172.17.0.1", "203.0.113.9"] {
            let viewer = node(
                &format!("{proxy}:10254"),
                Some("198.51.100.22:41000"),
                &["192.168.1.5:10254"],
            );
            let peer = node(
                &format!("{proxy}:10254"),
                Some("198.51.100.21:30254"),
                &["10.9.0.3:10254"],
            );
            assert!(
                !order(&viewer, &peer).contains(&at("10.9.0.3:10254")),
                "a LAN address crossed sites through proxy {proxy}: {:?}",
                order(&viewer, &peer)
            );
        }
    }
}
