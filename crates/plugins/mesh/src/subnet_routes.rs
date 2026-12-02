//! Subnet routes on a node (D197 M3): what this node installs and forwards, and how it says so.
//!
//! Linux plays both parts below. A Mac is only ever a client: it shares the route states and the
//! snapshot-derived network list here, and plans its utun routes in
//! [`crate::macos_subnet_routes`]; the forwarding switch is Linux-only.
//!
//! A node plays up to two parts, both derived from the snapshot it last applied:
//! - **Client.** For every approved network behind a router peer that this node may reach
//!   (`PeerNetworks::through`), it installs a route through the mesh link. The `GotaTun` device
//!   already has the network in that peer's allowed IPs, and the packet filter decides which flows
//!   may start. A network that overlaps a route this machine already has (it sits on that LAN, or
//!   reaches it another way) is *not* installed: taking it over would cut the machine off from its
//!   own network. `mesh routes` says so instead.
//! - **Router.** It serves only networks that this machine advertises itself ([`keep_advertised_served`]):
//!   any other served network in a snapshot is dropped before it takes effect (#724). For the
//!   networks it serves (`PeerNetworks::served`), it forwards only while the
//!   kernel guard holds the forward and masquerade rules ([`crate::firewall::Firewall::forwards_served`])
//!   and IPv4 forwarding is on. If forwarding was off, the node turns it on and records that it did
//!   (`mesh-ip-forward.json`), so it turns it off again when it stops serving, goes down, or finds
//!   the record after a crash. Forwarding that was already on (Docker, a router) is left alone.
//!
//! Nothing here fails a snapshot: a route or forwarding problem is reported in `mesh routes` and
//! the rest of the mesh keeps working. The packet filter refuses forwarded packets whenever
//! forwarding is not fully in place, so a half-configured router forwards nothing.
use crate::policy::networks::Network;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
#[cfg(target_os = "linux")]
use std::{io, path::Path};

/// Where the kernel keeps the IPv4 forwarding switch, per network namespace.
#[cfg(target_os = "linux")]
const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";

/// What happened to one network this node may reach through a router peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RouteState {
    /// The route through the mesh link is in place.
    Installed,
    /// Not installed: this machine already routes part of the network elsewhere. Holds the
    /// overlapping route, such as `192.168.1.0/24`.
    #[cfg(target_os = "linux")]
    Overlaps(Network),
    /// Installing failed; the error text is kept for the status.
    Failed(String),
    /// Not installed on purpose; the sentence says why (a Mac's LAN or another VPN overlaps it,
    /// it holds a peer's underlay address, ...; see [`crate::macos_subnet_routes::Skip`]).
    Skipped(String),
}

/// The status of one reachable network, for `mesh routes`: `pending` until a reconcile has
/// decided it.
#[must_use]
pub(crate) fn route_json(state: Option<&RouteState>) -> serde_json::Value {
    match state {
        Some(RouteState::Installed) => serde_json::json!({"state": "installed"}),
        #[cfg(target_os = "linux")]
        Some(RouteState::Overlaps(other)) => serde_json::json!({
            "state": "not installed",
            "reason": format!("this machine already routes {other}, which overlaps it"),
        }),
        Some(RouteState::Failed(error)) => {
            serde_json::json!({"state": "failed", "reason": error})
        }
        Some(RouteState::Skipped(reason)) => {
            serde_json::json!({"state": "not installed", "reason": reason})
        }
        None => serde_json::json!({"state": "pending"}),
    }
}

/// Whether this node forwards for the networks it serves (Linux: a Mac never forwards).
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Forwarding {
    /// This node serves no approved network.
    #[default]
    Idle,
    /// Forwarding and masquerading for the served networks. `turned_on` says whether this node
    /// switched IPv4 forwarding on itself (and will switch it off again).
    On {
        /// IPv4 forwarding was off and this node turned it on.
        turned_on: bool,
    },
    /// Serving is approved but cannot happen; the sentence says why.
    Unavailable(String),
}

/// The subnet-route part of a Linux node's runtime state, rebuilt by every reconcile.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub(crate) struct SubnetState {
    /// Whether this node forwards for its served networks.
    pub(crate) forwarding: Forwarding,
}

#[cfg(target_os = "linux")]
impl SubnetState {
    /// The forwarding status, for `mesh routes`.
    #[must_use]
    pub(crate) fn forwarding_json(&self) -> serde_json::Value {
        match &self.forwarding {
            Forwarding::Idle => serde_json::json!({"state": "idle"}),
            Forwarding::On { turned_on } => serde_json::json!({
                "state": "on",
                "ip_forward": if *turned_on { "turned on by infraternal" } else { "already on" },
            }),
            Forwarding::Unavailable(reason) => {
                serde_json::json!({"state": "unavailable", "reason": reason})
            }
        }
    }
}

/// Linux subnet client state. It is serialized with the peer route state on snapshots and roams.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default)]
pub(crate) struct ClientRoutes {
    /// The tunnel's preferred IPv4 source, set by the first reconcile.
    pub(crate) source: Option<Ipv4Addr>,
    /// Approved routes that passed the snapshot endpoint guard.
    pub(crate) wanted: Vec<Network>,
    /// Snapshot refusals kept visible while live endpoints change.
    pub(crate) refused: BTreeMap<Network, RouteState>,
    /// Networks already accepted on this link, which can retain the rest of their range on roam.
    pub(crate) admitted: BTreeSet<Network>,
    /// Exact endpoint addresses excluded in the last successful reconcile.
    pub(crate) exceptions: BTreeSet<IpAddr>,
    /// A matching endpoint changed, or a failed transaction still needs a retry.
    pub(crate) dirty: bool,
    /// Status of each snapshot network for `mesh routes`.
    pub(crate) states: BTreeMap<Network, RouteState>,
}

#[cfg(target_os = "linux")]
impl ClientRoutes {
    /// Guard initial installs as before. A previously installed network keeps its admission
    /// across snapshots so the coordinator publishing a learned endpoint cannot undo its bypass.
    pub(crate) fn configure(&mut self, config: &crate::dataplane::Config, endpoints: &[IpAddr]) {
        let wanted = reachable_networks(config);
        self.source = Some(config.addresses.ipv4);
        self.admitted
            .retain(|network| wanted.binary_search(network).is_ok());
        let (mut existing, new): (Vec<_>, Vec<_>) = wanted
            .into_iter()
            .partition(|network| self.admitted.contains(network));
        let (routable, refused) = split_by_underlay(&new, endpoints);
        existing.extend(routable);
        self.wanted = existing;
        self.refused = refused;
    }
}

/// Whether IPv4 forwarding is on in this network namespace.
/// # Errors
/// Reports an unreadable or malformed sysctl.
#[cfg(target_os = "linux")]
pub(crate) fn ip_forward() -> io::Result<bool> {
    read_switch(Path::new(IP_FORWARD))
}

/// Turn IPv4 forwarding on or off in this network namespace.
/// # Errors
/// Reports a failed write, such as a read-only `/proc/sys` in a container.
#[cfg(target_os = "linux")]
pub(crate) fn set_ip_forward(on: bool) -> io::Result<()> {
    std::fs::write(IP_FORWARD, if on { "1\n" } else { "0\n" })
}

/// Read a `0`/`1` kernel switch.
#[cfg(target_os = "linux")]
fn read_switch(path: &Path) -> io::Result<bool> {
    match std::fs::read_to_string(path)?.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// The first underlay address in `endpoints` that lies inside `network`, if any.
///
/// The mesh's UDP socket is not bound to the mesh link, so routing such a network into the link
/// would send the tunnel's own packets to that peer back into the tunnel. Both the Mac plan
/// ([`crate::macos_subnet_routes::Skip::HoldsEndpoint`]) and the Linux install use this one test,
/// so the two systems leave out the same networks.
#[must_use]
pub(crate) fn holds_endpoint(
    network: Network,
    endpoints: &[std::net::IpAddr],
) -> Option<std::net::IpAddr> {
    endpoints
        .iter()
        .find(|address| network.contains(**address))
        .copied()
}

/// The reason, in words a person can act on, why a network holding `address` is left out;
/// `machine` is how this system calls itself (`this Mac`, `this machine`).
#[must_use]
pub(crate) fn holds_endpoint_sentence(address: std::net::IpAddr, machine: &str) -> String {
    format!(
        "it holds {address}, where {machine} reaches a mesh peer; routing it into the mesh \
         would send the tunnel's own packets back into it"
    )
}

/// The underlay addresses that would otherwise be sent through one of these subnet routes.
pub(crate) fn matching_endpoints(
    networks: &(impl Iterator<Item = Network> + Clone),
    endpoints: impl IntoIterator<Item = IpAddr>,
) -> BTreeSet<IpAddr> {
    endpoints
        .into_iter()
        .filter(|address| {
            (*networks)
                .clone()
                .any(|network| network.contains(*address))
        })
        .collect()
}

/// The CIDRs covering `network` minus the endpoint host addresses. Leaving an exact address
/// uncovered lets normal underlay routing pick its current path. Every installed route still
/// belongs to the tunnel interface and goes away with it.
///
/// The budget bounds route writes even if every peer roams into one network. An empty result
/// means the only address was excluded, or a safe cover would exceed `limit`.
fn excluding_endpoints(
    network: Network,
    endpoints: &BTreeSet<IpAddr>,
    limit: usize,
) -> Vec<Network> {
    let mut work = vec![network];
    let mut cover = Vec::new();
    while let Some(part) = work.pop() {
        let first = part.address();
        if !endpoints
            .range(first..)
            .next()
            .is_some_and(|ip| part.contains(*ip))
        {
            if cover.len() == limit {
                return Vec::new();
            }
            cover.push(part);
            continue;
        }
        let prefix = part.prefix() + 1;
        let second = match first {
            IpAddr::V4(first) if prefix <= 32 => {
                IpAddr::V4(Ipv4Addr::from(u32::from(first) | (1 << (32 - prefix))))
            }
            IpAddr::V6(first) if prefix <= 128 => {
                IpAddr::V6(Ipv6Addr::from(u128::from(first) | (1 << (128 - prefix))))
            }
            _ => continue,
        };
        work.extend(Network::new(second, prefix));
        work.extend(Network::new(first, prefix));
    }
    cover
}

/// The approved networks and the kernel prefixes to put on the tunnel for each one.
pub(crate) type RouteTargets = BTreeMap<Network, Vec<Network>>;

/// Keep the ordinary routes within the limit first, then spend the remaining route budget
/// on networks with an exception. A network with no safe cover is left out in its entirety.
pub(crate) fn route_targets(
    networks: &[Network],
    endpoints: &BTreeSet<IpAddr>,
    limit: usize,
) -> (RouteTargets, BTreeMap<Network, RouteState>) {
    let mut targets = BTreeMap::new();
    let mut skipped = BTreeMap::new();
    let mut available = limit.saturating_sub(networks.len());
    for &network in networks {
        let parts = excluding_endpoints(network, endpoints, available + 1);
        if parts.is_empty() {
            available += 1;
            skipped.insert(
                network,
                RouteState::Skipped("an underlay endpoint must stay outside the tunnel".to_owned()),
            );
        } else {
            available -= parts.len() - 1;
            targets.insert(network, parts);
        }
    }
    (targets, skipped)
}

/// Root mode allows at most this many extra kernel routes per reconcile. The user-mode Mac
/// helper has its own tighter bound on the number of routes in a request.
pub(crate) const EXTRA_ROUTE_LIMIT: usize = 256;

/// Addresses to check before admitting a new route: snapshot endpoints, possible walk
/// addresses, and endpoints the engine has already authenticated (`live`). Once a route is
/// admitted, it follows the active endpoint with exact exclusions.
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn underlay_addresses(
    config: &crate::dataplane::Config,
    live: impl IntoIterator<Item = std::net::SocketAddr>,
) -> Vec<std::net::IpAddr> {
    let mut addresses: Vec<std::net::IpAddr> = config
        .peers
        .values()
        .flat_map(|policy| {
            policy
                .peer
                .endpoint
                .iter()
                .chain(policy.peer.candidates.iter())
        })
        .map(|endpoint| endpoint.ip().to_canonical())
        .chain(
            live.into_iter()
                .map(|endpoint| endpoint.ip().to_canonical()),
        )
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Split `wanted` into the networks that may be routed and the ones left out because they hold
/// an underlay address (see [`holds_endpoint`]), with the reason text for `mesh routes`.
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn split_by_underlay(
    wanted: &[Network],
    endpoints: &[std::net::IpAddr],
) -> (
    Vec<Network>,
    std::collections::BTreeMap<Network, RouteState>,
) {
    let mut routable = Vec::new();
    let mut left_out = std::collections::BTreeMap::new();
    for network in wanted {
        match holds_endpoint(*network, endpoints) {
            Some(address) => {
                left_out.insert(
                    *network,
                    RouteState::Skipped(holds_endpoint_sentence(address, "this machine")),
                );
            }
            None => routable.push(*network),
        }
    }
    (routable, left_out)
}

/// Keep in `config` only the served networks that `store` records as advertised by this
/// machine (#724). Without a store, or when its list cannot be read, it serves none. The list
/// is read only when the snapshot asks this machine to serve something, so ordinary nodes pay
/// one pass over their peers. A snapshot from before this rule, or from before a withdrawal,
/// goes through here too, so a restart cannot bring such forwarding back.
#[cfg(target_os = "linux")]
pub(crate) fn keep_advertised_served(
    config: &mut crate::dataplane::Config,
    store: Option<&crate::node_state::Store>,
) {
    if config
        .peers
        .values()
        .all(|policy| policy.networks.served.is_empty())
    {
        return;
    }
    let advertised = match store.map(crate::node_state::Store::advertised_routes) {
        Some(Ok(advertised)) => advertised,
        Some(Err(error)) => {
            tracing::warn!("mesh advertised networks could not be read; serving none: {error}");
            BTreeSet::new()
        }
        None => BTreeSet::new(),
    };
    let dropped = keep_advertised(config, &advertised);
    if !dropped.is_empty() {
        tracing::warn!(
            networks = dropped.len(),
            "mesh snapshot asks this machine to route networks it does not advertise; ignored"
        );
    }
}

/// Whether `replay`, a repeat of the revision already `accepted`, differs from it only because
/// the advertised list changed since, so it now filters differently (#724). The node keeps the
/// accepted view: the coordinator answers a changed list with a new revision.
#[cfg(target_os = "linux")]
pub(crate) fn replays_filtered(
    accepted: Option<&crate::dataplane::Config>,
    replay: &crate::dataplane::Config,
) -> bool {
    accepted.is_some_and(|accepted| same_apart_from_served(accepted, replay))
}

/// Drop from `config` every served network that this machine does not advertise itself, and
/// return what was dropped (#724, D197 M3).
///
/// A machine routes into its own LAN only for networks a person typed on it
/// (`mesh routes advertise`). The coordinator approves from that list, so a served network
/// outside it is a coordinator fault, and forwarding for it would open a network nobody here
/// offered. The match is exact: neither a wider nor a narrower network stands in.
#[cfg(target_os = "linux")]
pub(crate) fn keep_advertised(
    config: &mut crate::dataplane::Config,
    advertised: &BTreeSet<Network>,
) -> BTreeSet<Network> {
    let mut dropped = BTreeSet::new();
    for policy in config.peers.values_mut() {
        policy.networks.served.retain(|served| {
            let kept = advertised.contains(&served.network);
            if !kept {
                dropped.insert(served.network);
            }
            kept
        });
    }
    dropped
}

/// Whether `next` is `old` with nothing changed but some served networks removed. The mesh
/// store lets one revision be saved again in this narrower form, which grants nothing new.
#[cfg(target_os = "linux")]
pub(crate) fn only_stops_serving(
    old: &crate::dataplane::Config,
    next: &crate::dataplane::Config,
) -> bool {
    same_apart_from_served(old, next)
        && next.peers.iter().all(|(node, policy)| {
            old.peers.get(node).is_some_and(|before| {
                policy
                    .networks
                    .served
                    .iter()
                    .all(|served| before.networks.served.contains(served))
            })
        })
}

/// Whether `left` and `right` differ at most in which networks this machine serves.
#[cfg(target_os = "linux")]
fn same_apart_from_served(
    left: &crate::dataplane::Config,
    right: &crate::dataplane::Config,
) -> bool {
    /// `config` with every served list emptied.
    fn unserved(config: &crate::dataplane::Config) -> crate::dataplane::Config {
        let mut config = config.clone();
        for policy in config.peers.values_mut() {
            policy.networks.served.clear();
        }
        config
    }
    unserved(left) == unserved(right)
}

/// The networks to route through router peers, and the networks to forward, from one snapshot.
///
/// Only IPv4 networks with a non-empty grant count, the same set the packet filter compiles.
#[must_use]
pub(crate) fn reachable_networks(config: &crate::dataplane::Config) -> Vec<Network> {
    let mut networks: Vec<Network> = config
        .peers
        .values()
        .flat_map(|policy| policy.networks.through.iter())
        .filter(|network| {
            network.network.is_ipv4()
                && network.outbound != crate::policy::rules::TrafficPolicy::None
        })
        .map(|network| network.network)
        .collect();
    networks.sort_unstable();
    networks.dedup();
    networks
}

#[cfg(test)]
mod endpoint_tests {
    //! Prefix covers must create an exact hole on either address family and bound kernel writes.
    use super::*;

    /// A /24 with two endpoints still routes all 254 other addresses exactly once.
    #[test]
    fn two_shared_subnet_endpoints_leave_two_exact_holes() -> Result<(), Box<dyn std::error::Error>>
    {
        let network: Network = "198.51.100.0/24".parse()?;
        let outside = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let first = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        let second = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 124));
        let endpoints = matching_endpoints(&[network].into_iter(), [first, first, second, outside]);
        assert_eq!(endpoints, BTreeSet::from([first, second]));
        let parts = excluding_endpoints(network, &endpoints, 64);
        for last in 0..=255 {
            let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, last));
            assert_eq!(
                parts.iter().filter(|part| part.contains(address)).count(),
                usize::from(!endpoints.contains(&address)),
                "{address}",
            );
        }
        assert_eq!(
            excluding_endpoints(network, &BTreeSet::from([outside]), 1),
            [network]
        );
        Ok(())
    }

    /// A /128 is an exact exclusion. If the route budget runs out, leave the unsafe parent out.
    #[test]
    fn exact_host_exclusions_and_bounded_fallback() -> Result<(), Box<dyn std::error::Error>> {
        let network: Network = "2001:db8::/126".parse()?;
        let endpoint: IpAddr = "2001:db8::2".parse()?;
        let endpoints = BTreeSet::from([endpoint]);
        let parts = excluding_endpoints(network, &endpoints, 2);
        assert_eq!(
            parts,
            [
                "2001:db8::/127".parse::<Network>()?,
                "2001:db8::3/128".parse::<Network>()?
            ]
        );
        let empty: [Network; 0] = [];
        assert_eq!(excluding_endpoints(network, &endpoints, 1), empty);
        let host = Network::new(endpoint, 128)?;
        assert_eq!(excluding_endpoints(host, &endpoints, 1), empty);
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    //! Status wording and the snapshot-derived network list.
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The route and forwarding status name what happened and why.
    #[test]
    fn route_and_forwarding_status_say_what_happened() {
        let network: Network = "192.168.1.0/24".parse().unwrap();
        let mut state = SubnetState::default();
        assert_eq!(route_json(None)["state"], "pending");
        let overlap = RouteState::Overlaps(network);
        assert!(
            route_json(Some(&overlap))["reason"]
                .as_str()
                .unwrap()
                .contains("already routes 192.168.1.0/24")
        );
        let skipped = RouteState::Skipped("this Mac already reaches it through en0".to_owned());
        assert_eq!(route_json(Some(&skipped))["state"], "not installed");
        assert_eq!(
            route_json(Some(&skipped))["reason"],
            "this Mac already reaches it through en0"
        );
        assert_eq!(state.forwarding_json()["state"], "idle");
        state.forwarding = Forwarding::On { turned_on: true };
        assert_eq!(
            state.forwarding_json()["ip_forward"],
            "turned on by infraternal"
        );
    }

    /// A snapshot whose one peer sits at `endpoint` with `candidates`.
    fn config_with_peer(endpoint: Option<&str>, candidates: &[&str]) -> crate::dataplane::Config {
        use crate::{
            dataplane::{Config, DefaultPolicy, Peer, PeerNetworks, PeerPolicy},
            policy::{
                model::{Addresses, NodeId, PublicKey},
                rules::TrafficPolicy,
            },
        };
        Config {
            authority_epoch: None,
            rotation_operation: None,
            local_key: Some(PublicKey([1; 32])),
            server: Some(NodeId(1)),
            node: NodeId(2),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            version: 1,
            addresses: Addresses {
                ipv4: "10.254.0.2".parse().unwrap(),
                ipv6: "fd01::2".parse().unwrap(),
            },
            default_policy: DefaultPolicy::Deny,
            exposure: None,
            peers: std::collections::BTreeMap::from([(
                NodeId(1),
                PeerPolicy {
                    peer: Peer {
                        key: PublicKey([3; 32]),
                        previous_key: None,
                        previous_active: false,
                        addresses: Addresses {
                            ipv4: "10.254.0.1".parse().unwrap(),
                            ipv6: "fd01::1".parse().unwrap(),
                        },
                        endpoint: endpoint.map(|text| text.parse().unwrap()),
                        candidates: candidates
                            .iter()
                            .map(|text| text.parse().unwrap())
                            .collect(),
                        ipv4_only: false,
                        side_port: false,
                    },
                    inbound: TrafficPolicy::All,
                    outbound: TrafficPolicy::All,
                    access_ssh: None,
                    networks: PeerNetworks::default(),
                },
            )]),
            #[cfg(feature = "mesh-dns")]
            peer_names: std::collections::BTreeMap::new(),
        }
    }

    /// A Mac never forwards, so it never serves a subnet route (#724). Forwarding is a switch on the
    /// packet filter that is off unless a Linux node turns it on, and the filter forwards nothing
    /// while it is off (`a_router_forwards_only_granted_flows_and_only_while_forwarding_is_on`). This
    /// pins the other half: no macOS module, and nothing but the Linux node, turns it on.
    #[test]
    fn only_the_linux_node_turns_forwarding_on() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut callers = Vec::new();
        let mut folders = vec![source.clone()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs")
                    && std::fs::read_to_string(&path)
                        .unwrap()
                        .contains(concat!(".set_forwarding", "(true)"))
                {
                    callers.push(path.strip_prefix(&source).unwrap().display().to_string());
                }
            }
        }
        callers.sort();
        // The macOS modules and the Mac node tests are named `macos_*`.
        assert_eq!(callers, ["node.rs"], "{callers:?}");
    }

    /// `config_with_peer`, asking this machine to serve `networks` for its one peer.
    #[cfg(target_os = "linux")]
    fn config_serving(networks: &[&str]) -> crate::dataplane::Config {
        let mut config = config_with_peer(None, &[]);
        for policy in config.peers.values_mut() {
            policy.networks.served = networks
                .iter()
                .map(|network| crate::dataplane::ServedNetwork {
                    network: network.parse().unwrap(),
                    inbound: crate::policy::rules::TrafficPolicy::All,
                    keep_source: false,
                })
                .collect();
        }
        config
    }

    /// A router serves only what it advertises: another network, a wider one and a narrower
    /// one are all dropped (#724).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_served_network_outside_the_advertised_list_is_dropped() {
        let advertised: BTreeSet<Network> = ["192.168.1.0/24".parse().unwrap()].into();
        let mut config = config_serving(&[
            "192.168.1.0/24",
            "192.168.1.0/25",
            "192.168.0.0/16",
            "10.9.0.0/24",
        ]);
        let before = config.clone();
        let dropped = keep_advertised(&mut config, &advertised);
        assert_eq!(config, config_serving(&["192.168.1.0/24"]));
        assert_eq!(dropped.len(), 3);
        assert!(only_stops_serving(&before, &config));
        assert!(
            !only_stops_serving(&config, &before),
            "adding is not narrowing"
        );
        assert!(same_apart_from_served(&before, &config));

        let mut nothing = before.clone();
        keep_advertised(&mut nothing, &BTreeSet::new());
        assert_eq!(nothing, config_serving(&[]));

        // Any other difference is not a narrowing.
        let mut changed = config.clone();
        changed.version += 1;
        assert!(!only_stops_serving(&before, &changed));
        assert!(!same_apart_from_served(&before, &changed));
    }

    /// A network holding a peer's endpoint, a walk candidate or a learned endpoint is left out
    /// with the shared reason; the rest stays routable (J1195: a Linux route to it would loop the
    /// tunnel into itself).
    #[test]
    fn a_network_holding_an_underlay_address_is_left_out() {
        let config = config_with_peer(Some("192.168.1.9:51820"), &["10.20.0.5:51820"]);
        let learned: std::net::SocketAddr = "172.16.4.2:40000".parse().unwrap();
        let endpoints = underlay_addresses(&config, [learned]);
        assert_eq!(endpoints.len(), 3);
        let wanted: Vec<Network> = [
            "192.168.1.0/24",
            "10.20.0.0/16",
            "172.16.0.0/12",
            "10.99.0.0/24",
        ]
        .iter()
        .map(|text| text.parse().unwrap())
        .collect();
        let (routable, left_out) = split_by_underlay(&wanted, &endpoints);
        assert_eq!(routable, vec!["10.99.0.0/24".parse::<Network>().unwrap()]);
        assert_eq!(left_out.len(), 3);
        let state = left_out[&"192.168.1.0/24".parse::<Network>().unwrap()].clone();
        assert_eq!(
            route_json(Some(&state))["reason"],
            "it holds 192.168.1.9, where this machine reaches a mesh peer; routing it into the \
             mesh would send the tunnel's own packets back into it"
        );
        // The Mac says the same thing in its own words.
        assert_eq!(
            holds_endpoint_sentence("192.168.1.9".parse().unwrap(), "this Mac"),
            crate::macos_subnet_routes::Skip::HoldsEndpoint("192.168.1.9".parse().unwrap())
                .sentence()
        );
    }
}
