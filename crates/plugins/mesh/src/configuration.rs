//! Compiles coordinator identity, directional Access grants and discovered endpoints into node configurations [164–166,216].
use crate::{
    dataplane::{
        Config, DefaultPolicy, ExposureIdentity, Peer, PeerNetworks, PeerPolicy, ReachableNetwork,
        ServedNetwork,
    },
    policy::{
        coordinator::Coordinator,
        model::{MeshError, NodeId},
        rules::TrafficPolicy,
    },
};
use std::{collections::BTreeMap, net::SocketAddr};

/// Cross-owner access is an instance-wide product default. The visible
/// starter can only add reach between machines owned by the same person.
const OTHER_MACHINES: DefaultPolicy = DefaultPolicy::Deny;

/// Durable ownership labels, keyed by the authenticated mesh machine.
pub(crate) type MeshOwners = BTreeMap<NodeId, String>;

/// Whether both endpoints are enrolled to the same live person.
pub(crate) fn same_owner(owners: &MeshOwners, from: NodeId, to: NodeId) -> bool {
    owners
        .get(&from)
        .is_some_and(|owner| owners.get(&to) == Some(owner))
}

/// The starter decision applied before adding explicit rule access for a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AccessPolicy {
    pub(crate) default: DefaultPolicy,
}

impl AccessPolicy {
    /// Start from the stored mesh-wide starter decision.
    pub(crate) const fn new(default: DefaultPolicy) -> Self {
        Self { default }
    }

    /// The caller supplies ownership for machine pairs. Routes match only
    /// explicit rules and the default for destinations outside the starter.
    pub(crate) fn for_pair(
        self,
        owners: Option<&MeshOwners>,
        from: NodeId,
        to: Option<NodeId>,
    ) -> Self {
        if to.is_some_and(|to| owners.is_none_or(|owners| same_owner(owners, from, to))) {
            self
        } else {
            Self::new(OTHER_MACHINES)
        }
    }

    /// Explicit grants only add to the applicable starter policy.
    pub(crate) fn reach(self, explicit: Option<&TrafficPolicy>) -> TrafficPolicy {
        if self.default == DefaultPolicy::Allow {
            TrafficPolicy::All
        } else {
            explicit.cloned().unwrap_or_default()
        }
    }
}

/// Compile one node's Access view into the same directional peer policy `WireGuard` installs.
///
/// The server runtime supplies the public-host-derived default suffix. The persisted mesh suffix
/// is used when explicitly selected; legacy non-`internal` values remain overrides. The ordinary
/// mesh snapshot always carries this value for proxy naming; resolver fields stay feature-gated.
/// # Errors
/// Returns unknown membership or invalid persisted address allocation.
pub fn compile_with_dns_suffix(
    coordinator: &Coordinator,
    node: NodeId,
    default: DefaultPolicy,
    endpoints: &BTreeMap<NodeId, SocketAddr>,
    default_dns_suffix: &str,
    control_plane: &TrafficPolicy,
) -> Result<Config, MeshError> {
    compile_for_policy(
        coordinator,
        node,
        AccessPolicy::new(default),
        None,
        endpoints,
        default_dns_suffix,
        control_plane,
    )
}

/// [`compile`] for a server whose infraternal control plane listens on
/// `control_plane`: on the server's own node every peer is admitted to those
/// ports, and to everything else only as Access allows (D352, #221).
/// # Errors
/// Returns unknown membership or invalid persisted address allocation.
pub fn compile_with_control_plane(
    coordinator: &Coordinator,
    node: NodeId,
    default: DefaultPolicy,
    endpoints: &BTreeMap<NodeId, SocketAddr>,
    control_plane: &TrafficPolicy,
) -> Result<Config, MeshError> {
    compile_for_policy(
        coordinator,
        node,
        AccessPolicy::new(default),
        None,
        endpoints,
        "internal",
        control_plane,
    )
}

/// Compile one node at a time: open defaults need n(n−1) peer entries deployment-wide,
/// avoiding an additional deployment-wide matrix inside this compiler.
/// # Errors
/// Returns unknown membership or invalid persisted address allocation.
pub fn compile(
    coordinator: &Coordinator,
    node: NodeId,
    default: DefaultPolicy,
    endpoints: &BTreeMap<NodeId, SocketAddr>,
) -> Result<Config, MeshError> {
    compile_for_policy(
        coordinator,
        node,
        AccessPolicy::new(default),
        None,
        endpoints,
        "internal",
        &TrafficPolicy::None,
    )
}

/// The target's admitted traffic also includes its independent control-plane ports.
#[cfg(feature = "server")]
pub(crate) fn effective_reach(
    explicit: Option<&TrafficPolicy>,
    access_policy: AccessPolicy,
    control_plane: &TrafficPolicy,
) -> TrafficPolicy {
    let mut effective = access_policy.reach(explicit);
    effective.union(control_plane);
    effective
}

/// The server's node's inbound from `other`, and mesh SSH's answer for it.
///
/// Every member reaches the server's infraternal control plane (D164, D215):
/// exactly the `control_plane` ports the server listens on. SSH and every
/// other service on the server's host follow Access like on any node (D352,
/// J236 P2-1, #221): the explicit arrows toward the server decide, or the
/// open or closed policy selected for the mesh. The kernel enforces the union,
/// so this holds whether or not mesh SSH is serving there.
fn server_inbound(
    coordinator: &Coordinator,
    server: NodeId,
    other: NodeId,
    access_policy: AccessPolicy,
    control_plane: &TrafficPolicy,
) -> (TrafficPolicy, Option<bool>) {
    let ssh = crate::policy::rules::Port {
        protocol: crate::policy::rules::Protocol::Tcp,
        number: 22,
    };
    let access = access_policy.reach(Some(&coordinator.granted(other, server)));
    let access_ssh = access.allows(ssh);
    let mut inbound = access;
    inbound.union(control_plane);
    (inbound, Some(access_ssh))
}

/// Compile one node's view of the mesh: its own addresses and key, then every other member as a peer with directional policy.
pub(crate) fn compile_for_policy(
    coordinator: &Coordinator,
    node: NodeId,
    access_policy: AccessPolicy,
    owners: Option<&MeshOwners>,
    endpoints: &BTreeMap<NodeId, SocketAddr>,
    default_dns_suffix: &str,
    control_plane: &TrafficPolicy,
) -> Result<Config, MeshError> {
    let checkpoint = coordinator.checkpoint();
    let local = checkpoint
        .allocation
        .get(node)
        .ok_or(MeshError::UnknownNode)?;
    let view = coordinator.view(node).ok_or(MeshError::UnknownNode)?;
    let local_member = checkpoint
        .members
        .iter()
        .find(|member| member.node.id == node)
        .ok_or(MeshError::UnknownNode)?;
    #[cfg(feature = "mesh-dns")]
    let name = Some(local_member.node.host.clone());
    #[cfg(feature = "mesh-dns")]
    let dns_suffix = selected_dns_suffix(
        &checkpoint.settings.dns_suffix,
        checkpoint.settings.dns_suffix_is_explicit,
        default_dns_suffix,
    );
    #[cfg(feature = "mesh-dns")]
    let exposure_dns_suffix = dns_suffix.clone();
    #[cfg(not(feature = "mesh-dns"))]
    let exposure_dns_suffix = default_dns_suffix.to_owned();
    let mut peers = BTreeMap::new();
    #[cfg(feature = "mesh-dns")]
    let mut peer_names = BTreeMap::new();
    let machine_name = local_member.node.host.clone();
    for member in &checkpoint.members {
        let other = member.node.id;
        if other == node {
            continue;
        }
        let granted = view.peers.get(&other);
        let outbound_policy = access_policy.for_pair(owners, node, Some(other));
        let inbound_policy = access_policy.for_pair(owners, other, Some(node));
        let outbound = if other == checkpoint.server {
            TrafficPolicy::All
        } else {
            outbound_policy.reach(granted.map(|peer| &peer.outbound))
        };
        let (inbound, access_ssh) = if node == checkpoint.server {
            server_inbound(coordinator, node, other, inbound_policy, control_plane)
        } else {
            (
                inbound_policy.reach(granted.map(|peer| &peer.inbound)),
                None,
            )
        };
        #[cfg(feature = "mesh-dns")]
        if outbound != TrafficPolicy::None {
            // The same directional policy installed for this receiver decides whether it learns a name.
            peer_names.insert(other, member.node.host.clone());
        }
        // A private-scope address (the guess of a node that reaches the server over its LAN, a
        // CGNAT or VPN range, link-local or ULA) only goes to a peer with network access in some
        // direction (J699 P2-1, D164), the rule LAN candidates follow. Without access the peer
        // could never use it, and it would learn where the node sits. A grant recompiles this
        // snapshot, so the address arrives with the access. A public address stays, so a later
        // grant still finds the peer without a fresh walk.
        let networks = peer_networks(
            coordinator,
            node,
            other,
            access_policy.for_pair(owners, node, None),
        );
        let endpoint = endpoints.get(&other).copied().filter(|address| {
            !crate::candidates::is_private_scope(address.ip())
                || has_access(&inbound)
                || has_access(&outbound)
                || !networks.is_empty()
        });
        // Retain keys even for denied pairs: a rule change needs only policy, not a fresh tunnel setup.
        peers.insert(
            other,
            PeerPolicy {
                peer: Peer {
                    key: member.keys.current,
                    previous_key: member.keys.previous,
                    previous_active: false,
                    addresses: checkpoint
                        .allocation
                        .get(other)
                        .ok_or(MeshError::InvalidAllocation)?,
                    endpoint,
                    candidates: Vec::new(),
                    ipv4_only: false,
                    side_port: false,
                },
                inbound,
                outbound,
                access_ssh,
                networks,
            },
        );
    }
    Ok(Config {
        authority_epoch: None,
        rotation_operation: None,
        local_key: Some(local_member.keys.current),
        server: Some(checkpoint.server),
        node,
        #[cfg(feature = "mesh-dns")]
        name,
        #[cfg(feature = "mesh-dns")]
        dns_suffix,
        version: checkpoint.generation,
        addresses: local,
        default_policy: access_policy.default,
        exposure: Some(ExposureIdentity {
            machine_name,
            dns_suffix: exposure_dns_suffix,
        }),
        peers,
        #[cfg(feature = "mesh-dns")]
        peer_names,
    })
}

/// The approved networks between `node` and peer `other` (D197 M3), from `node`'s side.
///
/// `through` lists `other`'s networks that `node` may start into; `served` lists `node`'s own
/// networks that `other` may start into. Access to a network follows the same rule as access
/// to a node under its stored evaluator. A pair whose access is `None`
/// gets no entry, so a denied peer never learns that the network exists.
fn peer_networks(
    coordinator: &Coordinator,
    node: NodeId,
    other: NodeId,
    access_policy: AccessPolicy,
) -> PeerNetworks {
    let mut networks = PeerNetworks::default();
    for approved in coordinator.networks().values() {
        if approved.router == other {
            let outbound =
                access_policy.reach(Some(&coordinator.network_granted(node, approved.id)));
            if outbound != TrafficPolicy::None {
                networks.through.push(ReachableNetwork {
                    network: approved.network,
                    outbound,
                });
            }
        } else if approved.router == node {
            let inbound =
                access_policy.reach(Some(&coordinator.network_granted(other, approved.id)));
            if inbound != TrafficPolicy::None {
                networks.served.push(ServedNetwork {
                    network: approved.network,
                    inbound,
                    keep_source: !approved.masquerade,
                });
            }
        }
    }
    networks
}

/// Whether `policy` lets any traffic through: all ports, or a non-empty port list.
fn has_access(policy: &TrafficPolicy) -> bool {
    match policy {
        TrafficPolicy::All => true,
        TrafficPolicy::Ports(ports) => !ports.is_empty(),
        TrafficPolicy::None => false,
    }
}

#[cfg(any(feature = "mesh-dns", test))]
fn selected_dns_suffix(
    configured_suffix: &str,
    explicit: bool,
    default_dns_suffix: &str,
) -> String {
    if explicit || configured_suffix != crate::dataplane::DEFAULT_DNS_SUFFIX {
        configured_suffix.to_owned()
    } else {
        default_dns_suffix.to_owned()
    }
}

/// Derive the default mesh zone from the server's configured public origin.
///
/// IP origins and localhost have no domain to use, and a host name that is itself a public
/// name space (`com`, `co.uk`, a single label; #723) is not the owner's to answer for, so
/// those retain `.internal`. This function is deliberately total: a malformed origin falls
/// back to `.internal` too.
#[cfg(feature = "server")]
pub(crate) fn default_dns_suffix_from_origin(public_origin: &str) -> String {
    let suffix = url::Url::parse(public_origin)
        .ok()
        .and_then(|origin| match origin.host()? {
            url::Host::Domain(domain) => Some(domain.trim_end_matches('.').to_ascii_lowercase()),
            url::Host::Ipv4(_) | url::Host::Ipv6(_) => None,
        })
        .filter(|host| host != "localhost" && !host.ends_with(".localhost"))
        .filter(|host| crate::policy::model::validate_dns(host, false).is_ok());
    suffix.unwrap_or_else(|| "internal".to_owned())
}

/// List directed pairs that lose ANY new-connection reach. Port narrowing counts as a loss.
/// # Errors
/// Returns a configuration error before proposing a switch.
pub fn preview(
    coordinator: &Coordinator,
    before: DefaultPolicy,
    after: DefaultPolicy,
) -> Result<Vec<(NodeId, NodeId)>, MeshError> {
    let mut losses = Vec::new();
    for node in coordinator.views().keys() {
        let old = compile(coordinator, *node, before, &BTreeMap::new())?;
        let new = compile(coordinator, *node, after, &BTreeMap::new())?;
        for (other, peer) in old.peers {
            if let Some(next) = new.peers.get(&other) {
                let reach_lost = match (&peer.outbound, &next.outbound) {
                    (TrafficPolicy::All, TrafficPolicy::None | TrafficPolicy::Ports(_))
                    | (TrafficPolicy::Ports(_), TrafficPolicy::None) => true,
                    (TrafficPolicy::Ports(old), TrafficPolicy::Ports(new)) => !old.is_subset(new),

                    _ => false,
                };
                if reach_lost {
                    losses.push((*node, other));
                }
            }
        }
    }
    Ok(losses)
}
/// Chunk a snapshot or minimal delta to the authenticated action body bound.
/// Large port unions continue across chunks; a byte bound never caps Access grants [214].
/// # Errors
/// Refuses incompatible node/address transitions or encoding/counter exhaustion.
pub fn chunks(
    old: Option<&Config>,
    new: &Config,
) -> Result<Vec<crate::dataplane::Chunk>, &'static str> {
    #[cfg(feature = "cutoff-measure")]
    let _encode = crate::cutoff_measure::Stage::new(new.node, new.version, "encode_chunks");
    if old.is_some_and(|old| old.node != new.node || old.addresses != new.addresses) {
        return Err("Mesh address transition needs overlap.");
    }
    let base =
        old.filter(|old| old.authority_epoch == new.authority_epoch && old.version < new.version);
    let mut builder = Chunks {
        part: chunk_header(new, base.map(|old| old.version)),
        output: Vec::new(),
    };
    for (node, peer) in &new.peers {
        if base.and_then(|old| old.peers.get(node)) != Some(peer) {
            builder.peer(*node, peer)?;
        }
    }
    #[cfg(feature = "mesh-dns")]
    for (node, name) in &new.peer_names {
        if base.and_then(|old| old.peer_names.get(node)) != Some(name) {
            builder.peer_name(*node, name)?;
        }
    }
    #[cfg(feature = "mesh-dns")]
    for node in base
        .into_iter()
        .flat_map(|old| old.peer_names.keys())
        .filter(|node| new.peers.contains_key(node) && !new.peer_names.contains_key(node))
    {
        builder.remove_peer_name(*node)?;
    }
    for node in base
        .into_iter()
        .flat_map(|old| old.peers.keys())
        .filter(|node| !new.peers.contains_key(node))
    {
        let previous = builder.part.clone();
        builder.part.removed.push(*node);
        if !builder.fits()? {
            builder.flush(previous)?;
            builder.part.removed.push(*node);
        }
    }
    builder.part.last = true;
    builder.output.push(builder.part);
    Ok(builder.output)
}

/// Build one chunk header without encoding any peer changes.
///
/// Compact policy updates use this header because their range list carries the only changed
/// fields; a normal peer diff would repeat each changed policy as an upsert.
#[must_use]
pub(crate) fn chunk_header(new: &Config, from_version: Option<u64>) -> crate::dataplane::Chunk {
    crate::dataplane::Chunk {
        access_updates: Vec::new(),
        local_key: new.local_key,
        authority_epoch: new.authority_epoch.clone(),
        rotation_operation: new.rotation_operation.clone(),
        server: new.server,
        node: new.node,
        #[cfg(feature = "mesh-dns")]
        name: new.name.clone(),
        #[cfg(feature = "mesh-dns")]
        dns_suffix: new.dns_suffix.clone(),
        from_version,
        version: new.version,
        index: 0,
        last: false,
        addresses: new.addresses,
        default_policy: new.default_policy,
        exposure: new.exposure.clone(),
        upserted: BTreeMap::new(),
        merged: BTreeMap::new(),
        removed: Vec::new(),
        #[cfg(feature = "mesh-dns")]
        peer_names: BTreeMap::new(),
        #[cfg(feature = "mesh-dns")]
        removed_peer_names: Vec::new(),
    }
}

struct Chunks {
    part: crate::dataplane::Chunk,
    output: Vec<crate::dataplane::Chunk>,
}
impl Chunks {
    fn fits(&self) -> Result<bool, &'static str> {
        Ok(serde_json::to_vec(&self.part)
            .map_err(|_| "Mesh encoding failed.")?
            .len()
            <= infraternal_plugin_api::MAX_ACTION_BYTES - 64)
    }
    /// Stores a completed chunk and advances the next part while retaining revision identity.
    fn flush(&mut self, previous: crate::dataplane::Chunk) -> Result<(), &'static str> {
        self.part.index = self
            .part
            .index
            .checked_add(1)
            .ok_or("Mesh chunk counter exhausted.")?;
        self.part.upserted.clear();
        self.part.merged.clear();
        self.part.removed.clear();
        #[cfg(feature = "mesh-dns")]
        self.part.peer_names.clear();
        #[cfg(feature = "mesh-dns")]
        self.part.removed_peer_names.clear();
        self.output.push(previous);
        Ok(())
    }
    fn peer(&mut self, node: NodeId, peer: &PeerPolicy) -> Result<(), &'static str> {
        let previous = self.part.clone();
        self.part.upserted.insert(node, peer.clone());
        if self.fits()? {
            return Ok(());
        }
        self.part = previous;
        if !self.part.upserted.is_empty()
            || !self.part.merged.is_empty()
            || !self.part.removed.is_empty()
        {
            self.flush(self.part.clone())?;
        }
        self.part.upserted.insert(node, peer.clone());
        if self.fits()? {
            return Ok(());
        }
        // First publish identity and non-port policies into staging, then union
        // port-only continuations. Installed state changes only on the last chunk.
        let mut base = peer.clone();
        if matches!(base.inbound, TrafficPolicy::Ports(_)) {
            base.inbound = TrafficPolicy::None;
        }
        if matches!(base.outbound, TrafficPolicy::Ports(_)) {
            base.outbound = TrafficPolicy::None;
        }
        self.part.upserted.insert(node, base);
        if !self.fits()? {
            return Err("Mesh identity exceeds frame resource bound.");
        }
        for (inbound, policy) in [(true, &peer.inbound), (false, &peer.outbound)] {
            if let TrafficPolicy::Ports(ports) = policy {
                for port in ports {
                    self.port(node, peer, inbound, *port)?;
                }
            }
        }
        Ok(())
    }
    #[cfg(feature = "mesh-dns")]
    fn peer_name(&mut self, node: NodeId, name: &str) -> Result<(), &'static str> {
        let previous = self.part.clone();
        self.part.peer_names.insert(node, name.to_owned());
        if self.fits()? {
            return Ok(());
        }
        self.part = previous;
        if !self.part.upserted.is_empty()
            || !self.part.merged.is_empty()
            || !self.part.removed.is_empty()
            || !self.part.peer_names.is_empty()
            || !self.part.removed_peer_names.is_empty()
        {
            self.flush(self.part.clone())?;
        }
        self.part.peer_names.insert(node, name.to_owned());
        if self.fits()? {
            return Ok(());
        }
        Err("Mesh name exceeds frame resource bound.")
    }
    #[cfg(feature = "mesh-dns")]
    fn remove_peer_name(&mut self, node: NodeId) -> Result<(), &'static str> {
        let previous = self.part.clone();
        self.part.removed_peer_names.push(node);
        if self.fits()? {
            return Ok(());
        }
        self.part = previous;
        if !self.part.upserted.is_empty()
            || !self.part.merged.is_empty()
            || !self.part.removed.is_empty()
            || !self.part.peer_names.is_empty()
            || !self.part.removed_peer_names.is_empty()
        {
            self.flush(self.part.clone())?;
        }
        self.part.removed_peer_names.push(node);
        if self.fits()? {
            return Ok(());
        }
        Err("Mesh name removal exceeds frame resource bound.")
    }
    fn port(
        &mut self,
        node: NodeId,
        peer: &PeerPolicy,
        inbound: bool,
        port: crate::policy::rules::Port,
    ) -> Result<(), &'static str> {
        let previous = self.part.clone();
        self.insert_port(node, peer, inbound, port);
        if !self.fits()? {
            self.flush(previous)?;
            self.insert_port(node, peer, inbound, port);
        }
        Ok(())
    }
    /// Add one port to the peer's continuation entry in this chunk, creating it with the peer's identity and no subnet routes, which travel in the base part.
    fn insert_port(
        &mut self,
        node: NodeId,
        peer: &PeerPolicy,
        inbound: bool,
        port: crate::policy::rules::Port,
    ) {
        let partial = self.part.merged.entry(node).or_insert_with(|| PeerPolicy {
            peer: peer.peer.clone(),
            inbound: TrafficPolicy::None,
            outbound: TrafficPolicy::None,
            // Port continuations only union ports; the base part carries it.
            access_ssh: None,
            networks: crate::dataplane::PeerNetworks::default(),
        });
        let policy = if inbound {
            &mut partial.inbound
        } else {
            &mut partial.outbound
        };
        policy.union(&TrafficPolicy::Ports(std::collections::BTreeSet::from([
            port,
        ])));
    }
}

/// Configuration compilation checks: DNS suffix choice and the rotating peer's previous key.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::policy::model::{MeshSettings, Node, PublicKey};
    use std::collections::BTreeSet;

    #[test]
    fn server_dns_suffix_is_default_and_explicit_or_legacy_choices_win() {
        assert_eq!(
            selected_dns_suffix("internal", false, "example.org"),
            "example.org"
        );
        assert_eq!(
            selected_dns_suffix("custom.example", false, "example.org"),
            "custom.example"
        );
        assert_eq!(
            selected_dns_suffix("internal", true, "example.org"),
            "internal"
        );
    }

    /// A server whose host name is a public name space gives its mesh `.internal` instead (#723).
    #[cfg(feature = "server")]
    #[test]
    fn a_public_server_name_is_not_taken_as_the_mesh_suffix() {
        for origin in [
            "https://com",
            "https://intranet:8443",
            "https://co.uk",
            "https://10.0.0.1",
            "https://localhost",
        ] {
            assert_eq!(
                default_dns_suffix_from_origin(origin),
                "internal",
                "{origin}"
            );
        }
        assert_eq!(
            default_dns_suffix_from_origin("https://ssh.kayg.org"),
            "ssh.kayg.org"
        );
    }

    /// A compiled peer entry carries the rotating peer's previous key next to its new one.
    #[test]
    fn compiled_peer_configuration_keeps_the_previous_rotation_key() {
        let node = |id: u8| Node {
            id: NodeId(u64::from(id)),
            public_key: PublicKey([id; 32]),
            host: format!("host-{id}"),
            tags: BTreeSet::new(),
        };
        let old_key = PublicKey([1; 32]);
        let new_key = PublicKey([9; 32]);
        let mut coordinator = Coordinator::new(MeshSettings::new([7; 5]), &[], node(0)).unwrap();
        coordinator.join(node(1)).unwrap();
        coordinator.join(node(2)).unwrap();
        coordinator.rotate_key(NodeId(1), new_key, 0).unwrap();

        let config = compile(
            &coordinator,
            NodeId(2),
            DefaultPolicy::Deny,
            &BTreeMap::new(),
        )
        .unwrap();
        let peer = serde_json::to_value(&config.peers[&NodeId(1)].peer).unwrap();

        assert_eq!(peer["key"], serde_json::to_value(new_key).unwrap());
        assert_eq!(peer["previous_key"], serde_json::to_value(old_key).unwrap());
    }

    /// A lower full snapshot within one authority is not encoded as a delta.
    #[test]
    fn lower_same_authority_snapshot_starts_without_a_revision_base() {
        let node = |id: u8| Node {
            id: NodeId(u64::from(id)),
            public_key: PublicKey([id; 32]),
            host: format!("host-{id}"),
            tags: BTreeSet::new(),
        };
        let mut coordinator = Coordinator::new(MeshSettings::new([7; 5]), &[], node(0)).unwrap();
        coordinator.join(node(1)).unwrap();
        let mut old = compile(
            &coordinator,
            NodeId(1),
            DefaultPolicy::Deny,
            &BTreeMap::new(),
        )
        .unwrap();
        old.version = 11;
        old.authority_epoch = Some("11111111-1111-4111-8111-111111111111".to_owned());
        let mut restored = old.clone();
        restored.version = 2;

        let chunks = chunks(Some(&old), &restored).unwrap();

        assert!(
            chunks.iter().all(|chunk| chunk.from_version.is_none()),
            "a lower full snapshot cannot be sent as a delta from the newer revision"
        );
    }
}
