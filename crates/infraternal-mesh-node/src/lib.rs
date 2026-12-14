//! Portable policy, packet handling and presentation for an infraternal mesh node.

/// Shared mesh policy and address types used by the node.
pub use infraternal_mesh as policy;

/// Apply compact access changes to an accepted node snapshot.
pub mod access_updates;
/// Choose and order direct-path endpoints.
pub mod candidates;
/// Public node configuration, the policy revision and its chunked updates.
pub mod dataplane;
/// Build name records and answer DNS requests.
#[cfg(feature = "mesh-dns")]
pub mod dns;
/// Describe the resolver state a host reports.
pub mod dns_state;
/// Bind saved mesh state to a coordinator and an enrolled public identity.
pub mod enrolment;
/// One-shot outside reachability checks of infraternal's own listeners (#705).
pub mod ingress_probe;
/// Resolve a preferred listener port and whether fallback is allowed.
pub mod listen_port;
/// Derive interface MTUs and per-peer packet budgets from underlay MTUs.
pub mod mesh_mtu;
/// Describe, parse and page the mesh node actions shared by each host.
pub mod node_actions;
/// Render public mesh status, peers and routes.
pub mod node_presentation;
/// Persistable mesh state and rotation metadata.
pub mod node_state;
/// Which coordinator peers a node accepts, from the host's verified roster (U5 S3, #801, #876).
pub mod peer_gate;
/// Public peer counters and conversion from device statistics.
pub mod peer_stats;

/// Drive per-peer retries from engine observations.
#[cfg(feature = "engine")]
pub mod candidate_walks;
/// Send and receive direct-path probes on the mesh UDP socket.
#[cfg(all(unix, feature = "engine"))]
pub mod direct_probe;
/// Prove that a move to a direct address reached the peer there.
#[cfg(all(unix, feature = "engine"))]
pub mod direct_proof;
/// Limit handshake work and admit installed identities.
#[cfg(all(unix, feature = "engine"))]
pub mod handshake_admission;
/// The fixed-size echo allowed for an authorised pair's link check.
#[cfg(feature = "relay")]
pub mod link_check;
/// Enforce grants at a node’s packet boundaries.
#[cfg(feature = "engine")]
pub mod packet_filter;
/// Wake and network-change recovery rounds and episode measurements (#580).
#[cfg(feature = "engine")]
pub mod recovery;
/// Recognize and answer resolver packets inside the tunnel.
#[cfg(feature = "mesh-dns")]
pub mod tunnel_dns;
/// Coalesce underlay events for the node worker.
#[cfg(feature = "engine")]
pub mod underlay_announce;
/// Discover and refresh host upstream DNS servers and forward non-mesh queries (#580).
#[cfg(feature = "mesh-dns")]
pub mod upstream_dns;

/// Single owner of a peer pair's direct-path state, proof epochs, and expiring back-offs.
#[cfg(all(unix, feature = "relay"))]
pub mod pair_path;
/// Relay wire messages and their validation.
pub mod relay_list;
/// Select relay paths and carry encrypted mesh traffic through local shims.
#[cfg(all(unix, feature = "relay"))]
pub mod relay_path;
/// Update the relay schedule when the node installs a peer snapshot.
#[cfg(all(unix, feature = "relay"))]
pub mod relay_peers;
/// The relay shim’s local datagram socket and its descriptor boundary.
#[cfg(all(unix, feature = "relay"))]
mod relay_socket;
/// Match an opaque wake selector against a node's current access view.
pub mod relay_wake;
/// Checksummed mesh revision journal frames and replay.
pub mod state_journal;

/// Userspace device and snapshot handling shared by Apple clients.
#[cfg(all(unix, feature = "engine"))]
pub mod engine;
