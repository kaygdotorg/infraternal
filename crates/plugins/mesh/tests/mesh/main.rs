//! The mesh plugin's integration tests, linked as ONE test binary (#798).
//!
//! Each file in this directory used to be its own `tests/*.rs` target. Cargo links every
//! integration-test target as a separate executable carrying the whole dependency graph
//! (sqlx, the engine, openssl, tokio, ...), so 47 files meant 47 links of 40-110 MB each, for
//! every feature set a gate builds. On build-std that was about 5.5 GB per build lane, and the
//! largest single share of the disk-full events of 2026-12-09. As modules of one crate they
//! share one link and one executable per feature set.
//!
//! Helpers in `tests/support/` stay outside this directory: the library's own unit tests
//! include them by path too. A helper one module uses is included there with
//! `#[path = "../support/.."]`; one several modules use is declared once below.
//!
//! Adding a test file: put it here and add a `mod` line below. Each module keeps its own
//! `#![cfg(...)]` and lint allowances as inner attributes, exactly as when it was a crate.
//!
//! Test names now carry the module: `cargo test -p infraternal-plugin-mesh --test mesh
//! store::` selects what `--test store` used to. A test that re-runs one of its own
//! functions in a child process must name it with [`own_test`], or `--exact` matches
//! nothing and the child passes without running.

// Helpers more than one module uses are declared once here: one crate may load a file as a
// module only once (clippy::duplicate_mod), and each copy would be compiled again.

// The fixture reaches the API as `super::mesh_approval_fixture_api`, the name the library's
// own unit tests give it too.
#[cfg(feature = "server")]
use infraternal_plugin_mesh::api as mesh_approval_fixture_api;
/// The production Mesh removal writer, for `store` and `review_authorized_reenrollment`.
#[cfg(feature = "server")]
#[path = "../../fixtures/member_approval.rs"]
mod member_approval;

// The fixture reaches the store and policy types under these names, as in the library's unit tests.
#[cfg(feature = "server")]
use infraternal_plugin_mesh::{policy as server_device_policy, store as server_device_store};
/// The server computer's own device: a host the server agent mark names (#1116).
#[cfg(feature = "server")]
#[path = "../../fixtures/server_device.rs"]
mod server_device;

/// Socket ownership for parallel DNS tests, for `dns` and `review_j354_dns`.
#[cfg(all(feature = "agent", feature = "mesh-dns", target_os = "linux"))]
#[path = "../support/dns.rs"]
mod dns_support;

/// The name the test harness gives `function` when it is defined in the module whose
/// `module_path!()` is `module`, for `--exact` in a child process that re-runs one test.
///
/// The harness drops the crate name: `mesh::store::fails` is listed as `store::fails`.
/// Usage: `own_test(module_path!(), "crash_child")`.
#[allow(
    dead_code,
    reason = "its callers live in modules that only some feature sets compile"
)]
pub(crate) fn own_test(module: &str, function: &str) -> String {
    match module.split_once("::") {
        Some((_, within)) => format!("{within}::{function}"),
        None => function.to_owned(),
    }
}

/// Bounded access deltas, and refusal before anything changes.
mod access_updates;
/// Local-key rotation, split binding refusal and address recovery on both backends.
mod authorized_local_binding;
/// Alternate UUID spellings never create a second host authority binding.
mod canonical_host_binding;
/// The open default, port narrowing and reach-loss previews on the real coordinator.
mod configuration;
/// Mesh-only DNS records, snapshot replacement and real UDP delivery.
mod dns;
/// A learned peer endpoint moves its route budget to the active underlay.
mod gotatun_nested_underlay_mtu;
/// A node's interface survives an infraternal agent restart.
mod gotatun_persistence;
/// A restarted infraternal agent reattaches its persisted TUN with the persisted key.
mod gotatun_restore;
/// Only the infraternal agent's own user can attach the persistent TUN.
mod gotatun_tun_owner;
/// Typed settings produce the exact narrow host input policy.
mod host_firewall_policy;
/// Namespace proof of the outside reachability check.
mod ingress_check;
/// A host with IPv6 turned off joins the mesh IPv4-only.
mod ipv6_disabled;
/// What a person's Mesh view contains, and what it leaves out.
mod mesh_view_reach;
/// Automatic node names are audited, yield to the owner's names and hide hostnames.
mod naming;
/// The pre-update command against read-only mounts and live SQLite WAL files.
mod narrowed_pairs;
/// Host enrollment and removal fences on the production schema.
mod policy_enrollment_binding;
/// A host cannot inherit another enrollment's Access grants by quoting a key.
mod policy_enrollment_identity;
/// Snapshot identity and version ordering; a conflicting replay never widens policy.
mod policy_snapshot_ordering;
/// The Mesh list shows the server's live presence and announces transitions.
mod presence;
/// Proxied flows from a port-granted peer pass the real packet filter.
mod proxy_ingress_namespace;
/// A large tag-rule review discloses the pair total while serving bounded pages.
mod removal_review_page;
/// Restart and live repair keep peer routes in both families, and only those.
mod restart_route_ownership;
/// Authorized re-enrollment against the migrated coordinator and a live node.
mod review_authorized_reenrollment;
/// A refused endpoint-only transaction keeps the installed endpoint.
mod review_endpoint_transaction;
/// Racing `down` and `up` never leaves the live node without its packet filter.
mod review_filter_race;
/// Exact infraternal table names define product ownership.
mod review_firewall_marker;
/// Authenticated ingress after host destination NAT translates an underlay packet.
mod review_ingress_translation;
/// Stale peer route MTUs after an underlay change.
mod review_j350_mtu;
/// DNS privacy, parser recovery and TCP interoperability under attack.
mod review_j354_dns;
/// A relay route-MTU callback keeps the peer record it was built for.
mod review_j411_mtu;
/// The translated-ingress fence keeps node-local service access.
mod review_local_delivery;
/// Presence: an observed empty transport message is no lasting promise.
mod review_mesh_presence_r4;
/// The honest Mesh view: naming authority and presence staleness.
mod review_mesh_view_truth;
/// The honest Mesh view, review round 2: name provenance.
mod review_mesh_view_truth_r2;
/// The honest Mesh view, review round 3: a person's name moving.
mod review_mesh_view_truth_r3;
/// Name privacy, refusal atomicity and keepalive inference, round 4.
mod review_mesh_view_truth_r4;
/// Host-uninstall retirement removes only what this installation made.
mod review_retire_ownership;
/// A retired TCP socket cannot resume through reverse state recreation.
mod review_reverse_recreation;
/// Host revocation withdraws public Mesh reach on the production coordinator.
mod review_revoked_host_policy;
/// Durable peer-route ownership and write-ahead recovery, operator routes untouched.
mod review_route_inventory;
/// Restart retirement keeps operator gateway routes outside the peer-route shape.
mod review_route_scope;
/// The shipping shutdown budget at 1,000 peers.
mod review_shutdown_budget;
/// Abrupt-stop proofs for disabled intent, teardown and route retirement.
mod review_shutdown_restart;
/// The server node is the server's own device, by the server agent mark, on the real schema.
mod server_device_mark;
/// Owner authorization, preview revision and fresh-passkey checks on the real schema.
mod settings;
/// Original-service admission after mesh SSH destination-port translation.
mod ssh_original_port;
/// Public allocation, restart and removed-host regressions on the real schema.
mod store;
/// A peer reaches a LAN behind a router node through an approved subnet route.
mod subnet_routes;
