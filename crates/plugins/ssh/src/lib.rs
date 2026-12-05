//! Implements SSH as the first plugin for saved hosts and hosts without an infraternal agent [4][15][21][22].
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod accounts;
pub mod auth_evidence;
pub mod auth_once;
pub mod auth_order;
pub mod bootstrap;
/// Check whether a helper exited without reaping it (Linux and macOS).
mod child_exit;
pub mod cli;
pub mod config;
/// Fixed setup facts extracted from OpenSSH's local diagnostics.
mod connection_diagnostics;
pub mod credentials;
/// Public records shared by the CLI and server during direct setup.
pub mod direct_setup;
pub mod duplex;
pub mod install;
mod lifecycle;
pub mod mesh_admission;
pub mod mesh_authority;
pub mod mesh_certificate;
pub mod mesh_client_config;
pub mod mesh_flow;
pub mod mesh_issue;
pub mod mesh_keys;
pub mod mesh_login;
#[cfg(all(feature = "session-bridge", target_os = "linux"))]
pub mod mesh_node;
#[cfg(target_os = "linux")]
pub mod mesh_port;
#[cfg(all(feature = "session-bridge", target_os = "linux"))]
pub mod mesh_runtime;
pub mod mesh_server;
// The bridge runs inside the Linux session daemon, which macOS does not build (#320).
#[cfg(all(feature = "session-bridge", target_os = "linux"))]
pub mod session_bridge;
pub mod setup;
pub mod stdio;

pub mod manifest;
pub mod master;
pub mod model;
pub mod openssh;
mod payload;
mod payload_encoding;
pub mod previous_attempt;
pub mod probe;
pub mod process;
mod prompt;
mod prompt_image;
/// Root install steps over a root upgrade's relay instead of SSH (D376, #399).
pub mod relay_session;
/// The signed release check a new host runs before it uses a payload (#721).
pub mod release_check;
pub mod socket_connector;
mod tasks;
/// Authored remote consumption receipts for bootstrap payloads.
mod transfer_progress;
pub mod transport;
pub mod trust;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_common;
