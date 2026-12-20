//! Implements SSH access over the mesh, the SSH session bridge and the system OpenSSH client adapter [4][15][21][22].
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod accounts;
pub mod auth_evidence;
/// Check whether a helper exited without reaping it (Linux and macOS).
mod child_exit;
pub mod cli;
pub mod config;
/// Fixed sign-in facts extracted from OpenSSH's local diagnostics.
mod connection_diagnostics;
pub mod credentials;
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
pub mod stdio;

pub mod master;
pub mod model;
pub mod openssh;
pub mod process;
mod prompt;
mod prompt_image;
pub mod socket_connector;
mod tasks;
pub mod transport;
