//! Provides shared command output, action registration, and help adapters.

pub mod actions;
#[cfg(feature = "remote")]
pub mod api_actions;
pub mod command_tree;
pub mod output;
/// Commands that manage the credential proxy vault from its own node.
#[cfg(all(feature = "plugin-secrets", target_os = "linux"))]
pub mod proxy_local;
/// Program identity and HTTP request commands for the credential proxy.
#[cfg(all(feature = "plugin-secrets", target_os = "linux"))]
mod proxy_program;
/// Following a server that moved to a new address, for commands with a saved key (D478).
#[cfg(feature = "remote")]
pub(crate) mod server_move;
pub mod skills;
pub mod usage;

#[cfg(all(feature = "plugin-agent", target_os = "linux"))]
pub mod sessions;
/// The tmux-compatible subset, run as `sessions` and `windows` verbs (D311, D493).
#[cfg(all(feature = "plugin-agent", target_os = "linux"))]
pub mod tmux;
