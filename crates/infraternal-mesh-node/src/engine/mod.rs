//! Portable userspace mesh engine components.

/// Stage and check incoming configuration chunks.
pub mod config;
/// Transfer packets through bounded platform-facing queues.
pub mod packet_flow;
/// Present the iOS provider's packet flow as a GotaTun host.
#[cfg(target_vendor = "apple")]
pub mod packet_flow_host;
/// Keep the provider's WireGuard identity and snapshot in its private container.
#[cfg(target_vendor = "apple")]
mod provider_store;
/// Generate local PMTU feedback for the relay path.
#[cfg(all(feature = "relay", any(test, target_vendor = "apple")))]
mod relay_mtu;
/// Bind the Apple userspace device socket.
#[cfg(target_vendor = "apple")]
pub mod udp;
/// Transfer IP packets through an owned utun.
#[cfg(target_vendor = "apple")]
pub mod utun;

/// Run the userspace device behind host networking operations.
#[cfg(target_vendor = "apple")]
pub mod runtime;

/// Restore, configure, and stop the userspace mesh node.
#[cfg(target_vendor = "apple")]
pub mod node;
