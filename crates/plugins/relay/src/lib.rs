//! The relay component: CLI declarations, and behind `runtime` the ciphertext-only mesh relay [131,163,198,313].

pub mod cli;

/// The QUIC engine the relay API speaks (D176), for callers of its types.
#[cfg(feature = "client-runtime")]
pub use quinn;

/// Short-lived composite-signed relay admission leases for browser mesh peers (D163, D434, #580).
/// Only the relay service and the coordinator need them, so node clients do not link the
/// post-quantum signature code.
#[cfg(feature = "runtime")]
pub mod browser_lease;
#[cfg(feature = "client-runtime")]
pub mod client;
#[cfg(feature = "client-runtime")]
pub mod probe;
/// The service stderr reporter for refusals.
#[cfg(feature = "runtime")]
mod refusals;
#[cfg(feature = "runtime")]
pub mod relay;
/// The same relay protocol carried inside mutual TLS on a byte stream.
#[cfg(feature = "client-runtime")]
pub mod stream;
#[cfg(feature = "test-support")]
pub mod testing;
#[cfg(feature = "client-runtime")]
pub mod tls;
/// The opaque pair tokens that name a relayed pair's link (D402 Q8).
#[cfg(feature = "client-runtime")]
pub mod token;
#[cfg(feature = "client-runtime")]
pub mod wire;
