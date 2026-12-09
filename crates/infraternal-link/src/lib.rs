//! The client side of leg B: how an infraternal client dials the server,
//! keeps that link up and moves frames over it (docs/design/client-core-split.md §2, #580).
//!
//! The infraternal agent on Linux and macOS uses this crate today; the iPhone's
//! packet tunnel extension uses it too. It needs neither OpenSSL nor child
//! processes. The public HTTPS client can load the protected host CA bundle.
//! The older crates (`infraternal-agent`, `infraternal-plugin-remote`)
//! re-export what moved here under its old paths.
//!
//! - [`supervisor`]: the reconnect loop, its backoff and offline watchdog.
//! - `dial_runtime` (feature `quic`): the QUIC runtime of one dial attempt.
//! - [`transport`]: the bounded frame reader and writer over a channel.
//! - [`enrollment`]: the join's wire models.
//! - `join` (feature `join`): the join client, HTTPS over rustls with the pinned root.
//! - `public_https` (feature `public-https`): verified public TLS and its negotiated fallback note.
//! - `identity`, `quic` (feature `quic`): the client identity as a signer
//!   (Ed25519 PKCS#8 on hosts, the Secure Enclave later) and the QUIC config.
//! - `device` (feature `quic`): an iPhone's held link, Hello and liveness only.
//! - `csr` (feature `quic`): the join's PKCS#10 request over the signer.
//! - [`server_leaf_floor`]: the server-leaf age floor, read from DER.
//! - `wire_datagrams` (features `quic` and `native-streams`): QUIC datagram lanes for plugins.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

/// The join's PKCS#10 request, written by hand and signed through the identity signer.
#[cfg(feature = "quic")]
pub mod csr;
/// A device's held link: the Hello exchange and liveness on its QUIC connection.
#[cfg(feature = "quic")]
pub mod device;
/// A device's authenticated control link inside an ordered HTTPS carrier.
#[cfg(feature = "join")]
pub mod device_stream;
/// The QUIC runtime of one dial attempt, which cancels its drivers when dropped.
#[cfg(feature = "quic")]
pub mod dial_runtime;
/// The join's wire models: invitation, request and response.
pub mod enrollment;
/// The node's identity for TLS: certificate chain plus a signer for its key.
#[cfg(feature = "quic")]
pub mod identity;
/// The join client: redeem an invitation for a checked certificate over HTTPS.
#[cfg(feature = "join")]
pub mod join;
/// Signed requests that ask the server to retire this installation or device
/// (#717, #726). Shared by the CLI's uninstall, the iPhone's Forget and the server.
pub mod local_retirement;
/// Public-origin HTTPS with an observed post-quantum fallback status.
#[cfg(feature = "public-https")]
pub mod public_https;
/// The client's QUIC TLS config and the transport settings both ends share.
#[cfg(feature = "quic")]
pub mod quic;
/// Refuses a server leaf older than the newest one already accepted (#559).
pub mod server_leaf_floor;
/// The reconnect loop with backoff and the offline watchdog.
pub mod supervisor;
/// The bounded frame reader and writer over a leg-B channel.
pub mod transport;
/// QUIC datagram lanes shared by plugin media streams.
#[cfg(all(feature = "quic", feature = "native-streams"))]
pub mod wire_datagrams;
