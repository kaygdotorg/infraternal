//! The edge: the small part of the one binary that will own TCP and UDP port 443 and pass each connection to the
//! service it is for, without decrypting it (#1124, E1; D537, D477).
//!
//! Two pieces exist so far: the reader of a connection's first TLS message ([`client_hello`]) and the TCP router
//! that uses it to pass a connection through to a local service ([`router`]). Neither is started yet; wiring into
//! `server init`, the handoff of sockets to services and the UDP side come in later slices.

/// Reads the site name and offered protocols from a TLS `ClientHello` without taking part in the handshake.
pub mod client_hello;
/// Routes a TCP connection by its `ClientHello` to a local service and passes its bytes through.
pub mod router;
