//! The edge: the small part of the one binary that will own TCP and UDP port 443 and pass each connection to the
//! service it is for, without decrypting it (#1124, E1; D537, D477).
//!
//! Only its first piece exists so far: the reader of a connection's first TLS message ([`client_hello`]). Sockets,
//! the handoff to services and the UDP side come in later slices.

/// Reads the site name and offered protocols from a TLS `ClientHello` without taking part in the handshake.
pub mod client_hello;
