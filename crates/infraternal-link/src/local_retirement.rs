//! Proof that an installation or a device asked its server to retire it.
//!
//! A Linux or macOS installation signs [`Request`] with its Ed25519 host key when it
//! is uninstalled (#717). An iPhone signs the same request with its P-256 device key
//! when the person forgets it (#726), so a fresh join never leaves the old device
//! behind on the server. The server verifies the signature with the key it certified
//! for that exact host and certificate, and retires only that enrollment.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Public HTTPS endpoint used by the uninstall command and the iPhone's Forget.
pub const PATH: &str = "/remote/local-retirement";
/// The `Prefer` value of a command that asks again until the removal is complete (#717).
///
/// A server then answers at once with how far the removal is. Without it the server waits
/// for the host's receipt inside the request, as an older command expects.
pub const ASKS_AGAIN: &str = "respond-async";

/// A short-lived statement signed by the installation's current host key.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The exact enrollment being retired.
    pub host_id: Uuid,
    /// SHA-256 of the server-issued, active certificate's DER bytes.
    pub fingerprint: [u8; 32],
    /// UTC seconds when the installation approved removal.
    pub signed_at: i64,
    /// The enrolled key's signature of [`transcript`]: 64 Ed25519 bytes from a host,
    /// or one DER ECDSA P-256/SHA-256 signature from a device.
    pub signature: Vec<u8>,
    /// A system join that failed before its service ever ran (#713). No login or session
    /// can exist, so the server completes the removal without waiting for the host's
    /// cleanup receipt. Left out of an ordinary request, which older servers accept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unfinished: bool,
}

/// Bind the host, certificate and time to this action alone using fixed-width fields.
/// An unfinished join signs under its own label, so neither form can be turned into the other.
#[must_use]
pub fn transcript(request: &Request) -> Vec<u8> {
    let label: &[u8] = if request.unfinished {
        b"infraternal unfinished install v1\0"
    } else {
        b"infraternal local uninstall v1\0"
    };
    let mut bytes = label.to_vec();
    bytes.extend_from_slice(request.host_id.as_bytes());
    bytes.extend_from_slice(&request.fingerprint);
    bytes.extend_from_slice(&request.signed_at.to_be_bytes());
    bytes
}
