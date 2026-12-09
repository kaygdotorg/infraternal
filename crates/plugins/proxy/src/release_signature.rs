//! Verifies component manifests with the compiled composite release trust [#281, #823, D434].
//!
//! A component bundle carries the release's `SHA256SUMS` and its composite ML-DSA-65 +
//! Ed25519 signature `SHA256SUMS.csig`, checked by the shared release verifier against
//! `release/composite_signers`. The older OpenSSH Ed25519 signature is never accepted.

use crate::manifest::ComponentManifestVerifier;
use std::io;

/// The composite release keys compiled into this build.
const TRUST: &str = include_str!("../../../../release/composite_signers");
/// The largest `SHA256SUMS` this verifier reads.
const MAX_CHECKSUM_BYTES: usize = 65_536;
/// The file a component bundle keeps its release signature in.
pub const SIGNATURE_FILE: &str = infraternal_sig::release::SIGNATURE_FILE;

/// Composite release verifier bound to the release keys shipped with the infraternal agent.
pub struct CompositeReleaseVerifier;

impl ComponentManifestVerifier for CompositeReleaseVerifier {
    fn verify(&self, signed_checksums: &[u8], signature: &[u8]) -> io::Result<()> {
        verify_signature(signed_checksums, signature, TRUST)
    }
}

/// Check `signature` over `sums` against `trust`, refusing oversized lists.
fn verify_signature(sums: &[u8], signature: &[u8], trust: &str) -> io::Result<()> {
    if sums.is_empty() || sums.len() > MAX_CHECKSUM_BYTES {
        return Err(refused());
    }
    infraternal_sig::release::verify_manifest(trust, sums, signature).map_err(|_| refused())
}

/// The one error every refusal returns, so no detail about the keys escapes.
fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "component release signature refused",
    )
}

#[cfg(test)]
#[path = "release_signature_tests.rs"]
mod tests;
