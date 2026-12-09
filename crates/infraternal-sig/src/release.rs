//! Release manifest signatures: the one place that says how a release is signed and checked
//! (D184, D224, D434, #823).
//!
//! A release publishes `SHA256SUMS` (one SHA-256 per file) and [`SIGNATURE_FILE`], the raw
//! composite ML-DSA-65 + Ed25519 signature of that list under [`RELEASE_MANIFEST_CONTEXT`].
//! The file is exactly [`SIGNATURE_BYTES`](crate::SIGNATURE_BYTES) long and has no framing,
//! so there is nothing to parse loosely.
//!
//! Trust is a short text file of public keys, compiled into every binary that checks
//! releases (`release/composite_signers` in the repository):
//!
//! ```text
//! # comments and blank lines are ignored
//! release@infraternal.com mldsa65-ed25519 <base64 of the 1,984-byte public key> <name>
//! ```
//!
//! A signature is accepted when any listed key verifies it, and both halves must verify
//! (RFC 10073). The list holds the signing key and the owner's offline spare (D224), so a
//! release signed by the spare can carry a binary that drops the signing key: that is how a
//! key is retired. There is no other signature format and no fallback to Ed25519 alone.

use crate::{Error, PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, Signature};
use base64::{Engine, engine::general_purpose::STANDARD};

/// The fixed RFC 10073 application context of every release manifest signature.
pub const RELEASE_MANIFEST_CONTEXT: &str = "infraternal.release-manifest.v1";
/// The file next to `SHA256SUMS` that holds its composite signature.
pub const SIGNATURE_FILE: &str = "SHA256SUMS.csig";
/// The signer named on every trust line.
pub const TRUST_PRINCIPAL: &str = "release@infraternal.com";
/// The algorithm named on every trust line.
pub const TRUST_ALGORITHM: &str = "mldsa65-ed25519";

/// Why a release manifest signature was refused. Nothing here carries key or signature bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseSignatureError {
    /// The signature file is not exactly one composite signature.
    #[error("the release signature is malformed")]
    Malformed,
    /// The compiled-in trust list is malformed or lists no key. Fails closed.
    #[error("the release trust list is unusable")]
    Trust,
    /// No trusted key made this signature over these exact bytes.
    #[error("the release signature does not match a trusted key")]
    Invalid,
}

/// Parse a trust list into its public keys, refusing the whole list if any line is malformed.
///
/// An unreadable line could be a key someone meant to trust or to remove, so the list is
/// all or nothing. A list with no keys parses to an empty vector; [`verify_manifest`]
/// refuses that.
///
/// # Errors
///
/// Returns [`ReleaseSignatureError::Trust`] for a line that is not exactly
/// `release@infraternal.com mldsa65-ed25519 <base64 key> <name>` or holds an invalid key.
pub fn trusted_keys(trust: &str) -> Result<Vec<PublicKey>, ReleaseSignatureError> {
    let mut keys = Vec::new();
    for line in trust.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        let [TRUST_PRINCIPAL, TRUST_ALGORITHM, encoded, _name] = fields.as_slice() else {
            return Err(ReleaseSignatureError::Trust);
        };
        let bytes: [u8; PUBLIC_KEY_BYTES] = STANDARD
            .decode(encoded)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(ReleaseSignatureError::Trust)?;
        keys.push(PublicKey::from_bytes(&bytes).map_err(|_| ReleaseSignatureError::Trust)?);
    }
    Ok(keys)
}

/// Format one trust line for `public`, as the key ceremony and test fixtures write it.
#[must_use]
pub fn trust_line(public: &PublicKey, name: &str) -> String {
    format!(
        "{TRUST_PRINCIPAL} {TRUST_ALGORITHM} {} {name}",
        STANDARD.encode(public.to_bytes())
    )
}

/// Check that `signature` is a composite signature of exactly `manifest` by a key in `trust`.
///
/// `manifest` is the raw `SHA256SUMS` and `signature` the raw [`SIGNATURE_FILE`]. Each key
/// is tried in turn; with two keys that is at most two verifications.
///
/// # Errors
///
/// [`ReleaseSignatureError::Malformed`] for a signature of the wrong length,
/// [`ReleaseSignatureError::Trust`] for an unusable or empty trust list, and
/// [`ReleaseSignatureError::Invalid`] when no trusted key verifies it.
pub fn verify_manifest(
    trust: &str,
    manifest: &[u8],
    signature: &[u8],
) -> Result<(), ReleaseSignatureError> {
    let bytes: [u8; SIGNATURE_BYTES] = signature
        .try_into()
        .map_err(|_| ReleaseSignatureError::Malformed)?;
    let keys = trusted_keys(trust)?;
    if keys.is_empty() {
        return Err(ReleaseSignatureError::Trust);
    }
    let signature = Signature::from_bytes(bytes);
    let verified = keys.iter().any(|key| {
        key.verify(RELEASE_MANIFEST_CONTEXT, manifest, &signature)
            .is_ok()
    });
    verified.then_some(()).ok_or(ReleaseSignatureError::Invalid)
}

/// Sign `manifest` as a release, for the release signer and throwaway test keys.
///
/// # Errors
///
/// Returns the shared signer's error if randomness or signing fails.
pub fn sign_manifest(key: &crate::SecretKey, manifest: &[u8]) -> Result<Signature, Error> {
    key.sign(RELEASE_MANIFEST_CONTEXT, manifest)
}

/// Throwaway release signing for tests and proofs in other crates (feature `test-support`).
///
/// Each call makes a fresh key in memory that is gone when the value drops. Nothing here is
/// a D224 release key, and nothing trusts it unless a test passes [`Throwaway::trust`].
#[cfg(feature = "test-support")]
#[allow(clippy::expect_used)]
pub mod testing {
    /// A fresh composite key and the trust line that names it.
    pub struct Throwaway {
        /// The in-memory signing key.
        pub key: crate::SecretKey,
        /// One `release/composite_signers` line trusting only this key.
        pub trust: String,
    }

    impl Throwaway {
        /// Make a new key from system randomness.
        ///
        /// # Panics
        ///
        /// Panics if the OS random source fails, which only a broken test host does.
        #[must_use]
        pub fn new() -> Self {
            let key = crate::SecretKey::generate().expect("system randomness");
            let trust = format!("{}\n", super::trust_line(key.public_key(), "test-fixture"));
            Self { key, trust }
        }

        /// The raw `SHA256SUMS.csig` bytes for `manifest`.
        ///
        /// # Panics
        ///
        /// Panics if signing fails.
        #[must_use]
        pub fn sign(&self, manifest: &[u8]) -> Vec<u8> {
            super::sign_manifest(&self.key, manifest)
                .expect("sign")
                .as_bytes()
                .to_vec()
        }
    }

    impl Default for Throwaway {
        fn default() -> Self {
            Self::new()
        }
    }
}
