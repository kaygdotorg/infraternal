//! TLS policy for a link whose two endpoints are infraternal peers (D434).
//!
//! Public HTTPS and clients of outside services use their own trust and TLS policy.

use std::sync::Arc;

/// Use non-FIPS AWS-LC. An owned peer must negotiate the hybrid group.
#[must_use]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    Arc::new(provider)
}

/// A local error for a peer that cannot agree on the mandatory key exchange.
#[must_use]
pub fn required() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "the infraternal link requires X25519MLKEM768 key exchange",
    )
}
