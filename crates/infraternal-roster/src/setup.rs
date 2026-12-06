//! The bearer secret of a join key and its roster commitment.
//!
//! A join key (D343, D370; built by J1833) is a setup policy committed in
//! the roster plus a random 256-bit bearer secret. Only the SHA-512
//! commitment ([`commit`]) enters the roster. The secret goes from the
//! installer to the roster keeper over an authenticated encrypted channel
//! and is checked there in constant time ([`SetupSecret::matches`]). Keep it
//! out of URLs, process arguments, logs, diagnostics, roster history and
//! backups.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::ids::{Digest, PolicyId};
use crate::object::domains;

/// A join key's bearer secret. Wiped on drop; never printed.
pub struct SetupSecret(Zeroizing<[u8; 32]>);

impl SetupSecret {
    /// Wrap secret bytes read from a private file descriptor.
    #[must_use]
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// Draw a fresh secret.
    ///
    /// # Errors
    ///
    /// Fails only when the OS random source fails.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *bytes)?;
        Ok(Self(bytes))
    }

    /// Borrow the raw secret, only to encode it into the join key string.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Compare against a policy's commitment in constant time.
    #[must_use]
    pub fn matches(&self, policy_id: &PolicyId, commitment: &[u8; 64]) -> bool {
        commit(policy_id, self).0[..].ct_eq(&commitment[..]).into()
    }
}

/// The secret never appears in debug output.
impl std::fmt::Debug for SetupSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupSecret(..)")
    }
}

/// The domain-separated commitment stored in the setup policy. Binding the
/// policy ID means one secret cannot open another policy.
#[must_use]
pub fn commit(policy_id: &PolicyId, secret: &SetupSecret) -> Digest {
    Digest::of(domains::SETUP_SECRET, &[&policy_id.0, &secret.0[..]])
}
