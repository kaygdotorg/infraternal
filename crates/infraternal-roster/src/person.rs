//! Person signing keys: the key each person uses to sign roster changes for
//! the hosts they own (#580, R1-N (b), D496).
//!
//! A person key is narrower than an admin key. With it the person adds a host
//! to their own account, removes one, or replaces a host's key after a
//! reinstall, and nothing else. An admin adds the key to the roster (the key
//! proves possession of itself) and can remove it again.
//!
//! How the key is created and kept on the person's device is the same open
//! custody question as for admin keys (Q2 in [`crate::admin`]), so signing
//! goes through the small [`PersonSigner`] trait. [`LocalPersonKey`] is the
//! in-memory implementation for tests and tools; its secret is wiped on drop.

use crate::admin::SignError;
use crate::ids::AccountId;
use crate::object::RawSignature;
use crate::record::{CompositeKey, PersonRecord};

/// An unlocked person key that signs roster statements.
///
/// Like [`crate::AdminSigner`], an implementation must show the operation
/// and its fields to the person and sign only the bytes they confirmed.
pub trait PersonSigner {
    /// The account this key signs for.
    fn account_id(&self) -> AccountId;

    /// The public key, as the roster records it.
    fn public_key(&self) -> CompositeKey;

    /// Sign `message` under the fixed D434 `context`.
    ///
    /// # Errors
    ///
    /// [`SignError`] when the key is locked, the person cancels, or signing
    /// fails.
    fn sign(&self, context: &str, message: &[u8]) -> Result<RawSignature, SignError>;
}

/// A person key held in memory. The secret is wiped when this is dropped.
pub struct LocalPersonKey {
    /// The account the key signs for.
    account_id: AccountId,
    /// The composite signing key.
    secret: infraternal_sig::SecretKey,
}

impl LocalPersonKey {
    /// Wrap an existing composite key.
    #[must_use]
    pub fn new(account_id: AccountId, secret: infraternal_sig::SecretKey) -> Self {
        Self { account_id, secret }
    }

    /// Generate a fresh key for `account_id`.
    ///
    /// # Errors
    ///
    /// [`SignError::Failed`] when the OS random source fails.
    pub fn generate(account_id: AccountId) -> Result<Self, SignError> {
        let secret = infraternal_sig::SecretKey::generate().map_err(|_| SignError::Failed)?;
        Ok(Self::new(account_id, secret))
    }

    /// The roster record for this key.
    #[must_use]
    pub fn record(&self) -> PersonRecord {
        PersonRecord {
            account_id: self.account_id,
            key: self.public_key(),
        }
    }
}

/// Signs directly with the in-memory key.
impl PersonSigner for LocalPersonKey {
    fn account_id(&self) -> AccountId {
        self.account_id
    }

    fn public_key(&self) -> CompositeKey {
        CompositeKey::from_public(self.secret.public_key())
    }

    fn sign(&self, context: &str, message: &[u8]) -> Result<RawSignature, SignError> {
        self.secret
            .sign(context, message)
            .map(|s| RawSignature::from_sig(&s))
            .map_err(|_| SignError::Failed)
    }
}
