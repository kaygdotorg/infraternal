//! Administrator signing keys and how they are provisioned.
//!
//! An administrator's composite signing key lives on their own device and is
//! unlocked with their passkey (user verification). How the key is created,
//! stored and recovered is still an open owner choice (Q2 on #763: the lead
//! option derives it from the passkey through WebAuthn PRF, as D23 already
//! does for Secrets). Everything that signs roster changes therefore goes
//! through two small traits:
//!
//! - [`AdminSigner`]: an unlocked key that signs one statement;
//! - [`AdminKeyProvisioner`]: creates a new admin key for an account and
//!   unlocks an existing one. A PRF-backed provisioner plugs in here
//!   without touching the roster code.
//!
//! [`LocalAdminKey`] is the in-memory implementation used by tests, the
//! D168 cutover tool and benchmarks. Its key is wiped on drop.

use crate::ids::{AccountId, AdminId};
use crate::object::RawSignature;
use crate::record::{AdminRecord, CompositeKey};

/// Why an admin key could not sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The key is locked: the passkey ceremony did not complete.
    #[error("administrator key is locked")]
    Locked,
    /// The person cancelled the confirmation.
    #[error("administrator cancelled")]
    Cancelled,
    /// The underlying signature failed (randomness or signing).
    #[error("signing failed")]
    Failed,
}

/// An unlocked administrator key that signs roster statements.
///
/// Implementations must show the operation and its fields to the person and
/// sign only the bytes they confirmed (design: "Confirm the operation and
/// displayed fields against the bytes that device signs").
pub trait AdminSigner {
    /// The admin key ID this signer uses.
    fn admin_id(&self) -> AdminId;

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

/// Creates and unlocks administrator keys. The Q2 choice (passkey PRF
/// derivation or another custody) is one implementation of this trait.
pub trait AdminKeyProvisioner {
    /// The signer this provisioner hands out.
    type Signer: AdminSigner;

    /// Create a new admin key for `account` and return its roster record
    /// with an unlocked signer. The caller then proves possession and asks
    /// an existing admin to add it.
    ///
    /// # Errors
    ///
    /// [`SignError`] when the ceremony fails or is cancelled.
    fn provision(&self, account: AccountId) -> Result<(AdminRecord, Self::Signer), SignError>;

    /// Unlock the existing key `admin_id` on this device.
    ///
    /// # Errors
    ///
    /// [`SignError::Locked`] when this device does not hold that key or the
    /// ceremony fails.
    fn unlock(&self, admin_id: AdminId) -> Result<Self::Signer, SignError>;
}

/// An admin key held in memory. The secret is wiped when this is dropped.
pub struct LocalAdminKey {
    /// The admin key ID.
    admin_id: AdminId,
    /// The account that owns it.
    account_id: AccountId,
    /// The composite signing key.
    secret: infraternal_sig::SecretKey,
}

impl LocalAdminKey {
    /// Wrap an existing composite key.
    #[must_use]
    pub fn new(
        admin_id: AdminId,
        account_id: AccountId,
        secret: infraternal_sig::SecretKey,
    ) -> Self {
        Self {
            admin_id,
            account_id,
            secret,
        }
    }

    /// Generate a fresh key with random IDs.
    ///
    /// # Errors
    ///
    /// [`SignError::Failed`] when the OS random source fails.
    pub fn generate(account_id: AccountId) -> Result<Self, SignError> {
        let secret = infraternal_sig::SecretKey::generate().map_err(|_| SignError::Failed)?;
        let admin_id = AdminId::random().map_err(|_| SignError::Failed)?;
        Ok(Self::new(admin_id, account_id, secret))
    }

    /// The roster record for this key.
    #[must_use]
    pub fn record(&self) -> AdminRecord {
        AdminRecord {
            admin_id: self.admin_id,
            account_id: self.account_id,
            key: self.public_key(),
        }
    }
}

/// Signs directly with the in-memory key.
impl AdminSigner for LocalAdminKey {
    fn admin_id(&self) -> AdminId {
        self.admin_id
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

/// Generates in-memory keys; for tests and tools without a passkey.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalProvisioner;

/// In-memory provisioning: `unlock` always refuses, because nothing is
/// stored.
impl AdminKeyProvisioner for LocalProvisioner {
    type Signer = LocalAdminKey;

    fn provision(&self, account: AccountId) -> Result<(AdminRecord, LocalAdminKey), SignError> {
        let key = LocalAdminKey::generate(account)?;
        Ok((key.record(), key))
    }

    fn unlock(&self, _admin_id: AdminId) -> Result<LocalAdminKey, SignError> {
        Err(SignError::Locked)
    }
}
