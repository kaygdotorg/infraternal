//! Where a Secrets host learns which account create keys it trusts (#830, D434, D491).
//!
//! Every vault create on a host must carry a statement signed by the account's create key
//! (`contracts/secrets-create.md`, built in [`crate::create_admission`]). The host checks that
//! signature against a key it **pinned** for the account, never against a key the request brings,
//! and builds the statement from its own roster genesis digest and its own installation ID. This
//! module is the seam those three values come through ([`CreateKeySource`], section 8 of the
//! contract), the default that pins nothing ([`NoCreateKeys`]), and the parsed form a pin is kept
//! in ([`PinnedCreateKey`]).
//!
//! # Fail closed
//!
//! Until the roster carries a `SecretsCreate` delegation per account (slice S5, after JU5F and the
//! genesis signer, D-M4), every host uses [`NoCreateKeys`]: no pin, no genesis, no host ID, so
//! every `secrets.vault.owner_create` is refused (`no_create_key`) and no remote create can
//! succeed. The server's word is never a source (D491): no action, setting or request field sets a
//! pin.
//!
//! # Parsed once
//!
//! A source hands out an [`Arc<PinnedCreateKey>`], already parsed: the Ed25519 half decompressed and
//! checked, the ML-DSA half loaded, and the short form hashed. A source keeps it and gives the same
//! handle to every request, so an admit never parses key bytes again; only the signature is new
//! work.
//!
//! # The commit re-check
//!
//! A create is admitted once and committed up to about 240 s later. Under the store's write lock,
//! the commit asks the source again whether the account still pins the same key and the genesis is
//! the same ([`CreateOrigin::still_pinned`]), so a key replaced or removed in between voids the
//! create (`pin_changed`).

use crate::create_statement::{
    CreateError, CreatePublicKey, GENESIS_DIGEST_BYTES, STATEMENT_BYTES, labels,
};
use infraternal_sig::{PublicKey, Signature};
use std::sync::Arc;

/// Tells a Secrets host which create key each account has pinned, and the two host values every
/// create statement names: the roster genesis digest and this host's installation ID.
///
/// Implementations answer from memory and never block: they are read on every admit and, under
/// the store's write lock, at every create commit. They are [`NoCreateKeys`] (the default, until
/// slice S5), the agent's view of the verified roster (S5, not built), and test sources.
pub trait CreateKeySource: Send + Sync {
    /// The create key pinned for `account` (16 raw bytes) at this host's verified roster
    /// generation, already parsed; `None` when the account has no pin.
    fn pinned(&self, account: &[u8; 16]) -> Option<Arc<PinnedCreateKey>>;

    /// The SHA-512 genesis digest of the roster this host verified; `None` when it has none.
    fn genesis_digest(&self) -> Option<[u8; GENESIS_DIGEST_BYTES]>;

    /// This host's installation ID in that roster; `None` when it has none.
    fn host_id(&self) -> Option<[u8; 16]>;
}

/// The create key source every host has until the roster pins create keys (slice S5): it pins
/// nothing and knows no genesis or host ID, so every create is refused (`no_create_key`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCreateKeys;

impl CreateKeySource for NoCreateKeys {
    /// Always `None`: there is no pin to read yet.
    fn pinned(&self, _account: &[u8; 16]) -> Option<Arc<PinnedCreateKey>> {
        None
    }

    /// Always `None`: without a verified roster there is no genesis to sign over.
    fn genesis_digest(&self) -> Option<[u8; GENESIS_DIGEST_BYTES]> {
        None
    }

    /// Always `None`: without a verified roster there is no installation ID.
    fn host_id(&self) -> Option<[u8; 16]> {
        None
    }
}

/// An account's create key as a host pins it: parsed once, ready for repeated verification
/// (D434 composite, ML-DSA-65 + Ed25519, both halves checked).
pub struct PinnedCreateKey {
    /// The parsed key; its Ed25519 half was checked canonical and not of small order.
    key: PublicKey,
    /// The key's short form (U5 contract section 6): SHA-256 of the raw 1,984 bytes.
    sha256: [u8; 32],
}

impl std::fmt::Debug for PinnedCreateKey {
    /// Names the key by its short form only.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut hex = [0u8; 64];
        let hex = base16ct::lower::encode_str(&self.sha256, &mut hex).unwrap_or_default();
        write!(formatter, "PinnedCreateKey(sha256:{hex})")
    }
}

impl PinnedCreateKey {
    /// Parses `key` for pinning. A source calls this once per pin and keeps the result.
    ///
    /// # Errors
    /// [`CreateError::Malformed`] when the key does not parse; a [`CreatePublicKey`] was already
    /// checked, so this only guards the type's invariant.
    pub fn new(key: &CreatePublicKey) -> Result<Self, CreateError> {
        let parsed = PublicKey::from_bytes(key.as_bytes()).map_err(|_| CreateError::Malformed)?;
        Ok(Self {
            key: parsed,
            sha256: key.sha256(),
        })
    }

    /// The key's short form, which an admission records so the commit can tell whether the pin
    /// changed.
    #[must_use]
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Checks `signature` over the 156 statement bytes the host built, under
    /// [`labels::CREATE_CONTEXT`]. Both halves must verify; the Ed25519 half strictly.
    ///
    /// # Errors
    /// [`CreateError::BadSignature`] when either half fails: another statement, context or signer.
    pub fn verify(
        &self,
        statement: &[u8; STATEMENT_BYTES],
        signature: &Signature,
    ) -> Result<(), CreateError> {
        self.key
            .verify(labels::CREATE_CONTEXT, statement, signature)
            .map_err(|_| CreateError::BadSignature)
    }
}

/// What a create commit must still find true, carried from the admission to the store
/// ([`crate::store::ProvenWrite`]): which account admitted it, the short form of the key that
/// account had pinned, and the genesis the statement named, with the source to ask again.
///
/// Only the plugin makes one, from an admission whose signature verified; a proven write without
/// one is not a create and cannot make a vault.
#[derive(Clone)]
pub struct CreateOrigin {
    /// The account whose create key signed the admitted statement.
    account: [u8; 16],
    /// The short form of the key pinned for that account at the admit.
    pin_sha256: [u8; 32],
    /// The genesis digest the admitted statement named.
    genesis_digest: [u8; GENESIS_DIGEST_BYTES],
    /// The host's create key source at the time of the commit.
    keys: Arc<dyn CreateKeySource>,
}

impl std::fmt::Debug for CreateOrigin {
    /// Leaves out the source, which has no useful text form.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreateOrigin")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl CreateOrigin {
    /// The origin of an admitted create: the account, the short form of its pinned key and the
    /// genesis, all as the admission recorded them, and the source the commit asks again.
    pub(crate) fn new(
        account: [u8; 16],
        pin_sha256: [u8; 32],
        genesis_digest: [u8; GENESIS_DIGEST_BYTES],
        keys: Arc<dyn CreateKeySource>,
    ) -> Self {
        Self {
            account,
            pin_sha256,
            genesis_digest,
            keys,
        }
    }

    /// The same, for store-level tests that commit without the action layer.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn for_tests(
        account: [u8; 16],
        pin_sha256: [u8; 32],
        genesis_digest: [u8; GENESIS_DIGEST_BYTES],
        keys: Arc<dyn CreateKeySource>,
    ) -> Self {
        Self::new(account, pin_sha256, genesis_digest, keys)
    }

    /// Whether the create may still commit (contract section 6): the account still pins a key
    /// whose short form is the admitted one, and the host's genesis is still the admitted one.
    /// `false` is the `pin_changed` refusal. The commit calls this under the store's write lock.
    #[must_use]
    pub fn still_pinned(&self) -> bool {
        let pin_holds = self
            .keys
            .pinned(&self.account)
            .is_some_and(|pin| *pin.sha256() == self.pin_sha256);
        pin_holds && self.keys.genesis_digest() == Some(self.genesis_digest)
    }
}
