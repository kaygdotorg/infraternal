//! Personal vault unlock via passkey PRF, recovery words, and trusted-device approval (#609, Task 3).
//!
//! This module implements the client-side key hierarchy and untrusted-server
//! trusted-device approval protocol for Secrets:
//!
//! 1. **Account DEK (`AccountDek`)**: the 32-byte key already protected by the
//!    existing `contracts/keywrap.md` envelopes (`infraternal/keywrap/v1|<user_id>|passkey`
//!    and `infraternal/keywrap/v1|<user_id>|recovery`).
//! 2. **Personal vault key wrap (`VaultKeyWrap`)**: wraps a vault's random 32-byte
//!    [`VaultKey`] under `AccountDek` via HKDF-SHA256 + AES-256-GCM, binding
//!    `user_id`, `vault_id`, and `account_key_binding`. Account recovery restores
//!    the same `AccountDek`, which unwraps the exact same `VaultKey` and
//!    `account_key_binding`.
//! 3. **Non-PRF trusted-device approval (`VaultUnlockSession`)**: when a
//!    device's passkey signs in without returning PRF, the vault stays locked.
//!    The requester and an already-unlocked trusted device run a 4-message
//!    commit-then-reveal short authentication string (SAS) key exchange:
//!    (1) requester commits to its ephemeral P-256 public key (`req_pub_commitment`)
//!    without revealing `req_pub`; (2) trusted device locks the commitment and
//!    sends `app_pub`; (3) requester locks `app_pub` once and reveals `(req_pub, commit_nonce)`;
//!    (4) trusted device verifies the commitment, and both screens show the same
//!    3 English match words derived from the full transcript. Only after the user
//!    confirms the match words on both devices and taps a fresh passkey does the
//!    trusted device encrypt `AccountDek` under the SAS-authenticated ECDH key.
//!    The server sees only ciphertext and has at most one `1 / 2^33` guess.

/// Unlocking a signed-in device by scanning its QR code with an unlocked one.
pub mod qr;
/// The server's table of open QR unlock requests.
pub mod relay;

use crate::envelope::{
    VaultEnvelope, VaultId, VaultKey, account_key_binding, verify_and_open_vault_envelope,
};
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use rand::Rng as _;
use ring::{
    agreement,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED, EcdsaKeyPair, UnparsedPublicKey as SigUnparsedPublicKey},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Exact byte length of an account DEK or device-bound key.
pub const KEY_BYTES: usize = 32;
/// Exact byte length of a key-wrap HKDF salt.
pub const WRAP_SALT_BYTES: usize = 32;
/// Exact byte length of an AES-256-GCM nonce.
pub const WRAP_NONCE_BYTES: usize = 12;
/// Exact byte length of a wrapped 32-byte key + 16-byte GCM authentication tag.
pub const WRAP_CIPHERTEXT_BYTES: usize = 48;
/// Exact byte length of an uncompressed SEC1 P-256 public key (`0x04 || X || Y`).
pub const P256_PUBLIC_KEY_BYTES: usize = 65;
/// Exact byte length of a fixed-width ECDSA P-256 signature (`r || s`).
pub const P256_SIGNATURE_BYTES: usize = 64;
/// Exact byte length of the random commitment blinding nonce in commit-then-reveal SAS.
pub const COMMIT_NONCE_BYTES: usize = 32;
/// Exact byte length of the SHA-256 commitment over `req_pub` and `commit_nonce`.
pub const COMMITMENT_BYTES: usize = 32;
/// Number of English words derived from the approval transcript for visual comparison (#580).
pub const UNLOCK_MATCH_WORD_COUNT: usize = 3;
/// Default lifetime in seconds for a pending trusted-device unlock request (10 minutes).
pub const UNLOCK_APPROVAL_LIFETIME_SECS: i64 = 600;
/// Maximum allowed clock skew in seconds when validating a requester's `expires_at` on the approver.
pub const UNLOCK_CLOCK_SKEW_SECS: i64 = 60;

/// Kind of existing `contracts/keywrap.md` envelope used to unwrap an [`AccountDek`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountWrapKind {
    /// Passkey `WebAuthn` PRF output (`infraternal/keywrap/v1|<user_id>|passkey`).
    Passkey,
    /// Account recovery secret (`infraternal/keywrap/v1|<user_id>|recovery`).
    Recovery,
}

impl AccountWrapKind {
    /// Returns the exact domain label used in `contracts/keywrap.md`.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::Recovery => "recovery",
        }
    }
}

/// Errors returned during vault unlock, key unwrapping, or trusted-device approval.
///
/// Error messages never include PRF outputs, recovery words, DEKs, vault keys,
/// or plaintext vault contents.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnlockError {
    /// The client has not unlocked its account key yet (for example, passkey lacks PRF).
    #[error("vault is locked; passkey PRF or trusted-device approval is required")]
    Locked,
    /// A required identifier (user ID, device ID, request ID) failed format validation.
    #[error("malformed unlock identifier")]
    InvalidIdentifier,
    /// A base64url envelope field had invalid encoding, non-canonical spelling, or wrong length.
    #[error("invalid key-wrap field: {0}")]
    InvalidWrapField(&'static str),
    /// An uncompressed P-256 public key was malformed or failed curve validation.
    #[error("invalid P-256 public key")]
    InvalidPublicKey,
    /// The unlock approval request or grant has expired.
    #[error("unlock approval expired")]
    Expired,
    /// The unlock approval was denied or cancelled before completion.
    #[error("unlock approval was denied or cancelled")]
    Denied,
    /// The approval grant did not match the pending request's ID, user, or device.
    #[error("unlock approval grant does not match pending request")]
    RequestMismatch,
    /// The revealed requester public key and nonce did not match the earlier commitment.
    #[error("unlock key reveal did not match the earlier commitment")]
    CommitmentMismatch,
    /// Match words were not confirmed for both ephemeral public keys before approval or redemption.
    #[error("approval match words were not confirmed for this key exchange")]
    ApprovalNotConfirmed,
    /// The decrypted account DEK failed confirmation against an existing vault key wrap.
    #[error("received account key failed confirmation against existing vault wrap")]
    KeyConfirmationFailed,
    /// The unwrapped vault key does not match the expected `account_key_binding`.
    #[error("account key binding mismatch; refusing to accept substituted key")]
    KeyBindingMismatch,
    /// AES-256-GCM authentication or ECDH key agreement failed.
    #[error("key unwrap authentication failed")]
    AuthenticationFailed,
    /// Underlying cryptographic primitive failed unexpectedly.
    #[error("cryptographic operation failed")]
    CryptoFailed,
    /// The scanned text is not an unlock code of this app.
    #[error("this is not an unlock code")]
    InvalidQrCode,
    /// The session already holds the account key, so there is nothing to ask for.
    #[error("vault is already unlocked")]
    AlreadyUnlocked,
    /// The unlock code was made by the app of another server.
    #[error("the unlock code belongs to another server")]
    WrongServer,
    /// This device already approved the code.
    #[error("the unlock code was already used")]
    AlreadyUsed,
    /// Vault envelope verification failed after unwrapping the vault key.
    #[error("vault envelope verification failed: {0}")]
    Envelope(#[from] crate::envelope::EnvelopeError),
}

/// Thirty-two secret bytes in one place on the heap, wiped when dropped. Moving
/// it moves a pointer, so no copy of the bytes is left behind, and it is filled
/// in place. This matters in a browser, where freed memory and the stack stay
/// readable in the module's memory.
pub(crate) struct SecretBytes(Box<[u8; KEY_BYTES]>);

impl SecretBytes {
    /// Thirty-two zero bytes, to be filled in place.
    pub(crate) fn zeroed() -> Self {
        Self(Box::new([0u8; KEY_BYTES]))
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        let mut copy = Self::zeroed();
        copy.copy_from_slice(self.as_slice());
        copy
    }
}

impl std::ops::Deref for SecretBytes {
    type Target = [u8; KEY_BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for SecretBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A 32-byte account Data Encryption Key (`DEK`) from `contracts/keywrap.md`.
///
/// Held in one wiped place and redacted from `Debug` output.
#[derive(Clone)]
pub struct AccountDek(SecretBytes);

impl ZeroizeOnDrop for AccountDek {}

impl AccountDek {
    /// Takes raw 32-byte account DEK material. The argument is wiped; the caller
    /// wipes any copy of its own.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; KEY_BYTES]) -> Self {
        let mut key = SecretBytes::zeroed();
        key.copy_from_slice(&bytes);
        bytes.zeroize();
        Self(key)
    }

    /// Copies decrypted key material straight into its wiped place; `None` unless
    /// it is 32 bytes.
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != KEY_BYTES {
            return None;
        }
        let mut key = SecretBytes::zeroed();
        key.copy_from_slice(bytes);
        Some(Self(key))
    }

    /// Generates a fresh random 32-byte account DEK from the operating system.
    ///
    /// # Errors
    ///
    /// [`UnlockError::CryptoFailed`] if the operating system cannot supply
    /// random bytes. There is no weaker fallback.
    pub fn generate() -> Result<Self, UnlockError> {
        let mut key = SecretBytes::zeroed();
        crate::os_random::fill(key.as_mut_slice()).map_err(|_| UnlockError::CryptoFailed)?;
        Ok(Self(key))
    }

    /// Borrows the raw 32-byte DEK for local cryptographic operations.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for AccountDek {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccountDek([REDACTED])")
    }
}

/// A 32-byte local device-bound wrapping key (Keychain / Secure Enclave / non-extractable `WebCrypto`).
///
/// Zeroized automatically on drop and redacted from `Debug` output.
#[derive(Clone)]
pub struct DeviceBoundKey([u8; KEY_BYTES]);

impl Drop for DeviceBoundKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for DeviceBoundKey {}

impl DeviceBoundKey {
    /// Constructs a [`DeviceBoundKey`] from 32 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random 32-byte device-bound key for local sealing,
    /// from the operating system.
    ///
    /// # Errors
    ///
    /// [`UnlockError::CryptoFailed`] if the operating system cannot supply
    /// random bytes. There is no weaker fallback.
    pub fn generate() -> Result<Self, UnlockError> {
        let bytes =
            crate::os_random::array::<KEY_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;
        Ok(Self(bytes))
    }

    /// Borrows the raw 32-byte device-bound key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for DeviceBoundKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DeviceBoundKey([REDACTED])")
    }
}

/// Wire-compatible `contracts/keywrap.md` v1 envelope (`{ salt, nonce, ciphertext }`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountKeyWrap {
    /// 32-byte HKDF salt, canonical unpadded base64url.
    pub salt: String,
    /// 12-byte AES-256-GCM nonce, canonical unpadded base64url.
    pub nonce: String,
    /// 48-byte AES-256-GCM ciphertext (32-byte DEK + 16-byte tag), canonical unpadded base64url.
    pub ciphertext: String,
}

/// Wraps an [`AccountDek`] under `ikm` (passkey PRF output or recovery material) per `contracts/keywrap.md`.
///
/// # Errors
/// Returns [`UnlockError::InvalidIdentifier`] if `user_id` is invalid, or
/// [`UnlockError::CryptoFailed`] if key derivation or encryption fails.
pub fn wrap_account_dek(
    ikm: &[u8; KEY_BYTES],
    dek: &AccountDek,
    user_id: &str,
    kind: AccountWrapKind,
) -> Result<AccountKeyWrap, UnlockError> {
    validate_id(user_id)?;
    let salt =
        crate::os_random::array::<WRAP_SALT_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;
    let nonce_bytes =
        crate::os_random::array::<WRAP_NONCE_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;

    let info = format!("infraternal/keywrap/v1|{user_id}|{}", kind.as_str());
    let cipher = derived_cipher(&salt, ikm, info.as_bytes())?;

    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: dek.as_bytes(),
                aad: info.as_bytes(),
            },
        )
        .map_err(|_| UnlockError::CryptoFailed)?;

    Ok(AccountKeyWrap {
        salt: B64.encode(salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(&ciphertext),
    })
}

/// Unwraps an [`AccountDek`] from a `contracts/keywrap.md` v1 envelope.
///
/// # Errors
/// Returns [`UnlockError::InvalidIdentifier`], [`UnlockError::InvalidWrapField`],
/// or [`UnlockError::AuthenticationFailed`] if authentication fails.
pub fn unwrap_account_dek(
    ikm: &[u8; KEY_BYTES],
    wrap: &AccountKeyWrap,
    user_id: &str,
    kind: AccountWrapKind,
) -> Result<AccountDek, UnlockError> {
    validate_id(user_id)?;
    let salt: [u8; WRAP_SALT_BYTES] = decode_fixed_b64(&wrap.salt, "salt")?;
    let nonce_bytes: [u8; WRAP_NONCE_BYTES] = decode_fixed_b64(&wrap.nonce, "nonce")?;
    let ciphertext: [u8; WRAP_CIPHERTEXT_BYTES] = decode_fixed_b64(&wrap.ciphertext, "ciphertext")?;

    let info = format!("infraternal/keywrap/v1|{user_id}|{}", kind.as_str());
    let cipher = derived_cipher(&salt, ikm, info.as_bytes())?;

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: info.as_bytes(),
                },
            )
            .map_err(|_| UnlockError::AuthenticationFailed)?,
    );
    AccountDek::from_slice(&plaintext).ok_or(UnlockError::AuthenticationFailed)
}

/// Encrypted personal [`VaultKey`] wrapped under the account's [`AccountDek`].
///
/// Stored on the untrusted server alongside vault metadata. Binds `user_id`,
/// `vault_id`, and `account_key_binding` into AES-256-GCM AAD so the server
/// cannot substitute another vault's key wrap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultKeyWrap {
    /// Format version; must be `1`.
    pub version: u8,
    /// Opaque vault ID this wrap unlocks.
    pub vault_id: VaultId,
    /// Lowercase 64-hex SHA-256 key binding of the wrapped [`VaultKey`].
    pub account_key_binding: String,
    /// 32-byte HKDF salt, canonical unpadded base64url.
    pub salt: String,
    /// 12-byte AES-256-GCM nonce, canonical unpadded base64url.
    pub nonce: String,
    /// 48-byte AES-256-GCM ciphertext (32-byte `VaultKey` + 16-byte tag), canonical unpadded base64url.
    pub ciphertext: String,
}

/// Wraps a personal [`VaultKey`] under `account_dek` for `user_id` and `vault_id`.
///
/// # Errors
/// Returns [`UnlockError::InvalidIdentifier`] if `user_id` is invalid, or
/// [`UnlockError::CryptoFailed`] if encryption fails.
pub fn wrap_vault_key(
    account_dek: &AccountDek,
    user_id: &str,
    vault_id: &VaultId,
    vault_key: &VaultKey,
) -> Result<VaultKeyWrap, UnlockError> {
    validate_id(user_id)?;
    let binding = account_key_binding(vault_key);
    let salt =
        crate::os_random::array::<WRAP_SALT_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;
    let nonce_bytes =
        crate::os_random::array::<WRAP_NONCE_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;

    let info = format!(
        "infraternal/secrets/vault-wrap/v1|{user_id}|{}",
        vault_id.as_str()
    );
    let aad = format!("{info}|{binding}");
    let cipher = derived_cipher(&salt, account_dek.as_bytes(), info.as_bytes())?;

    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: vault_key.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| UnlockError::CryptoFailed)?;

    Ok(VaultKeyWrap {
        version: 1,
        vault_id: vault_id.clone(),
        account_key_binding: binding,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(&ciphertext),
    })
}

/// Unwraps a personal [`VaultKey`] and verifies its `account_key_binding`.
///
/// If `expected_binding` is provided (for example, pinned from a prior open or
/// verified against the vault envelope), any mismatch fails closed with
/// [`UnlockError::KeyBindingMismatch`].
///
/// # Errors
/// Returns [`UnlockError`] if the wrap is malformed, bound to another vault,
/// fails authentication, or has a mismatched `account_key_binding`.
pub fn unwrap_vault_key(
    account_dek: &AccountDek,
    user_id: &str,
    expected_vault_id: &VaultId,
    expected_binding: Option<&str>,
    wrap: &VaultKeyWrap,
) -> Result<VaultKey, UnlockError> {
    validate_id(user_id)?;
    if wrap.version != 1 {
        return Err(UnlockError::InvalidWrapField("version"));
    }
    if &wrap.vault_id != expected_vault_id {
        return Err(UnlockError::InvalidWrapField("vault_id"));
    }
    if let Some(expected) = expected_binding
        && wrap.account_key_binding != expected
    {
        return Err(UnlockError::KeyBindingMismatch);
    }

    let salt: [u8; WRAP_SALT_BYTES] = decode_fixed_b64(&wrap.salt, "salt")?;
    let nonce_bytes: [u8; WRAP_NONCE_BYTES] = decode_fixed_b64(&wrap.nonce, "nonce")?;
    let ciphertext: [u8; WRAP_CIPHERTEXT_BYTES] = decode_fixed_b64(&wrap.ciphertext, "ciphertext")?;

    let info = format!(
        "infraternal/secrets/vault-wrap/v1|{user_id}|{}",
        expected_vault_id.as_str()
    );
    let aad = format!("{info}|{}", wrap.account_key_binding);
    let cipher = derived_cipher(&salt, account_dek.as_bytes(), info.as_bytes())?;

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| UnlockError::AuthenticationFailed)?,
    );
    let key_bytes: [u8; KEY_BYTES] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| UnlockError::AuthenticationFailed)?;

    let vault_key = VaultKey::from_bytes(key_bytes);
    let computed_binding = account_key_binding(&vault_key);
    if computed_binding != wrap.account_key_binding {
        return Err(UnlockError::KeyBindingMismatch);
    }
    if let Some(expected) = expected_binding
        && computed_binding != expected
    {
        return Err(UnlockError::KeyBindingMismatch);
    }
    Ok(vault_key)
}

/// Public request posted to the untrusted server by a signed-in device that lacks `WebAuthn` PRF.
///
/// Carries a SHA-256 commitment (`req_pub_commitment`) to the requester's ephemeral
/// P-256 public key and blinding nonce — never the raw public key — so the server
/// cannot learn `req_pub` before the approver fixes `app_pub`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingUnlockRequest {
    /// Random 256-bit request identifier (canonical unpadded base64url).
    pub request_id: String,
    /// Authenticated account UUID that owns both requester and trusted device.
    pub user_id: String,
    /// Opaque identifier of the device requesting vault unlock.
    pub device_id: String,
    /// Human-readable device label shown on the trusted device's approval screen.
    pub device_name: String,
    /// SHA-256 commitment to `(user_id, request_id, device_id, commit_nonce, req_pub)` (32 bytes, canonical base64url).
    pub req_pub_commitment: String,
    /// Creation timestamp in Unix seconds.
    pub created_at: i64,
    /// Inclusive expiry timestamp in Unix seconds.
    pub expires_at: i64,
    /// Optional ECDSA P-256 signature by the requester's enrolled device key (64 bytes, canonical base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_signature: Option<String>,
}

/// Step 3 reveal message sent by the requester ONLY after locking the approver's ephemeral public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockKeyReveal {
    /// Matches [`PendingUnlockRequest::request_id`].
    pub request_id: String,
    /// Requester's ephemeral uncompressed P-256 public key (65 bytes, canonical unpadded base64url).
    pub requester_public_key: String,
    /// 32-byte random blinding nonce committed in [`PendingUnlockRequest::req_pub_commitment`].
    pub commit_nonce: String,
}

/// Computes the canonical SHA-256 commitment for step 1 of commit-then-reveal SAS.
///
/// `SHA256("infraternal/secrets/unlock-commit/v1\0" || user_id || "\0" || request_id || "\0" || device_id || "\0" || commit_nonce || "\0" || req_pub)`
///
/// # Errors
/// Returns [`UnlockError`] if any identifier is malformed.
pub fn compute_unlock_commitment(
    user_id: &str,
    request_id: &str,
    device_id: &str,
    commit_nonce: &[u8; COMMIT_NONCE_BYTES],
    req_pub: &[u8; P256_PUBLIC_KEY_BYTES],
) -> Result<[u8; COMMITMENT_BYTES], UnlockError> {
    validate_id(user_id)?;
    validate_id(device_id)?;
    let _req_id: [u8; 32] = decode_fixed_b64(request_id, "request_id")?;
    let digest = Sha256::new()
        .chain_update(b"infraternal/secrets/unlock-commit/v1\0")
        .chain_update(user_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(request_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(device_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(commit_nonce)
        .chain_update(b"\0")
        .chain_update(req_pub)
        .finalize();
    let mut out = [0u8; COMMITMENT_BYTES];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Derives three English match words from the full commit-then-reveal transcript (#580, #609).
///
/// Verifies that `req_pub_commitment` matches `(user_id, request_id, device_id, commit_nonce, req_pub)`
/// before deriving the 33-bit word index from
/// `SHA256("infraternal/secrets/unlock-match-words/v1\0" || user_id || "\0" || request_id || "\0" || device_id || "\0" || commit || "\0" || req_pub || "\0" || app_pub || "\0" || commit_nonce)`.
///
/// # Errors
/// Returns [`UnlockError::CommitmentMismatch`] if the commitment does not match,
/// or [`UnlockError`] if any identifier or field is malformed.
pub fn unlock_match_words(
    user_id: &str,
    request_id: &str,
    device_id: &str,
    req_pub_commitment: &str,
    requester_public_key: &str,
    approver_public_key: &str,
    commit_nonce: &str,
) -> Result<[&'static str; UNLOCK_MATCH_WORD_COUNT], UnlockError> {
    validate_id(user_id)?;
    validate_id(device_id)?;
    let _req_id: [u8; 32] = decode_fixed_b64(request_id, "request_id")?;
    let commit_bytes: [u8; COMMITMENT_BYTES] =
        decode_fixed_b64(req_pub_commitment, "req_pub_commitment")?;
    let req_pub: [u8; P256_PUBLIC_KEY_BYTES] =
        decode_fixed_b64(requester_public_key, "requester_public_key")?;
    let app_pub: [u8; P256_PUBLIC_KEY_BYTES] =
        decode_fixed_b64(approver_public_key, "approver_public_key")?;
    let nonce_bytes: [u8; COMMIT_NONCE_BYTES] = decode_fixed_b64(commit_nonce, "commit_nonce")?;

    let expected_commit =
        compute_unlock_commitment(user_id, request_id, device_id, &nonce_bytes, &req_pub)?;
    let diff = expected_commit
        .iter()
        .zip(commit_bytes.iter())
        .fold(0u8, |acc, (left, right)| acc | (left ^ right));
    if diff != 0 {
        return Err(UnlockError::CommitmentMismatch);
    }

    let digest = Sha256::new()
        .chain_update(b"infraternal/secrets/unlock-match-words/v1\0")
        .chain_update(user_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(request_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(device_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(commit_bytes)
        .chain_update(b"\0")
        .chain_update(req_pub)
        .chain_update(b"\0")
        .chain_update(app_pub)
        .chain_update(b"\0")
        .chain_update(nonce_bytes)
        .finalize();

    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    let bits = u64::from_be_bytes(head);
    let list = bip39::Language::English.word_list();
    let mut shift = u64::BITS;
    Ok(std::array::from_fn(|_| {
        shift -= 11;
        let index = usize::try_from((bits >> shift) & 0x7ff).unwrap_or_default();
        list.get(index).copied().unwrap_or_default()
    }))
}

/// Verifies the optional enrolled P-256 device signature on a [`PendingUnlockRequest`].
///
/// # Errors
/// Returns [`UnlockError::AuthenticationFailed`] if the signature is missing or invalid.
pub fn verify_pending_request_signature(
    pending: &PendingUnlockRequest,
    enrolled_device_public_key: &[u8],
) -> Result<(), UnlockError> {
    let Some(ref sig_b64) = pending.device_signature else {
        return Err(UnlockError::AuthenticationFailed);
    };
    let sig_bytes: [u8; P256_SIGNATURE_BYTES] = decode_fixed_b64(sig_b64, "device_signature")?;
    let payload = pending_request_signature_payload(pending);
    let verifier = SigUnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, enrolled_device_public_key);
    verifier
        .verify(payload.as_bytes(), &sig_bytes)
        .map_err(|_| UnlockError::AuthenticationFailed)
}

/// Encrypted approval payload uploaded by a trusted device after a fresh passkey tap.
///
/// The untrusted server relays this payload without ever seeing [`AccountDek`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedUnlockGrant {
    /// Matches [`PendingUnlockRequest::request_id`].
    pub request_id: String,
    /// Matches [`PendingUnlockRequest::user_id`].
    pub user_id: String,
    /// Matches [`PendingUnlockRequest::device_id`].
    pub device_id: String,
    /// Identifier of the trusted device that approved this request.
    pub approver_device_id: String,
    /// Approver's ephemeral uncompressed P-256 public key (65 bytes, canonical unpadded base64url).
    pub approver_public_key: String,
    /// 12-byte AES-256-GCM nonce (canonical unpadded base64url).
    pub nonce: String,
    /// 48-byte AES-256-GCM ciphertext of [`AccountDek`] (canonical unpadded base64url).
    pub ciphertext: String,
    /// Approval timestamp in Unix seconds.
    pub approved_at: i64,
    /// Inclusive expiry timestamp in Unix seconds.
    pub expires_at: i64,
}

/// Client-side state for a single pending trusted-device unlock request.
///
/// Holds the requester's ephemeral P-256 private key and commitment nonce in
/// memory only; completing or dropping the request consumes and discards them.
/// Follows commit-then-reveal SAS: step 1 sends only `req_pub_commitment`,
/// step 3 locks `approver_public_key` once and reveals `(req_pub, commit_nonce)`.
pub struct PendingUnlockClient {
    request: PendingUnlockRequest,
    requester_public_key: String,
    requester_public_key_bytes: [u8; P256_PUBLIC_KEY_BYTES],
    commit_nonce: Zeroizing<[u8; COMMIT_NONCE_BYTES]>,
    private_key: agreement::EphemeralPrivateKey,
    locked_approver_public_key: Option<String>,
    expected_match_words: Option<[&'static str; UNLOCK_MATCH_WORD_COUNT]>,
    words_confirmed: bool,
}

impl std::fmt::Debug for PendingUnlockClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingUnlockClient")
            .field("request_id", &self.request.request_id)
            .field("device_id", &self.request.device_id)
            .field(
                "approver_locked",
                &self.locked_approver_public_key.is_some(),
            )
            .field("words_confirmed", &self.words_confirmed)
            .field("private_key", &"[REDACTED]")
            .field("commit_nonce", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl PendingUnlockClient {
    /// Starts a new trusted-device unlock request for a signed-in device without PRF.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidIdentifier`] if any identifier or label is
    /// malformed, or [`UnlockError::CryptoFailed`] if P-256 key generation fails.
    pub fn start(
        user_id: &str,
        device_id: &str,
        device_name: &str,
        now: i64,
    ) -> Result<Self, UnlockError> {
        Self::start_signed(user_id, device_id, device_name, None, now)
    }

    /// Starts a new trusted-device unlock request, optionally signing it with an enrolled P-256 device key.
    ///
    /// Sends only `req_pub_commitment` in [`PendingUnlockRequest`]; the raw
    /// ephemeral public key and blinding nonce stay local until step 3.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidIdentifier`] if any identifier or label is
    /// malformed, or [`UnlockError::CryptoFailed`] if key generation or signing fails.
    pub fn start_signed(
        user_id: &str,
        device_id: &str,
        device_name: &str,
        enrolled_device_key: Option<&EcdsaKeyPair>,
        now: i64,
    ) -> Result<Self, UnlockError> {
        validate_id(user_id)?;
        validate_id(device_id)?;
        validate_device_name(device_name)?;

        let rng = SystemRandom::new();
        let private_key = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
            .map_err(|_| UnlockError::CryptoFailed)?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| UnlockError::CryptoFailed)?;
        let requester_public_key_bytes: [u8; P256_PUBLIC_KEY_BYTES] = public_key
            .as_ref()
            .try_into()
            .map_err(|_| UnlockError::InvalidPublicKey)?;
        let requester_public_key = B64.encode(requester_public_key_bytes);

        let mut req_id_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut req_id_bytes);
        let commit_nonce = crate::os_random::array::<COMMIT_NONCE_BYTES>()
            .map_err(|_| UnlockError::CryptoFailed)?;
        let request_id = B64.encode(req_id_bytes);
        let commit_bytes = compute_unlock_commitment(
            user_id,
            &request_id,
            device_id,
            &commit_nonce,
            &requester_public_key_bytes,
        )?;

        let mut request = PendingUnlockRequest {
            request_id,
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
            device_name: device_name.to_owned(),
            req_pub_commitment: B64.encode(commit_bytes),
            created_at: now,
            expires_at: now.saturating_add(UNLOCK_APPROVAL_LIFETIME_SECS),
            device_signature: None,
        };
        if let Some(key_pair) = enrolled_device_key {
            let payload = pending_request_signature_payload(&request);
            let sig = key_pair
                .sign(&rng, payload.as_bytes())
                .map_err(|_| UnlockError::CryptoFailed)?;
            if sig.as_ref().len() != P256_SIGNATURE_BYTES {
                return Err(UnlockError::CryptoFailed);
            }
            request.device_signature = Some(B64.encode(sig.as_ref()));
        }
        Ok(Self {
            request,
            requester_public_key,
            requester_public_key_bytes,
            commit_nonce: Zeroizing::new(commit_nonce),
            private_key,
            locked_approver_public_key: None,
            expected_match_words: None,
            words_confirmed: false,
        })
    }

    /// Returns the public [`PendingUnlockRequest`] (carrying only `req_pub_commitment`, never `req_pub`).
    #[must_use]
    pub const fn public_request(&self) -> &PendingUnlockRequest {
        &self.request
    }

    /// Step 3: locks `approver_public_key` once, reveals `(req_pub, commit_nonce)`, and computes the 3 words to display.
    ///
    /// Refuses a second or changed `approver_public_key`. Calling this displays
    /// the words to the user; it does NOT mark them confirmed yet.
    ///
    /// # Errors
    /// Returns [`UnlockError::RequestMismatch`] if an approver key was already locked,
    /// or [`UnlockError`] if `approver_public_key` is malformed.
    pub fn accept_approver_public_key(
        &mut self,
        approver_public_key: &str,
    ) -> Result<(UnlockKeyReveal, [&'static str; UNLOCK_MATCH_WORD_COUNT]), UnlockError> {
        if self.locked_approver_public_key.is_some() {
            return Err(UnlockError::RequestMismatch);
        }
        let commit_nonce_b64 = B64.encode(*self.commit_nonce);
        let words = unlock_match_words(
            &self.request.user_id,
            &self.request.request_id,
            &self.request.device_id,
            &self.request.req_pub_commitment,
            &self.requester_public_key,
            approver_public_key,
            &commit_nonce_b64,
        )?;
        self.locked_approver_public_key = Some(approver_public_key.to_owned());
        self.expected_match_words = Some(words);
        self.words_confirmed = false;
        let reveal = UnlockKeyReveal {
            request_id: self.request.request_id.clone(),
            requester_public_key: self.requester_public_key.clone(),
            commit_nonce: commit_nonce_b64,
        };
        Ok((reveal, words))
    }

    /// Records explicit user confirmation of the displayed match words on the requester.
    ///
    /// # Errors
    /// Returns [`UnlockError::ApprovalNotConfirmed`] if no approver key has been
    /// locked yet or `confirmed_words` does not match the displayed words.
    pub fn confirm_match_words(
        &mut self,
        confirmed_words: [&str; UNLOCK_MATCH_WORD_COUNT],
    ) -> Result<(), UnlockError> {
        let Some(expected) = self.expected_match_words else {
            return Err(UnlockError::ApprovalNotConfirmed);
        };
        if confirmed_words != expected {
            return Err(UnlockError::ApprovalNotConfirmed);
        }
        self.words_confirmed = true;
        Ok(())
    }

    /// Consumes this pending request and decrypts [`AccountDek`] from an [`ApprovedUnlockGrant`].
    ///
    /// Verifies that the user explicitly confirmed the match words, that
    /// `grant.approver_public_key` matches the locked approver key, and checks
    /// request ID, user ID, device ID, expiry, and ECDH+AES-256-GCM authentication.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if match words were not confirmed, or if the grant
    /// is expired, mismatched, malformed, or fails authenticated decryption.
    pub fn complete(
        self,
        grant: &ApprovedUnlockGrant,
        now: i64,
    ) -> Result<AccountDek, UnlockError> {
        if now > self.request.expires_at || now > grant.expires_at {
            return Err(UnlockError::Expired);
        }
        if grant.request_id != self.request.request_id
            || grant.user_id != self.request.user_id
            || grant.device_id != self.request.device_id
            || grant.expires_at != self.request.expires_at
        {
            return Err(UnlockError::RequestMismatch);
        }
        if !self.words_confirmed
            || self.locked_approver_public_key.as_deref()
                != Some(grant.approver_public_key.as_str())
        {
            return Err(UnlockError::ApprovalNotConfirmed);
        }
        validate_id(&grant.approver_device_id)?;

        let req_pub = self.requester_public_key_bytes;
        let app_pub: [u8; P256_PUBLIC_KEY_BYTES] =
            decode_fixed_b64(&grant.approver_public_key, "approver_public_key")?;
        let nonce_bytes: [u8; WRAP_NONCE_BYTES] = decode_fixed_b64(&grant.nonce, "nonce")?;
        let ciphertext: [u8; WRAP_CIPHERTEXT_BYTES] =
            decode_fixed_b64(&grant.ciphertext, "ciphertext")?;

        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &app_pub);
        let mut transport_key =
            agreement::agree_ephemeral(self.private_key, &peer, |shared_secret| {
                derive_approval_transport_key(
                    shared_secret,
                    &req_pub,
                    &app_pub,
                    &grant.user_id,
                    &grant.request_id,
                    &grant.device_id,
                )
            })
            .map_err(|_| UnlockError::AuthenticationFailed)??;

        let aad = approval_aad(
            &grant.user_id,
            &grant.request_id,
            &grant.device_id,
            &grant.approver_device_id,
            grant.approved_at,
            grant.expires_at,
        );
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(transport_key));
        transport_key.zeroize();

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(nonce_bytes),
                    Payload {
                        msg: &ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| UnlockError::AuthenticationFailed)?,
        );
        AccountDek::from_slice(&plaintext).ok_or(UnlockError::AuthenticationFailed)
    }
}

/// Step 2 trusted-device state holding the locked commitment and the approver's ephemeral P-256 key.
///
/// The approver sends [`Self::approver_public_key`] to the requester and waits
/// for the single [`UnlockKeyReveal`]. Calling [`Self::verify_reveal`] consumes
/// this offer so a second or changed reveal is impossible.
pub struct PendingApprovalOffer {
    pending: PendingUnlockRequest,
    approver_device_id: String,
    approver_private_key: agreement::EphemeralPrivateKey,
    approver_public_key_bytes: [u8; P256_PUBLIC_KEY_BYTES],
    approver_public_key: String,
}

impl std::fmt::Debug for PendingApprovalOffer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingApprovalOffer")
            .field("request_id", &self.pending.request_id)
            .field("approver_device_id", &self.approver_device_id)
            .field("approver_public_key", &self.approver_public_key)
            .field("approver_private_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl PendingApprovalOffer {
    /// Returns the approver's ephemeral P-256 public key (canonical base64url) for step 2.
    #[must_use]
    pub fn approver_public_key(&self) -> &str {
        &self.approver_public_key
    }

    /// Step 4: consumes this offer, verifies `reveal` against `pending.req_pub_commitment`,
    /// and derives the three match words from the full transcript.
    ///
    /// Fails closed on expiry, request ID mismatch, or commitment mismatch,
    /// discarding the ephemeral private key so the server cannot retry.
    ///
    /// # Errors
    /// Returns [`UnlockError::Expired`], [`UnlockError::RequestMismatch`],
    /// [`UnlockError::CommitmentMismatch`], or [`UnlockError::InvalidWrapField`].
    pub fn verify_reveal(
        self,
        reveal: &UnlockKeyReveal,
        now: i64,
    ) -> Result<PendingApprovalConfirmation, UnlockError> {
        if now > self.pending.expires_at {
            return Err(UnlockError::Expired);
        }
        if reveal.request_id != self.pending.request_id {
            return Err(UnlockError::RequestMismatch);
        }
        let requester_public_key_bytes: [u8; P256_PUBLIC_KEY_BYTES] =
            decode_fixed_b64(&reveal.requester_public_key, "requester_public_key")?;
        let match_words = unlock_match_words(
            &self.pending.user_id,
            &self.pending.request_id,
            &self.pending.device_id,
            &self.pending.req_pub_commitment,
            &reveal.requester_public_key,
            &self.approver_public_key,
            &reveal.commit_nonce,
        )?;
        Ok(PendingApprovalConfirmation {
            pending: self.pending,
            requester_public_key_bytes,
            approver_device_id: self.approver_device_id,
            approver_private_key: self.approver_private_key,
            approver_public_key_bytes: self.approver_public_key_bytes,
            approver_public_key: self.approver_public_key,
            match_words,
        })
    }
}

/// Trusted-device confirmation state after commitment verification, holding the 3 match words.
///
/// The trusted device MUST show [`Self::match_words`] to the user, have the user
/// compare them with the requesting device's screen, and complete a fresh passkey
/// tap before calling [`Self::confirm_and_approve`].
pub struct PendingApprovalConfirmation {
    pending: PendingUnlockRequest,
    requester_public_key_bytes: [u8; P256_PUBLIC_KEY_BYTES],
    approver_device_id: String,
    approver_private_key: agreement::EphemeralPrivateKey,
    approver_public_key_bytes: [u8; P256_PUBLIC_KEY_BYTES],
    approver_public_key: String,
    match_words: [&'static str; UNLOCK_MATCH_WORD_COUNT],
}

impl std::fmt::Debug for PendingApprovalConfirmation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingApprovalConfirmation")
            .field("request_id", &self.pending.request_id)
            .field("approver_device_id", &self.approver_device_id)
            .field("approver_public_key", &self.approver_public_key)
            .field("match_words", &self.match_words)
            .field("approver_private_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl PendingApprovalConfirmation {
    /// Returns the approver's ephemeral P-256 public key (canonical base64url).
    #[must_use]
    pub fn approver_public_key(&self) -> &str {
        &self.approver_public_key
    }

    /// Returns the three match words derived from the full commit-then-reveal transcript.
    #[must_use]
    pub const fn match_words(&self) -> [&'static str; UNLOCK_MATCH_WORD_COUNT] {
        self.match_words
    }

    /// Confirms the user-verified match words and encrypts `account_dek` under the SAS-authenticated ECDH key.
    ///
    /// # Errors
    /// Returns [`UnlockError::ApprovalNotConfirmed`] if `confirmed_words` does not
    /// match [`Self::match_words`], [`UnlockError::Expired`] if expired, or
    /// [`UnlockError::CryptoFailed`] / [`UnlockError::InvalidPublicKey`] on crypto failure.
    pub fn confirm_and_approve(
        self,
        confirmed_words: [&str; UNLOCK_MATCH_WORD_COUNT],
        account_dek: &AccountDek,
        now: i64,
    ) -> Result<ApprovedUnlockGrant, UnlockError> {
        if confirmed_words != self.match_words {
            return Err(UnlockError::ApprovalNotConfirmed);
        }
        if now > self.pending.expires_at {
            return Err(UnlockError::Expired);
        }
        let req_pub = self.requester_public_key_bytes;
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &req_pub);
        let mut transport_key =
            agreement::agree_ephemeral(self.approver_private_key, &peer, |shared_secret| {
                derive_approval_transport_key(
                    shared_secret,
                    &req_pub,
                    &self.approver_public_key_bytes,
                    &self.pending.user_id,
                    &self.pending.request_id,
                    &self.pending.device_id,
                )
            })
            .map_err(|_| UnlockError::InvalidPublicKey)??;

        let nonce_bytes =
            crate::os_random::array::<WRAP_NONCE_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;
        let aad = approval_aad(
            &self.pending.user_id,
            &self.pending.request_id,
            &self.pending.device_id,
            &self.approver_device_id,
            now,
            self.pending.expires_at,
        );
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(transport_key));
        transport_key.zeroize();

        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: account_dek.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| UnlockError::CryptoFailed)?;

        Ok(ApprovedUnlockGrant {
            request_id: self.pending.request_id,
            user_id: self.pending.user_id,
            device_id: self.pending.device_id,
            approver_device_id: self.approver_device_id,
            approver_public_key: self.approver_public_key,
            nonce: B64.encode(nonce_bytes),
            ciphertext: B64.encode(&ciphertext),
            approved_at: now,
            expires_at: self.pending.expires_at,
        })
    }
}

/// Step 2: locks `pending.req_pub_commitment` and generates the approver's ephemeral P-256 keypair.
///
/// If `enrolled_requester_public_key` is supplied (from the approver's own trusted
/// device record), verifies `pending.device_signature` before accepting the request.
/// Match words are not derived until step 4 ([`PendingApprovalOffer::verify_reveal`]).
///
/// # Errors
/// Returns [`UnlockError`] if the request is expired, malformed, or fails
/// enrolled-device signature verification.
pub fn prepare_unlock_approval(
    pending: &PendingUnlockRequest,
    approver_device_id: &str,
    enrolled_requester_public_key: Option<&[u8]>,
    now: i64,
) -> Result<PendingApprovalOffer, UnlockError> {
    if now > pending.expires_at
        || pending.created_at > pending.expires_at
        || pending.expires_at.saturating_sub(pending.created_at) > UNLOCK_APPROVAL_LIFETIME_SECS
        || pending.expires_at
            > now
                .saturating_add(UNLOCK_APPROVAL_LIFETIME_SECS)
                .saturating_add(UNLOCK_CLOCK_SKEW_SECS)
    {
        return Err(UnlockError::Expired);
    }
    validate_id(&pending.user_id)?;
    validate_id(&pending.device_id)?;
    validate_id(approver_device_id)?;
    if pending.device_id == approver_device_id {
        return Err(UnlockError::RequestMismatch);
    }
    validate_device_name(&pending.device_name)?;
    let _req_id: [u8; 32] = decode_fixed_b64(&pending.request_id, "request_id")?;
    let _commit: [u8; COMMITMENT_BYTES] =
        decode_fixed_b64(&pending.req_pub_commitment, "req_pub_commitment")?;

    if let Some(enrolled_pub) = enrolled_requester_public_key {
        verify_pending_request_signature(pending, enrolled_pub)?;
    }

    let rng = SystemRandom::new();
    let approver_private_key =
        agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
            .map_err(|_| UnlockError::CryptoFailed)?;
    let app_pub_raw = approver_private_key
        .compute_public_key()
        .map_err(|_| UnlockError::CryptoFailed)?;
    let approver_public_key_bytes: [u8; P256_PUBLIC_KEY_BYTES] = app_pub_raw
        .as_ref()
        .try_into()
        .map_err(|_| UnlockError::InvalidPublicKey)?;
    let approver_public_key = B64.encode(approver_public_key_bytes);

    Ok(PendingApprovalOffer {
        pending: pending.clone(),
        approver_device_id: approver_device_id.to_owned(),
        approver_private_key,
        approver_public_key_bytes,
        approver_public_key,
    })
}

/// Local device-bound seal stored on an approved non-PRF device for subsequent OS-verified unlocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLocalSeal {
    /// Format version; must be `1`.
    pub version: u8,
    /// Account UUID bound into AAD.
    pub user_id: String,
    /// Device ID bound into AAD.
    pub device_id: String,
    /// 32-byte HKDF salt, canonical unpadded base64url.
    pub salt: String,
    /// 12-byte AES-256-GCM nonce, canonical unpadded base64url.
    pub nonce: String,
    /// 48-byte AES-256-GCM ciphertext of [`AccountDek`], canonical unpadded base64url.
    pub ciphertext: String,
}

/// Seals `account_dek` under `device_key` so an approved device can unlock locally with OS user verification.
///
/// # Errors
/// Returns [`UnlockError::InvalidIdentifier`] or [`UnlockError::CryptoFailed`].
pub fn seal_account_dek_to_device(
    device_key: &DeviceBoundKey,
    account_dek: &AccountDek,
    user_id: &str,
    device_id: &str,
) -> Result<DeviceLocalSeal, UnlockError> {
    validate_id(user_id)?;
    validate_id(device_id)?;
    let salt =
        crate::os_random::array::<WRAP_SALT_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;
    let nonce_bytes =
        crate::os_random::array::<WRAP_NONCE_BYTES>().map_err(|_| UnlockError::CryptoFailed)?;

    let info = format!("infraternal/secrets/device-seal/v1|{user_id}|{device_id}");
    let cipher = derived_cipher(&salt, device_key.as_bytes(), info.as_bytes())?;

    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: account_dek.as_bytes(),
                aad: info.as_bytes(),
            },
        )
        .map_err(|_| UnlockError::CryptoFailed)?;

    Ok(DeviceLocalSeal {
        version: 1,
        user_id: user_id.to_owned(),
        device_id: device_id.to_owned(),
        salt: B64.encode(salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(&ciphertext),
    })
}

/// Unseals an [`AccountDek`] from a [`DeviceLocalSeal`] after local OS user verification.
///
/// # Errors
/// Returns [`UnlockError`] if the seal is malformed, bound to another user or
/// device, or fails AES-256-GCM authentication.
pub fn unseal_account_dek_from_device(
    device_key: &DeviceBoundKey,
    seal: &DeviceLocalSeal,
    expected_user_id: &str,
    expected_device_id: &str,
) -> Result<AccountDek, UnlockError> {
    validate_id(expected_user_id)?;
    validate_id(expected_device_id)?;
    if seal.version != 1 {
        return Err(UnlockError::InvalidWrapField("version"));
    }
    if seal.user_id != expected_user_id || seal.device_id != expected_device_id {
        return Err(UnlockError::RequestMismatch);
    }

    let salt: [u8; WRAP_SALT_BYTES] = decode_fixed_b64(&seal.salt, "salt")?;
    let nonce_bytes: [u8; WRAP_NONCE_BYTES] = decode_fixed_b64(&seal.nonce, "nonce")?;
    let ciphertext: [u8; WRAP_CIPHERTEXT_BYTES] = decode_fixed_b64(&seal.ciphertext, "ciphertext")?;

    let info =
        format!("infraternal/secrets/device-seal/v1|{expected_user_id}|{expected_device_id}");
    let cipher = derived_cipher(&salt, device_key.as_bytes(), info.as_bytes())?;

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: info.as_bytes(),
                },
            )
            .map_err(|_| UnlockError::AuthenticationFailed)?,
    );
    AccountDek::from_slice(&plaintext).ok_or(UnlockError::AuthenticationFailed)
}

/// Client-side vault unlock session enforcing that locked clients cannot open vaults.
///
/// Mirrors the five UI states (`passkey`, `unavailable`, `waiting`, `trusted`, `approved`):
/// a session without PRF stays [`VaultSessionState::LockedNoPrf`] until a trusted
/// device approves and delivers the encrypted [`AccountDek`].
pub struct VaultUnlockSession {
    user_id: String,
    device_id: String,
    state: VaultSessionState,
    /// Checks and approves other devices' QR requests. It outlives locking, so a
    /// code stays used.
    qr_approver: qr::QrApprover,
}

/// Observable non-secret lock state of a [`VaultUnlockSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultLockState {
    /// Signed in, awaiting passkey PRF assertion.
    LockedAwaitingPasskey,
    /// Passkey signed in without PRF; must request trusted-device approval or try another passkey.
    LockedNoPrf,
    /// Waiting for an already-trusted device to approve this request.
    WaitingForApproval,
    /// Account DEK is unlocked in memory and ready to unwrap personal vaults.
    Unlocked,
}

/// Internal state carrying secret material only while unlocked or awaiting ECDH completion.
enum VaultSessionState {
    /// Signed in, awaiting passkey PRF assertion.
    LockedAwaitingPasskey,
    /// Signed in without PRF; holds no key material.
    LockedNoPrf,
    /// Waiting for a trusted device to approve `pending`.
    WaitingForApproval(Box<PendingUnlockClient>),
    /// Showing a QR code and waiting for the phone that scans it.
    WaitingForQr(Box<qr::QrNewDevice>),
    /// Holds the unlocked [`AccountDek`] in memory.
    Unlocked(AccountDek),
}

impl std::fmt::Debug for VaultUnlockSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultUnlockSession")
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("state", &self.lock_state())
            .finish_non_exhaustive()
    }
}

impl VaultUnlockSession {
    /// Creates a new locked session awaiting passkey PRF unlock.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidIdentifier`] if `user_id` or `device_id` is invalid.
    pub fn new(user_id: &str, device_id: &str) -> Result<Self, UnlockError> {
        validate_id(user_id)?;
        validate_id(device_id)?;
        Ok(Self {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
            state: VaultSessionState::LockedAwaitingPasskey,
            qr_approver: qr::QrApprover::new(user_id, device_id)?,
        })
    }

    /// Returns the non-secret [`VaultLockState`] for UI rendering.
    #[must_use]
    pub const fn lock_state(&self) -> VaultLockState {
        match &self.state {
            VaultSessionState::LockedAwaitingPasskey => VaultLockState::LockedAwaitingPasskey,
            VaultSessionState::LockedNoPrf => VaultLockState::LockedNoPrf,
            VaultSessionState::WaitingForApproval(_) | VaultSessionState::WaitingForQr(_) => {
                VaultLockState::WaitingForApproval
            }
            VaultSessionState::Unlocked(_) => VaultLockState::Unlocked,
        }
    }

    /// Attempts unlock with an optional passkey PRF result and stored passkey wrap.
    ///
    /// If `prf_output` is `None` (the passkey signed in without PRF), transitions
    /// to [`VaultLockState::LockedNoPrf`] and returns [`UnlockError::Locked`].
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] when PRF is unavailable, or
    /// [`UnlockError::AuthenticationFailed`] if the PRF output cannot unwrap `wrap`.
    pub fn unlock_with_passkey_prf(
        &mut self,
        prf_output: Option<&[u8; KEY_BYTES]>,
        wrap: &AccountKeyWrap,
    ) -> Result<(), UnlockError> {
        let Some(prf) = prf_output else {
            self.state = VaultSessionState::LockedNoPrf;
            return Err(UnlockError::Locked);
        };
        let dek = unwrap_account_dek(prf, wrap, &self.user_id, AccountWrapKind::Passkey)?;
        self.state = VaultSessionState::Unlocked(dek);
        Ok(())
    }

    /// Unlocks using account recovery material and the stored recovery wrap.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if unwrapping the recovery envelope fails.
    pub fn unlock_with_recovery(
        &mut self,
        recovery_ikm: &[u8; KEY_BYTES],
        recovery_wrap: &AccountKeyWrap,
    ) -> Result<(), UnlockError> {
        let dek = unwrap_account_dek(
            recovery_ikm,
            recovery_wrap,
            &self.user_id,
            AccountWrapKind::Recovery,
        )?;
        self.state = VaultSessionState::Unlocked(dek);
        Ok(())
    }

    /// Unlocks on an already-approved non-PRF device using its local [`DeviceBoundKey`] and [`DeviceLocalSeal`].
    ///
    /// # Errors
    /// Returns [`UnlockError`] if local unsealing fails.
    pub fn unlock_with_device_seal(
        &mut self,
        device_key: &DeviceBoundKey,
        seal: &DeviceLocalSeal,
    ) -> Result<(), UnlockError> {
        let dek = unseal_account_dek_from_device(device_key, seal, &self.user_id, &self.device_id)?;
        self.state = VaultSessionState::Unlocked(dek);
        Ok(())
    }

    /// Starts a trusted-device approval request when PRF is unavailable.
    ///
    /// Returns the public [`PendingUnlockRequest`] to send to the untrusted server.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if `device_name` is invalid or key generation fails.
    pub fn request_trusted_device_approval(
        &mut self,
        device_name: &str,
        now: i64,
    ) -> Result<PendingUnlockRequest, UnlockError> {
        self.request_trusted_device_approval_signed(device_name, None, now)
    }

    /// Starts a trusted-device approval request, optionally signed by an enrolled P-256 device key.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if `device_name` is invalid or key generation/signing fails.
    pub fn request_trusted_device_approval_signed(
        &mut self,
        device_name: &str,
        enrolled_device_key: Option<&EcdsaKeyPair>,
        now: i64,
    ) -> Result<PendingUnlockRequest, UnlockError> {
        let pending = PendingUnlockClient::start_signed(
            &self.user_id,
            &self.device_id,
            device_name,
            enrolled_device_key,
            now,
        )?;
        let public_req = pending.public_request().clone();
        self.state = VaultSessionState::WaitingForApproval(Box::new(pending));
        Ok(public_req)
    }

    /// Step 3: locks `approver_public_key` once, reveals `(req_pub, commit_nonce)`, and returns the 3 words to display.
    ///
    /// Calling this a second time aborts the in-flight request and returns to
    /// [`VaultLockState::LockedNoPrf`]. Does NOT mark the words confirmed; the
    /// caller must call [`Self::confirm_approval_match_words`] after the user
    /// confirms both screens match.
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if no approval request is waiting, or
    /// [`UnlockError`] if `approver_public_key` is malformed or already locked.
    pub fn accept_approver_public_key(
        &mut self,
        approver_public_key: &str,
    ) -> Result<(UnlockKeyReveal, [&'static str; UNLOCK_MATCH_WORD_COUNT]), UnlockError> {
        let VaultSessionState::WaitingForApproval(ref mut pending) = self.state else {
            return Err(UnlockError::Locked);
        };
        let result = pending.accept_approver_public_key(approver_public_key);
        if result.is_err() {
            self.state = VaultSessionState::LockedNoPrf;
        }
        result
    }

    /// Confirms that the user compared and accepted the displayed match words on this requester.
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if no approval request is waiting, or
    /// [`UnlockError::ApprovalNotConfirmed`] if the words do not match.
    pub fn confirm_approval_match_words(
        &mut self,
        confirmed_words: [&str; UNLOCK_MATCH_WORD_COUNT],
    ) -> Result<(), UnlockError> {
        let VaultSessionState::WaitingForApproval(ref mut pending) = self.state else {
            return Err(UnlockError::Locked);
        };
        pending.confirm_match_words(confirmed_words)
    }

    /// Cancels or handles denial of a waiting approval or QR request, staying
    /// locked. A session that waits for nothing is left as it is.
    pub fn cancel_or_deny_approval(&mut self) {
        if matches!(
            self.state,
            VaultSessionState::WaitingForApproval(_) | VaultSessionState::WaitingForQr(_)
        ) {
            self.state = VaultSessionState::LockedNoPrf;
        }
    }

    /// Completes an in-flight approval after explicit user match-word confirmation,
    /// optionally cross-checks the received [`AccountDek`] against a locally pinned
    /// `(VaultKeyWrap, expected_account_key_binding)`, seals it to `device_key`,
    /// and enters [`VaultLockState::Unlocked`].
    ///
    /// Primary authentication comes from the commit-then-reveal SAS and the
    /// SAS-authenticated ECDH AEAD grant, so brand-new accounts with no vault
    /// pass `pinned_vault_confirmation = None`. An unpinned server-supplied wrap
    /// is never accepted as proof.
    ///
    /// On any error, the ephemeral private key is discarded, no [`DeviceLocalSeal`]
    /// is produced, and the session stays in [`VaultLockState::LockedNoPrf`].
    ///
    /// # Errors
    /// Returns [`UnlockError`] if no request is pending, match words were not
    /// confirmed, grant decryption fails, or optional pinned key confirmation fails.
    pub fn complete_trusted_device_approval(
        &mut self,
        grant: &ApprovedUnlockGrant,
        pinned_vault_confirmation: Option<(&VaultKeyWrap, &str)>,
        device_key: &DeviceBoundKey,
        now: i64,
    ) -> Result<DeviceLocalSeal, UnlockError> {
        let prev = std::mem::replace(&mut self.state, VaultSessionState::LockedNoPrf);
        let VaultSessionState::WaitingForApproval(pending) = prev else {
            return Err(UnlockError::Locked);
        };
        let dek = (*pending).complete(grant, now)?;
        if let Some((confirmation_wrap, expected_binding)) = pinned_vault_confirmation {
            let _confirmed_vault_key = unwrap_vault_key(
                &dek,
                &self.user_id,
                &confirmation_wrap.vault_id,
                Some(expected_binding),
                confirmation_wrap,
            )
            .map_err(|_| UnlockError::KeyConfirmationFailed)?;
        }
        let seal = seal_account_dek_to_device(device_key, &dek, &self.user_id, &self.device_id)?;
        self.state = VaultSessionState::Unlocked(dek);
        Ok(seal)
    }

    /// Starts unlocking this device by QR code. Returns the message for the server.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if the session is already unlocked or the device
    /// name is malformed.
    pub fn start_qr_unlock(
        &mut self,
        device_name: &str,
        now: i64,
    ) -> Result<qr::QrStart, UnlockError> {
        if matches!(self.state, VaultSessionState::Unlocked(_)) {
            return Err(UnlockError::AlreadyUnlocked);
        }
        let pending = qr::QrNewDevice::start(&self.user_id, &self.device_id, device_name, now)?;
        let message = pending.message().clone();
        self.state = VaultSessionState::WaitingForQr(Box::new(pending));
        Ok(message)
    }

    /// The text of the QR code to show while waiting.
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if no QR request is waiting.
    pub fn qr_unlock_text(&self, origin: &str) -> Result<Zeroizing<String>, UnlockError> {
        let VaultSessionState::WaitingForQr(ref pending) = self.state else {
            return Err(UnlockError::Locked);
        };
        pending.qr_text(origin)
    }

    /// Takes the server's record of the waiting QR request.
    ///
    /// # Errors
    /// Returns [`UnlockError`] and ends the request if the record is not its own.
    pub fn accept_qr_record(&mut self, record: &qr::QrRequest) -> Result<(), UnlockError> {
        let VaultSessionState::WaitingForQr(ref mut pending) = self.state else {
            return Err(UnlockError::Locked);
        };
        let result = pending.accept_record(record);
        if result.is_err() {
            self.state = VaultSessionState::LockedNoPrf;
        }
        result
    }

    /// Ends the waiting QR request with the server's answer. The account key stays
    /// in memory only: after a lock or a restart the device asks again.
    ///
    /// # Errors
    /// Returns [`UnlockError`] and stays locked if the answer does not open.
    pub fn finish_qr_unlock(&mut self, answer: &qr::QrAnswer, now: i64) -> Result<(), UnlockError> {
        if !matches!(self.state, VaultSessionState::WaitingForQr(_)) {
            return Err(UnlockError::Locked);
        }
        let waiting = std::mem::replace(&mut self.state, VaultSessionState::LockedNoPrf);
        let VaultSessionState::WaitingForQr(pending) = waiting else {
            return Err(UnlockError::Locked);
        };
        self.state = VaultSessionState::Unlocked((*pending).open(answer, now)?);
        Ok(())
    }

    /// Checks another device's QR request from this unlocked device.
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if this device is not unlocked, or any
    /// error from [`qr::QrApprover::review`].
    pub fn review_qr_unlock(
        &self,
        scan: qr::QrScan,
        record: &qr::QrRequest,
        now: i64,
    ) -> Result<qr::QrReview, UnlockError> {
        let VaultSessionState::Unlocked(_) = self.state else {
            return Err(UnlockError::Locked);
        };
        self.qr_approver.review(scan, record, now)
    }

    /// Seals the account key for a reviewed QR request, after the confirmation.
    /// Send the approval only with the passkey proof bound to its digest.
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if this device is not unlocked, or any
    /// error from [`qr::QrApprover::approve`].
    pub fn approve_qr_unlock(
        &mut self,
        review: qr::QrReview,
        now: i64,
    ) -> Result<qr::QrApproval, UnlockError> {
        let VaultSessionState::Unlocked(ref dek) = self.state else {
            return Err(UnlockError::Locked);
        };
        self.qr_approver.approve(review, dek, now)
    }

    /// Locks the session immediately and zeroizes the in-memory [`AccountDek`].
    pub fn lock(&mut self) {
        self.state = VaultSessionState::LockedAwaitingPasskey;
    }

    /// Step 2: prepares approval of another device's [`PendingUnlockRequest`] from this unlocked trusted device.
    ///
    /// Locks `pending.req_pub_commitment` and returns a single-use [`PendingApprovalOffer`]
    /// whose `approver_public_key` is sent to the requester before step 3 reveal.
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if this device is not unlocked, or any
    /// error from [`prepare_unlock_approval`].
    pub fn prepare_device_approval(
        &self,
        pending: &PendingUnlockRequest,
        enrolled_requester_public_key: Option<&[u8]>,
        now: i64,
    ) -> Result<PendingApprovalOffer, UnlockError> {
        let VaultSessionState::Unlocked(_) = self.state else {
            return Err(UnlockError::Locked);
        };
        if pending.user_id != self.user_id || pending.device_id == self.device_id {
            return Err(UnlockError::RequestMismatch);
        }
        prepare_unlock_approval(pending, &self.device_id, enrolled_requester_public_key, now)
    }

    /// Confirms the three match words and encrypts [`AccountDek`] for the prepared approval.
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if this device is not unlocked, or any
    /// error from [`PendingApprovalConfirmation::confirm_and_approve`].
    pub fn confirm_and_approve_device(
        &self,
        confirmation: PendingApprovalConfirmation,
        confirmed_words: [&str; UNLOCK_MATCH_WORD_COUNT],
        now: i64,
    ) -> Result<ApprovedUnlockGrant, UnlockError> {
        let VaultSessionState::Unlocked(ref dek) = self.state else {
            return Err(UnlockError::Locked);
        };
        if confirmation.pending.user_id != self.user_id
            || confirmation.approver_device_id != self.device_id
            || confirmation.pending.device_id == self.device_id
        {
            return Err(UnlockError::RequestMismatch);
        }
        confirmation.confirm_and_approve(confirmed_words, dek, now)
    }

    /// Wraps a personal [`VaultKey`] under this unlocked session's [`AccountDek`].
    ///
    /// # Errors
    /// Returns [`UnlockError::Locked`] if the session is locked.
    pub fn wrap_personal_vault_key(
        &self,
        vault_id: &VaultId,
        vault_key: &VaultKey,
    ) -> Result<VaultKeyWrap, UnlockError> {
        let VaultSessionState::Unlocked(ref dek) = self.state else {
            return Err(UnlockError::Locked);
        };
        wrap_vault_key(dek, &self.user_id, vault_id, vault_key)
    }

    /// Unwraps `vault_wrap`, checks `expected_binding`, verifies `envelope`, and returns decrypted vault bytes.
    ///
    /// Fails closed with [`UnlockError::Locked`] if this session is not unlocked,
    /// or [`UnlockError::KeyBindingMismatch`] if the server substituted a key wrap
    /// or envelope with a changed `account_key_binding`.
    ///
    /// # Errors
    /// Returns [`UnlockError`] on lock, key-wrap, binding, rollback, or envelope failure.
    pub fn open_personal_vault(
        &self,
        vault_id: &VaultId,
        vault_wrap: &VaultKeyWrap,
        expected_binding: Option<&str>,
        envelope: &VaultEnvelope,
        min_generation: u64,
    ) -> Result<(VaultKey, Zeroizing<Vec<u8>>), UnlockError> {
        let VaultSessionState::Unlocked(ref dek) = self.state else {
            return Err(UnlockError::Locked);
        };
        let vault_key =
            unwrap_vault_key(dek, &self.user_id, vault_id, expected_binding, vault_wrap)?;
        let plaintext =
            verify_and_open_vault_envelope(envelope, vault_id, min_generation, &vault_key)?;
        Ok((vault_key, plaintext))
    }
}

/// An AES-256-GCM cipher keyed by HKDF-SHA256 over `ikm`. The key is derived
/// into one wiped place and never returned by value.
fn derived_cipher(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Aes256Gcm, UnlockError> {
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, key.as_mut_slice())
        .map_err(|_| UnlockError::CryptoFailed)?;
    Aes256Gcm::new_from_slice(key.as_slice()).map_err(|_| UnlockError::CryptoFailed)
}

/// Derives a 32-byte key using HKDF-SHA256.
fn hkdf_derive_32(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> Result<[u8; KEY_BYTES], UnlockError> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = [0u8; KEY_BYTES];
    hk.expand(info, &mut okm)
        .map_err(|_| UnlockError::CryptoFailed)?;
    Ok(okm)
}

/// Derives the AES-256-GCM transport key for trusted-device approval from the ECDH shared secret.
fn derive_approval_transport_key(
    shared_secret: &[u8],
    req_pub: &[u8; P256_PUBLIC_KEY_BYTES],
    app_pub: &[u8; P256_PUBLIC_KEY_BYTES],
    user_id: &str,
    request_id: &str,
    device_id: &str,
) -> Result<[u8; KEY_BYTES], UnlockError> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(req_pub);
    salt_hasher.update(app_pub);
    let salt = salt_hasher.finalize();
    let info = format!("infraternal/secrets/device-unlock/v1|{user_id}|{request_id}|{device_id}");
    hkdf_derive_32(Some(&salt), shared_secret, info.as_bytes())
}

/// Builds the canonical domain-separated payload signed by an enrolled P-256 device key.
fn pending_request_signature_payload(pending: &PendingUnlockRequest) -> String {
    format!(
        "infraternal/secrets/unlock-request-sig/v1|{}|{}|{}|{}|{}|{}|{}",
        pending.user_id,
        pending.request_id,
        pending.device_id,
        pending.device_name,
        pending.req_pub_commitment,
        pending.created_at,
        pending.expires_at,
    )
}

/// Builds the AES-256-GCM AAD binding user, request, target device, approving device, and timestamps.
fn approval_aad(
    user_id: &str,
    request_id: &str,
    device_id: &str,
    approver_device_id: &str,
    approved_at: i64,
    expires_at: i64,
) -> String {
    format!(
        "infraternal/secrets/device-unlock/v1|{user_id}|{request_id}|{device_id}|{approver_device_id}|{approved_at}|{expires_at}"
    )
}

/// Validates a bounded ASCII identifier without delimiter characters.
fn validate_id(value: &str) -> Result<(), UnlockError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(UnlockError::InvalidIdentifier);
    }
    Ok(())
}

/// Validates a human-readable device name shown on the trusted-device approval prompt.
fn validate_device_name(value: &str) -> Result<(), UnlockError> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().all(|byte| matches!(byte, b' '..=b'~'))
    {
        return Err(UnlockError::InvalidIdentifier);
    }
    Ok(())
}

/// Decodes a canonical unpadded base64url string into an exact fixed-size byte array.
fn decode_fixed_b64<const N: usize>(
    value: &str,
    field: &'static str,
) -> Result<[u8; N], UnlockError> {
    let decoded = B64
        .decode(value)
        .map_err(|_| UnlockError::InvalidWrapField(field))?;
    if decoded.len() != N || B64.encode(&decoded) != value {
        return Err(UnlockError::InvalidWrapField(field));
    }
    decoded
        .try_into()
        .map_err(|_| UnlockError::InvalidWrapField(field))
}
