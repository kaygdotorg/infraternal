//! Personal vault unlock via passkey PRF, the recovery key and QR unlock (#609, Task 3).
//!
//! This module implements the client-side key hierarchy for Secrets:
//!
//! 1. **Account DEK (`AccountDek`)**: the 32-byte key already protected by the
//!    existing `contracts/keywrap.md` envelopes (`infraternal/keywrap/v1|<user_id>|passkey`
//!    and `infraternal/keywrap/v1|<user_id>|recovery`).
//! 2. **Personal vault key wrap (`VaultKeyWrap`)**: wraps a vault's random 32-byte
//!    [`VaultKey`] under `AccountDek` via HKDF-SHA256 + AES-256-GCM, binding
//!    `user_id`, `vault_id`, and `account_key_binding`. Account recovery restores
//!    the same `AccountDek`, which unwraps the exact same `VaultKey` and
//!    `account_key_binding`.
//! 3. **QR unlock (`VaultUnlockSession`, [`qr`])**: a device that cannot unlock
//!    shows a QR code and an unlocked device of the same account scans it and
//!    seals the account key for it (`contracts/secrets.md` section 10). The
//!    earlier three-word trusted-device approval is gone (#609).

/// Unlocking a signed-in device by scanning its QR code with an unlocked one.
pub mod qr;
/// The server's table of open QR unlock requests.
pub mod relay;

use crate::envelope::{
    VaultEnvelope, VaultId, VaultKey, account_key_binding, verify_and_open_vault_envelope,
};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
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

/// Errors returned during vault unlock, key unwrapping, or QR unlock.
///
/// Error messages never include PRF outputs, recovery words, DEKs, vault keys,
/// or plaintext vault contents.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnlockError {
    /// The client has not unlocked its account key yet (for example, passkey lacks PRF).
    #[error("vault is locked; passkey PRF, the recovery key or a QR unlock is required")]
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
    /// The QR request or answer has expired.
    #[error("unlock approval expired")]
    Expired,
    /// The QR answer did not match the request.
    #[error("unlock approval grant does not match pending request")]
    RequestMismatch,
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

/// Checks a [`VaultKeyWrap`]'s shape without opening it: version `1`, for `vault_id`, bound to `account_key_binding`,
/// and salt, nonce and ciphertext of exactly 32, 12 and 48 bytes in canonical unpadded base64url.
///
/// A Secrets host stores a vault's wrap next to it but holds no account key, so this is all it can check. It is what
/// keeps the stored wrap a small, fixed-size record (about 300 bytes of JSON), so a vault listing cannot be filled up
/// with one oversized or escape-heavy wrap (#830).
///
/// # Errors
/// [`UnlockError::InvalidWrapField`] naming the first field that does not fit, or
/// [`UnlockError::KeyBindingMismatch`] for a wrap of another key.
pub fn validate_vault_key_wrap(
    wrap: &VaultKeyWrap,
    vault_id: &VaultId,
    account_key_binding: &str,
) -> Result<(), UnlockError> {
    if wrap.version != 1 {
        return Err(UnlockError::InvalidWrapField("version"));
    }
    if &wrap.vault_id != vault_id {
        return Err(UnlockError::InvalidWrapField("vault_id"));
    }
    if wrap.account_key_binding != account_key_binding {
        return Err(UnlockError::KeyBindingMismatch);
    }
    decode_fixed_b64::<WRAP_SALT_BYTES>(&wrap.salt, "salt")?;
    decode_fixed_b64::<WRAP_NONCE_BYTES>(&wrap.nonce, "nonce")?;
    decode_fixed_b64::<WRAP_CIPHERTEXT_BYTES>(&wrap.ciphertext, "ciphertext")?;
    Ok(())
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
    /// Passkey signed in without PRF; must unlock by QR, the recovery key or another passkey.
    LockedNoPrf,
    /// Waiting for an unlocked device to approve this device's QR code.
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
            VaultSessionState::WaitingForQr(_) => VaultLockState::WaitingForApproval,
            VaultSessionState::Unlocked(_) => VaultLockState::Unlocked,
        }
    }

    /// Borrow the workspace key after the existing account unlock, including QR.
    ///
    /// Returns `None` while the account is locked.
    #[must_use]
    pub fn workspace_key(&self) -> Option<crate::workspace::WorkspaceKey<'_>> {
        let VaultSessionState::Unlocked(ref dek) = self.state else {
            return None;
        };
        crate::workspace::WorkspaceKey::new(&self.user_id, dek).ok()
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

    /// Cancels or handles denial of a waiting QR request, staying locked. A
    /// session that waits for nothing is left as it is.
    pub fn cancel_or_deny_approval(&mut self) {
        if matches!(self.state, VaultSessionState::WaitingForQr(_)) {
            self.state = VaultSessionState::LockedNoPrf;
        }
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
pub(crate) fn derived_cipher(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<Aes256Gcm, UnlockError> {
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, key.as_mut_slice())
        .map_err(|_| UnlockError::CryptoFailed)?;
    Aes256Gcm::new_from_slice(key.as_slice()).map_err(|_| UnlockError::CryptoFailed)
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

/// Validates a human-readable device name shown on the QR approval prompt.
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
