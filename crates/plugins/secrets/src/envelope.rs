//! Opaque vault identifiers, AES-256-GCM encrypted file envelopes, and client download verification.
//!
//! Each vault is stored as a single encrypted KDBX 4.1 payload sealed inside a
//! [`VaultEnvelope`] (version 1). The envelope binds `vault_id`, `generation`,
//! and `account_key_binding` into AES-256-GCM additional authenticated data so
//! a storage node or routing server cannot swap vaults, replay older
//! generations, or substitute a different key binding without failing client
//! verification.

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Current outer vault envelope format version.
pub const ENVELOPE_VERSION_V1: u8 = 1;

/// Maximum permitted decoded ciphertext length in a single vault envelope (16 MiB).
pub const MAX_VAULT_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;

/// Minimum decoded ciphertext length (empty plaintext + 16-byte AES-GCM authentication tag).
const MIN_CIPHERTEXT_BYTES: usize = 16;

/// AES-256-GCM nonce length in bytes.
const NONCE_BYTES: usize = 12;

/// Expected byte length of an opaque vault identifier string (`vault_` + 32 hex chars).
const VAULT_ID_LEN: usize = 38;

/// Prefix of every canonical opaque vault identifier.
const VAULT_ID_PREFIX: &str = "vault_";

/// Maximum ASCII byte length of a client-generated `request_id`.
const MAX_REQUEST_ID_LEN: usize = 64;

/// Errors returned while constructing, validating, sealing, or opening a [`VaultEnvelope`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnvelopeError {
    /// The vault identifier does not match `vault_<32 lowercase hex>`.
    #[error("invalid opaque vault identifier")]
    InvalidVaultId,
    /// The request identifier is empty, too long, or contains disallowed characters.
    #[error("invalid request identifier")]
    InvalidRequestId,
    /// The envelope format version is not supported.
    #[error("unsupported vault envelope version: {0}")]
    UnsupportedVersion(u8),
    /// The generation number is zero or invalid for the operation.
    #[error("invalid vault generation: {0}")]
    InvalidGeneration(u64),
    /// The downloaded envelope belongs to a different vault than requested.
    #[error("vault identifier mismatch")]
    VaultIdMismatch,
    /// The downloaded generation is older than the client's last verified generation.
    #[error("stale or rolled-back generation: got {actual}, expected at least {minimum}")]
    RollbackDetected {
        /// Generation present in the downloaded envelope.
        actual: u64,
        /// Minimum generation acceptable to the client.
        minimum: u64,
    },
    /// The envelope's account key binding does not match the caller's expected binding.
    #[error("account key binding mismatch")]
    KeyBindingMismatch,
    /// A base64url field is malformed, non-canonical, or has an invalid length.
    #[error("invalid base64url encoding or length in field `{0}`")]
    InvalidEncoding(&'static str),
    /// A hexadecimal SHA-256 digest field is malformed or has an invalid length.
    #[error("invalid SHA-256 hex digest in field `{0}`")]
    InvalidDigest(&'static str),
    /// The ciphertext exceeds [`MAX_VAULT_CIPHERTEXT_BYTES`] or is shorter than an AEAD tag.
    #[error("vault ciphertext size out of bounds ({0} bytes)")]
    CiphertextSizeOutOfBounds(usize),
    /// The SHA-256 digest of the decoded ciphertext does not match `ciphertext_sha256`.
    #[error("ciphertext SHA-256 digest mismatch")]
    DigestMismatch,
    /// Authenticated decryption failed (tampered ciphertext, wrong key, or AAD mismatch).
    #[error("vault envelope authentication failed")]
    AuthenticationFailed,
    /// Key derivation or encryption failed unexpectedly.
    #[error("envelope cryptographic operation failed")]
    CryptoFailed,
}

/// An opaque 128-bit vault identifier formatted as `vault_<32 lowercase hex>`.
///
/// Carrying a validated type prevents path traversal on Secrets storage nodes
/// and ensures vault names never leak into storage paths or server metadata.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VaultId(String);

impl VaultId {
    /// Generates a fresh random opaque vault identifier.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::CryptoFailed`] if the operating system cannot supply random bytes.
    pub fn generate() -> Result<Self, EnvelopeError> {
        let hex = crate::os_random::hex::<16>().map_err(|_| EnvelopeError::CryptoFailed)?;
        Ok(Self(format!("{VAULT_ID_PREFIX}{hex}")))
    }

    /// Parses and validates an opaque vault identifier string.
    ///
    /// # Errors
    /// Returns [`EnvelopeError::InvalidVaultId`] if `value` does not match
    /// `vault_<32 lowercase hex>`.
    pub fn parse(value: &str) -> Result<Self, EnvelopeError> {
        if value.len() != VAULT_ID_LEN || !value.starts_with(VAULT_ID_PREFIX) {
            return Err(EnvelopeError::InvalidVaultId);
        }
        let hex_part = &value[VAULT_ID_PREFIX.len()..];
        if !hex_part
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(EnvelopeError::InvalidVaultId);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the canonical string form of this vault identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for VaultId {
    type Error = EnvelopeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<VaultId> for String {
    fn from(value: VaultId) -> Self {
        value.0
    }
}

impl std::fmt::Display for VaultId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A 32-byte random vault decryption key, zeroized automatically on drop.
///
/// The key never leaves authorised clients and is never serialised into logs
/// or storage metadata.
#[derive(Clone)]
pub struct VaultKey([u8; 32]);

impl Drop for VaultKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for VaultKey {}

impl VaultKey {
    /// Creates a [`VaultKey`] from 32 raw key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random 32-byte vault key from the operating system.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::CryptoFailed`] if the operating system cannot supply
    /// random bytes. There is no weaker fallback.
    pub fn generate() -> Result<Self, EnvelopeError> {
        let bytes = crate::os_random::array::<32>().map_err(|_| EnvelopeError::CryptoFailed)?;
        Ok(Self(bytes))
    }

    /// Borrows the raw 32-byte key material for local cryptographic operations.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("VaultKey([REDACTED])")
    }
}

/// Authenticated encrypted vault file envelope (version 1) stored on Secrets nodes.
///
/// Storage nodes validate the structure and `ciphertext_sha256` without ever
/// seeing plaintext. Clients verify `vault_id`, monotonic `generation`,
/// `account_key_binding`, `ciphertext_sha256`, and the AES-256-GCM tag + AAD
/// before trusting the decrypted KDBX 4.1 payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelope {
    /// Envelope schema version; must equal [`ENVELOPE_VERSION_V1`].
    pub version: u8,
    /// Opaque identifier of the vault this envelope belongs to.
    pub vault_id: VaultId,
    /// Monotonically increasing generation number (`>= 1`).
    pub generation: u64,
    /// Domain-separated SHA-256 hex digest binding this envelope to its vault key.
    pub account_key_binding: String,
    /// Canonical unpadded base64url 12-byte AES-256-GCM nonce.
    pub nonce: String,
    /// Canonical unpadded base64url AES-256-GCM ciphertext with 16-byte tag appended.
    pub ciphertext: String,
    /// Lowercase hex SHA-256 digest of the decoded `ciphertext` bytes.
    pub ciphertext_sha256: String,
    /// Opaque client write ID used for idempotent retry after a dropped response.
    pub request_id: String,
}

/// Computes the domain-separated key-binding digest for `vault_key`.
///
/// The binding lets clients verify that a downloaded envelope was sealed under
/// the expected vault key without exposing the key bytes to the server or node.
#[must_use]
pub fn account_key_binding(vault_key: &VaultKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"infraternal/secrets/key-binding/v1|");
    hasher.update(vault_key.as_bytes());
    let digest = hasher.finalize();
    let mut hex_buf = [0u8; 64];
    base16ct::lower::encode_str(&digest, &mut hex_buf)
        .unwrap_or("")
        .to_owned()
}

/// Validates an opaque client `request_id` (`1..=64` ASCII `[A-Za-z0-9_-]`).
///
/// # Errors
/// Returns [`EnvelopeError::InvalidRequestId`] when empty, too long, or
/// containing any character outside `[A-Za-z0-9_-]`.
pub fn validate_request_id(request_id: &str) -> Result<(), EnvelopeError> {
    if request_id.is_empty()
        || request_id.len() > MAX_REQUEST_ID_LEN
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(EnvelopeError::InvalidRequestId);
    }
    Ok(())
}

/// Validates every envelope field except the ciphertext itself: the version, a generation of at least 1, the request
/// id, both SHA-256 hex digests and a canonical 12-byte nonce.
///
/// What passes holds only ASCII letters, digits, `-` and `_`, so these fields can be joined with `|` into signed text
/// without two envelopes giving the same bytes (the write proofs, `write_proof` with `codec`). It costs no more than
/// the fields' length; use
/// [`validate_envelope_structure`] where the ciphertext must also match its digest.
///
/// # Errors
/// The [`EnvelopeError`] of the first field that is not valid, in the order above.
pub fn validate_envelope_header(envelope: &VaultEnvelope) -> Result<(), EnvelopeError> {
    if envelope.version != ENVELOPE_VERSION_V1 {
        return Err(EnvelopeError::UnsupportedVersion(envelope.version));
    }
    if envelope.generation == 0 {
        return Err(EnvelopeError::InvalidGeneration(0));
    }
    validate_request_id(&envelope.request_id)?;
    validate_sha256_hex(&envelope.account_key_binding, "account_key_binding")?;
    validate_sha256_hex(&envelope.ciphertext_sha256, "ciphertext_sha256")?;
    let nonce = decode_canonical_b64(&envelope.nonce, "nonce")?;
    if nonce.len() != NONCE_BYTES {
        return Err(EnvelopeError::InvalidEncoding("nonce"));
    }
    Ok(())
}

/// Validates the structure, bounds, and ciphertext digest of an envelope without decrypting it.
///
/// Storage nodes call this before accepting a write or restoring an encrypted
/// backup so malformed or corrupted ciphertext is rejected at the boundary.
///
/// # Errors
/// Returns an [`EnvelopeError`] if the version, generation, encoding, size
/// ceiling, or `ciphertext_sha256` digest is invalid.
pub fn validate_envelope_structure(envelope: &VaultEnvelope) -> Result<Vec<u8>, EnvelopeError> {
    validate_envelope_header(envelope)?;

    // Bound base64 length before decoding so a huge input cannot allocate unbounded memory.
    let max_b64_len = MAX_VAULT_CIPHERTEXT_BYTES.div_ceil(3).saturating_mul(4);
    if envelope.ciphertext.len() > max_b64_len {
        return Err(EnvelopeError::CiphertextSizeOutOfBounds(
            envelope.ciphertext.len(),
        ));
    }

    let ciphertext = decode_canonical_b64(&envelope.ciphertext, "ciphertext")?;
    if ciphertext.len() < MIN_CIPHERTEXT_BYTES || ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES {
        return Err(EnvelopeError::CiphertextSizeOutOfBounds(ciphertext.len()));
    }

    let computed = sha256_hex(&ciphertext);
    if computed != envelope.ciphertext_sha256 {
        return Err(EnvelopeError::DigestMismatch);
    }

    Ok(ciphertext)
}

/// Seals encrypted vault payload bytes into an authenticated [`VaultEnvelope`] (v1).
///
/// Generates a fresh random 12-byte nonce on every call and authenticates
/// `vault_id`, `generation`, and `account_key_binding` as AES-256-GCM AAD.
///
/// # Errors
/// Returns an [`EnvelopeError`] if `generation` is zero, `request_id` is
/// invalid, `payload` exceeds the size ceiling, or encryption fails.
// Its callers are the vault writers (the host's and the device's vault client)
// and tests, so a build without the vault codec leaves it out.
#[cfg(any(feature = "codec", test))]
pub(crate) fn seal_vault_envelope(
    vault_id: &VaultId,
    generation: u64,
    vault_key: &VaultKey,
    request_id: &str,
    payload: &[u8],
) -> Result<VaultEnvelope, EnvelopeError> {
    if generation == 0 {
        return Err(EnvelopeError::InvalidGeneration(0));
    }
    validate_request_id(request_id)?;
    if payload.len() + MIN_CIPHERTEXT_BYTES > MAX_VAULT_CIPHERTEXT_BYTES {
        return Err(EnvelopeError::CiphertextSizeOutOfBounds(payload.len()));
    }

    let binding = account_key_binding(vault_key);
    let mut enc_key = derive_envelope_key(vault_key, vault_id)?;
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(enc_key));
    enc_key.zeroize();

    let nonce_bytes =
        crate::os_random::array::<NONCE_BYTES>().map_err(|_| EnvelopeError::CryptoFailed)?;
    let aad = build_aad(vault_id, generation, &binding);

    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: payload,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| EnvelopeError::CryptoFailed)?;

    let ciphertext_sha256 = sha256_hex(&ciphertext);
    Ok(VaultEnvelope {
        version: ENVELOPE_VERSION_V1,
        vault_id: vault_id.clone(),
        generation,
        account_key_binding: binding,
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(&ciphertext),
        ciphertext_sha256,
        request_id: request_id.to_owned(),
    })
}

/// Verifies every client-side security invariant on a downloaded [`VaultEnvelope`] and decrypts its payload.
///
/// Fails closed if the vault ID mismatches, `generation < min_generation`
/// (rollback), `account_key_binding` mismatches, `ciphertext_sha256` mismatches,
/// or AES-256-GCM authentication fails.
///
/// # Errors
/// Returns an [`EnvelopeError`] describing which verification check failed.
pub fn verify_and_open_vault_envelope(
    envelope: &VaultEnvelope,
    expected_vault_id: &VaultId,
    min_generation: u64,
    vault_key: &VaultKey,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    let ciphertext = validate_envelope_structure(envelope)?;

    if &envelope.vault_id != expected_vault_id {
        return Err(EnvelopeError::VaultIdMismatch);
    }
    if envelope.generation < min_generation {
        return Err(EnvelopeError::RollbackDetected {
            actual: envelope.generation,
            minimum: min_generation,
        });
    }

    let expected_binding = account_key_binding(vault_key);
    if envelope.account_key_binding != expected_binding {
        return Err(EnvelopeError::KeyBindingMismatch);
    }

    let nonce_vec = decode_canonical_b64(&envelope.nonce, "nonce")?;
    let nonce_bytes: [u8; NONCE_BYTES] = nonce_vec
        .try_into()
        .map_err(|_| EnvelopeError::InvalidEncoding("nonce"))?;
    let mut enc_key = derive_envelope_key(vault_key, expected_vault_id)?;
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(enc_key));
    enc_key.zeroize();

    let aad = build_aad(expected_vault_id, envelope.generation, &expected_binding);
    let plaintext = cipher
        .decrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| EnvelopeError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Derives the 32-byte AES-256-GCM envelope key for one `vault_id` via HKDF-SHA256.
fn derive_envelope_key(
    vault_key: &VaultKey,
    vault_id: &VaultId,
) -> Result<[u8; 32], EnvelopeError> {
    let hk = Hkdf::<Sha256>::new(
        Some(b"infraternal/secrets/envelope-salt/v1"),
        vault_key.as_bytes(),
    );
    let info = format!("infraternal/secrets/envelope-key/v1|{}", vault_id.as_str());
    let mut okm = [0u8; 32];
    hk.expand(info.as_bytes(), &mut okm)
        .map_err(|_| EnvelopeError::CryptoFailed)?;
    Ok(okm)
}

/// Constructs the AES-GCM additional authenticated data binding vault ID, generation, and key.
fn build_aad(vault_id: &VaultId, generation: u64, key_binding: &str) -> String {
    format!(
        "infraternal/secrets/envelope/v1|{}|{generation}|{key_binding}",
        vault_id.as_str(),
    )
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex_buf = [0u8; 64];
    base16ct::lower::encode_str(&digest, &mut hex_buf)
        .unwrap_or("")
        .to_owned()
}

/// Checks that `value` is a canonical 64-character lowercase hexadecimal SHA-256 digest.
fn validate_sha256_hex(value: &str, field: &'static str) -> Result<(), EnvelopeError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(EnvelopeError::InvalidDigest(field));
    }
    Ok(())
}

/// Decodes an unpadded base64url string and rejects non-canonical spellings.
fn decode_canonical_b64(value: &str, field: &'static str) -> Result<Vec<u8>, EnvelopeError> {
    let decoded = B64
        .decode(value)
        .map_err(|_| EnvelopeError::InvalidEncoding(field))?;
    if B64.encode(&decoded) != value {
        return Err(EnvelopeError::InvalidEncoding(field));
    }
    Ok(decoded)
}
