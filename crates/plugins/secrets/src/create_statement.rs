//! Signed vault creates: the account create key and the ISC1 create statement it signs (#830, D434, D491).
//!
//! A Secrets host must not hold a staging slot for a new vault, or commit one, on the word of the server or of any
//! caller on the link (D491). So every create is admitted only with a statement signed by the account's **create
//! key**, a composite ML-DSA-65 + Ed25519 key ([`infraternal_sig`], RFC 10073) that every unlocked device of the
//! account derives from `AccountDek`. This module is the format and the crypto only; the admission, the spent set and
//! the pin live in the host (slices S2 and S5). The spec is `contracts/secrets-create.md`:
//!
//! - **Key (section 2).** `seeds = HKDF-SHA256(salt = empty, ikm = AccountDek, info = KEY_INFO || account, L = 64)`,
//!   the ML-DSA-65 seed then the Ed25519 seed, given to [`infraternal_sig::SecretKey::from_seed_bytes`]. The account is
//!   its 16 raw bytes, so the info is exactly 50 bytes with no text form to canonicalise. [`CreateSigningKey`].
//! - **Statement (section 3).** 156 fixed-width bytes: `ISC1`, the roster genesis digest (64), account (16), storing
//!   host (16), vault (16), SHA-256 of the vault's write key (32), `not_after` (u64, big-endian). The host never reads a
//!   statement off the wire: it builds one from its own genesis and host ID and the request's other fields
//!   ([`create_statement_message`]), then verifies the signature over those bytes, so a statement made for any other
//!   value of any field fails. [`CreateStatement::parse`] exists to check a builder's output (section 12,
//!   `builder_output_checks`), not to admit anything.
//! - **Signature (section 4).** The D434 composite, 3,373 bytes, under [`labels::CREATE_CONTEXT`]; both halves must
//!   verify ([`verify_create_statement`]). It never verifies as a write or delete proof, nor the reverse.
//! - **Time window (section 3).** [`check_not_after`]: refused when `now > not_after` or `not_after > now + 3600`.
//!
//! The refusal names of section 9 that this layer can tell apart are the variants of [`CreateError`]. The host
//! collapses all of them into one generic `Rejected` before anything reaches a caller.
//!
//! Nothing calls this module yet (S1 is inert). It is built with the `codec` feature, like the write proofs it sits
//! beside, so a browser build can sign creates too.

use crate::envelope::VaultId;
use crate::unlock::AccountDek;
use crate::write_proof::{WritePublicKey, vault_bytes};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use infraternal_sig::{PUBLIC_KEY_BYTES, PublicKey, SECRET_KEY_BYTES, SIGNATURE_BYTES, Signature};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// The fixed strings of the create format, reserved by `contracts/secrets-create.md` section 12 (D434, #830).
///
/// No other use may take them. The context keeps a create signature apart from every other composite signature in
/// the product (the write and delete proofs use `infraternal/secrets/write/v2` and `delete/v2`); the info prefix keeps
/// the create key apart from every other HKDF over `AccountDek` (the table in section 2).
pub mod labels {
    /// RFC 10073 context of the account create signature.
    pub const CREATE_CONTEXT: &str = "infraternal/secrets/create/v1";
    /// HKDF info prefix of the create key's seeds; the 16 raw account bytes follow it.
    pub const KEY_INFO: &str = "infraternal/secrets/create-key/v1|";
    /// The first four bytes of every create statement.
    pub const MARKER: &[u8; 4] = b"ISC1";
}

/// Length of a create statement: 4 + 64 + 16 + 16 + 16 + 32 + 8.
pub const STATEMENT_BYTES: usize = 156;

/// Length of the roster genesis digest a statement names (a SHA-512 `Digest` of `infraternal-roster`).
pub const GENESIS_DIGEST_BYTES: usize = 64;

/// Length of the HKDF info: the 34-byte prefix and the 16 raw account bytes.
const KEY_INFO_BYTES: usize = labels::KEY_INFO.len() + 16;

/// How far ahead of the host's clock a statement's `not_after` may lie (section 3). A device signs `now + 600`, so its
/// clock may run up to 3,000 s fast.
pub const NOT_AFTER_MAX_AHEAD_SECS: u64 = 3600;

/// How long after its own clock a device makes a statement valid (section 3), so its clock may run up to 600 s slow.
pub const DEVICE_NOT_AFTER_SECS: u64 = 600;

/// Length of a create key in unpadded base64url (2,646 characters).
pub const KEY_B64_LEN: usize = (PUBLIC_KEY_BYTES * 4).div_ceil(3);

/// Length of a create signature in unpadded base64url (4,498 characters).
pub const SIGNATURE_B64_LEN: usize = (SIGNATURE_BYTES * 4).div_ceil(3);

/// Why a create key, statement or signature was refused. The names follow the internal refusal names of section 9;
/// the host turns every one into the same generic `Rejected`, so a caller learns nothing from them.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CreateError {
    /// `malformed`: a key or signature of the wrong length or encoding (a half alone, a truncated one), or a key whose
    /// Ed25519 half is non-canonical or of small order.
    #[error("malformed create key or signature")]
    Malformed,
    /// `bad_signature`: either half fails for the statement the host built (another field, context or signer).
    #[error("create signature does not verify")]
    BadSignature,
    /// `expired`: the host's clock is past `not_after`.
    #[error("create statement expired")]
    Expired,
    /// `not_after_too_far`: `not_after` is more than [`NOT_AFTER_MAX_AHEAD_SECS`] after the host's clock.
    #[error("create statement valid too far ahead")]
    NotAfterTooFar,
    /// Bytes that are not a create statement: not exactly 156 bytes, or not starting with `ISC1`. Only a builder's
    /// output is ever parsed; the host builds its own.
    #[error("not a create statement")]
    InvalidStatement,
    /// The platform gave no randomness for the hedged ML-DSA half, or signing failed.
    #[error("create signing failed")]
    SigningFailed,
}

/// An account's public create key, as a host pins it: ML-DSA-65 (1,952 bytes) then Ed25519 (32).
#[derive(Clone, PartialEq, Eq)]
pub struct CreatePublicKey(Box<[u8; PUBLIC_KEY_BYTES]>);

impl std::fmt::Debug for CreatePublicKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut hex = [0u8; 64];
        let hex = base16ct::lower::encode_str(&self.sha256(), &mut hex).unwrap_or_default();
        write!(formatter, "CreatePublicKey(sha256:{hex})")
    }
}

impl CreatePublicKey {
    /// Reads a key from unpadded base64url.
    ///
    /// # Errors
    /// [`CreateError::Malformed`] for anything that is not exactly a valid composite public key: another length (an
    /// Ed25519 or ML-DSA half alone), non-canonical base64url, or an Ed25519 half that is non-canonical or of small
    /// order (with such a key one signature can verify for many messages).
    pub fn from_b64(text: &str) -> Result<Self, CreateError> {
        // Bound the text before decoding, so a huge input costs nothing.
        if text.len() != KEY_B64_LEN {
            return Err(CreateError::Malformed);
        }
        let bytes = B64.decode(text).map_err(|_| CreateError::Malformed)?;
        let bytes: Box<[u8; PUBLIC_KEY_BYTES]> = bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|_| CreateError::Malformed)?;
        Self::from_bytes(bytes)
    }

    /// Checks raw key bytes; [`infraternal_sig::PublicKey::from_bytes`] refuses a weak Ed25519 half.
    ///
    /// # Errors
    /// [`CreateError::Malformed`] as for [`Self::from_b64`].
    pub fn from_bytes(bytes: Box<[u8; PUBLIC_KEY_BYTES]>) -> Result<Self, CreateError> {
        PublicKey::from_bytes(&bytes).map_err(|_| CreateError::Malformed)?;
        Ok(Self(bytes))
    }

    /// The key as unpadded base64url (2,646 characters).
    #[must_use]
    pub fn to_b64(&self) -> String {
        B64.encode(self.0.as_slice())
    }

    /// The raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// The key's short form (U5 contract section 6): SHA-256 of the raw 1,984 bytes, no label. An admission records it
    /// so the commit can tell whether the pin changed.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_slice()).into()
    }
}

/// The fields of one create statement, in the order they are laid out (section 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateStatement {
    /// The SHA-512 genesis digest of the deployment's roster; the host uses its own verified one.
    pub genesis_digest: [u8; GENESIS_DIGEST_BYTES],
    /// The raw account ID whose create key signs.
    pub account: [u8; 16],
    /// The storing host's installation ID; the host uses its own, so a statement fails on any other host.
    pub host: [u8; 16],
    /// The 16 raw bytes of the vault ID ([`vault_bytes`]).
    pub vault: [u8; 16],
    /// SHA-256 of the vault's raw 1,984-byte write public key.
    pub write_key_sha256: [u8; 32],
    /// The last second, in Unix seconds, at which a host admits the statement.
    pub not_after: u64,
}

impl CreateStatement {
    /// The 156 bytes a create signature covers. Every field is fixed-width and at a fixed offset, so two different
    /// statements never give the same bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; STATEMENT_BYTES] {
        let mut out = [0u8; STATEMENT_BYTES];
        let not_after = self.not_after.to_be_bytes();
        let fields: [&[u8]; 7] = [
            labels::MARKER,
            &self.genesis_digest,
            &self.account,
            &self.host,
            &self.vault,
            &self.write_key_sha256,
            &not_after,
        ];
        // The widths add up to exactly STATEMENT_BYTES (the `const _` assertion after this impl), so no slice here can
        // run past the end; the vector test pins every offset.
        let mut at = 0;
        for field in fields {
            out[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        out
    }

    /// Reads a statement a builder made. Used to check a builder's output (section 12), never to admit: a host builds
    /// the statement from its own values instead of trusting one.
    ///
    /// # Errors
    /// [`CreateError::InvalidStatement`] unless `bytes` is exactly 156 bytes starting with `ISC1` (a short, long or
    /// trailing-byte input is refused whole).
    pub fn parse(bytes: &[u8]) -> Result<Self, CreateError> {
        let bytes: &[u8; STATEMENT_BYTES] = bytes
            .try_into()
            .map_err(|_| CreateError::InvalidStatement)?;
        let (marker, rest) = bytes.split_at(4);
        if marker != labels::MARKER {
            return Err(CreateError::InvalidStatement);
        }
        let (genesis_digest, rest) = rest.split_at(GENESIS_DIGEST_BYTES);
        let (account, rest) = rest.split_at(16);
        let (host, rest) = rest.split_at(16);
        let (vault, rest) = rest.split_at(16);
        let (write_key_sha256, not_after) = rest.split_at(32);
        // Every slice above has the width its array needs, because `bytes` is exactly STATEMENT_BYTES long.
        let fixed = |_| CreateError::InvalidStatement;
        Ok(Self {
            genesis_digest: genesis_digest.try_into().map_err(fixed)?,
            account: account.try_into().map_err(fixed)?,
            host: host.try_into().map_err(fixed)?,
            vault: vault.try_into().map_err(fixed)?,
            write_key_sha256: write_key_sha256.try_into().map_err(fixed)?,
            not_after: u64::from_be_bytes(not_after.try_into().map_err(fixed)?),
        })
    }
}

// The field widths of section 3 add up to the statement length; `to_bytes` and `parse` rely on it.
const _: () = assert!(4 + GENESIS_DIGEST_BYTES + 16 + 16 + 16 + 32 + 8 == STATEMENT_BYTES);

/// Builds the 156-byte ISC1 statement from typed inputs (section 3).
///
/// The write key is passed whole and hashed here, so a caller cannot put a digest of some other key into the
/// statement by mistake. On a host, `genesis_digest` and `host` come from its own verified roster and never from the
/// request.
#[must_use]
pub fn create_statement_message(
    genesis_digest: &[u8; GENESIS_DIGEST_BYTES],
    account: &[u8; 16],
    host: &[u8; 16],
    vault_id: &VaultId,
    write_key: &WritePublicKey,
    not_after: u64,
) -> [u8; STATEMENT_BYTES] {
    CreateStatement {
        genesis_digest: *genesis_digest,
        account: *account,
        host: *host,
        vault: vault_bytes(vault_id),
        write_key_sha256: write_key.sha256(),
        not_after,
    }
    .to_bytes()
}

/// The host's time check at admit (section 3), with `now` from its own clock.
///
/// `now == not_after` and `not_after == now + 3600` are still accepted. The commit does not check this again.
///
/// # Errors
/// [`CreateError::Expired`] when `now > not_after`; [`CreateError::NotAfterTooFar`] when `not_after > now + 3600`.
pub fn check_not_after(now: u64, not_after: u64) -> Result<(), CreateError> {
    if now > not_after {
        return Err(CreateError::Expired);
    }
    // A clock this close to u64::MAX cannot be exceeded by any not_after, so saturating is exact here.
    if not_after > now.saturating_add(NOT_AFTER_MAX_AHEAD_SECS) {
        return Err(CreateError::NotAfterTooFar);
    }
    Ok(())
}

/// Reads a create signature from unpadded base64url: exactly 3,373 bytes, both halves present.
///
/// # Errors
/// [`CreateError::Malformed`] for any other length (an Ed25519 or ML-DSA half alone, a truncated signature) or
/// non-canonical base64url.
pub fn signature_from_b64(text: &str) -> Result<Signature, CreateError> {
    // Bound the text before decoding, so a huge input costs nothing.
    if text.len() != SIGNATURE_B64_LEN {
        return Err(CreateError::Malformed);
    }
    let bytes = B64.decode(text).map_err(|_| CreateError::Malformed)?;
    let bytes: [u8; SIGNATURE_BYTES] = bytes.try_into().map_err(|_| CreateError::Malformed)?;
    Ok(Signature::from_bytes(bytes))
}

/// Checks a create signature (unpadded base64url) over `statement` under [`labels::CREATE_CONTEXT`] with the pinned
/// key. Both halves must verify (D434); the Ed25519 half is checked strictly, which refuses non-canonical signatures.
///
/// The statement is the one the host built ([`create_statement_message`]), never bytes from the request.
///
/// # Errors
/// [`CreateError::Malformed`] for a signature of the wrong length or encoding; [`CreateError::BadSignature`] when
/// either half fails, including a signature made under the write or delete context or by another key.
pub fn verify_create_statement(
    public_key: &CreatePublicKey,
    statement: &[u8; STATEMENT_BYTES],
    signature_b64: &str,
) -> Result<(), CreateError> {
    let signature = signature_from_b64(signature_b64)?;
    // The bytes were checked when the CreatePublicKey was made; checking again keeps this the only way in.
    let key = PublicKey::from_bytes(public_key.as_bytes()).map_err(|_| CreateError::Malformed)?;
    key.verify(labels::CREATE_CONTEXT, statement, &signature)
        .map_err(|_| CreateError::BadSignature)
}

/// An account's private create key, derived from `AccountDek` on a device that is unlocked. Nothing stores or syncs it
/// (D503): a device derives it for each create and drops it. Its seeds and expanded keys are wiped on drop
/// ([`infraternal_sig::SecretKey`]).
pub struct CreateSigningKey(infraternal_sig::SecretKey);

impl CreateSigningKey {
    /// Derives the create key of `account` (16 raw bytes) from the account key, as section 2 of the contract says.
    ///
    /// Every unlocked device of the account derives the same key, so one pin serves the account. HKDF writes the seeds
    /// into a [`zeroize::Zeroizing`] buffer, which moves into the secret key, and the HMAC state inside HKDF is wiped
    /// on drop (the workspace builds `hmac` and `sha2` with `zeroize`). The wipe is best effort, not complete: the
    /// `hkdf` crate drops the extracted PRK without wiping it and keeps its expand blocks (the seeds themselves) on its
    /// own stack, and moving the buffer and the key copies their bytes. Stale stack after a derive can therefore still
    /// hold material that recomputes the seeds. [`crate::write_proof::WriteSigningKey::derive`] has the same gap;
    /// closing both means an HKDF written into wiped blocks, left for a later slice. The info is public (a fixed prefix
    /// and the account ID), so it is not wiped.
    #[must_use]
    pub fn derive(account_dek: &AccountDek, account: &[u8; 16]) -> Self {
        let info = key_info(account);
        let mut seeds = zeroize::Zeroizing::new([0u8; SECRET_KEY_BYTES]);
        hkdf::Hkdf::<Sha256>::new(None, account_dek.as_bytes())
            .expand(&info, seeds.as_mut())
            // 64 bytes is far below HKDF-SHA256's 8160-byte output limit, so expand cannot fail.
            .unwrap_or_else(|_| unreachable!("64-byte HKDF output"));
        Self(infraternal_sig::SecretKey::from_seed_bytes(seeds))
    }

    /// The public half, which the genesis signer pins for the account (section 8).
    #[must_use]
    pub fn public(&self) -> CreatePublicKey {
        CreatePublicKey(Box::new(self.0.public_key().to_bytes()))
    }

    /// Signs a create statement under [`labels::CREATE_CONTEXT`] and returns the signature as unpadded base64url
    /// (4,498 characters). The ML-DSA half is hedged with fresh randomness, so two signatures of one statement differ
    /// in that half; both verify.
    ///
    /// # Errors
    /// [`CreateError::SigningFailed`] when the platform gives no randomness or signing fails.
    pub fn sign(&self, statement: &[u8; STATEMENT_BYTES]) -> Result<String, CreateError> {
        let signature = self
            .0
            .sign(labels::CREATE_CONTEXT, statement)
            .map_err(|_| CreateError::SigningFailed)?;
        Ok(B64.encode(signature.as_bytes()))
    }
}

/// The 50-byte HKDF info of the create key: [`labels::KEY_INFO`] then the 16 raw account bytes.
fn key_info(account: &[u8; 16]) -> [u8; KEY_INFO_BYTES] {
    let mut info = [0u8; KEY_INFO_BYTES];
    let (prefix, rest) = info.split_at_mut(labels::KEY_INFO.len());
    prefix.copy_from_slice(labels::KEY_INFO.as_bytes());
    rest.copy_from_slice(account);
    info
}

/// The format's tests and vectors, kept in their own file.
#[cfg(test)]
#[path = "create_statement_tests.rs"]
mod tests;
