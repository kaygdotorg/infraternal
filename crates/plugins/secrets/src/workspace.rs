//! Account-encrypted workspace snapshots for the existing control link (D418, D424).
//!
//! The coordinator can compare opaque heads. Only a client holding the account
//! DEK can authenticate the account, revision, parent and document together.

// SPDX-License-Identifier: AGPL-3.0-only

use crate::unlock::{AccountDek, WRAP_NONCE_BYTES, WRAP_SALT_BYTES, derived_cipher};
use aes_gcm::{
    Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Client-side journal, offline restore and conflict rebase.
pub mod sync;

/// Largest serialized workspace document before sealing.
pub const MAX_WORKSPACE_BYTES: usize = 48 * 1024;
/// Largest revision that browser clients can represent exactly.
pub const MAX_REVISION: u64 = (1 << 53) - 1;
/// Capacity for a base64 envelope and the small control-frame header.
pub const MAX_WORKSPACE_FRAME: usize = 72 * 1024;
/// Salt, nonce and authentication tag overhead before base64 encoding.
const OVERHEAD: usize = WRAP_SALT_BYTES + WRAP_NONCE_BYTES + 16;
/// Start of the authenticated ciphertext in a sealed message.
const PREFIX: usize = WRAP_SALT_BYTES + WRAP_NONCE_BYTES;

/// A digest of an exact ciphertext at its authenticated revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Positive revision of the ciphertext.
    pub revision: u64,
    /// SHA-256 of the revision, parent and sealed bytes.
    pub digest: [u8; 32],
}

/// The whole coordinator-visible snapshot. Base64url fields use no padding.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Positive revision authenticated with the account and parent.
    revision: u64,
    /// Previous authenticated head, or absence for the first write.
    parent: Option<Checkpoint>,
    /// Base64url salt, nonce, ciphertext and authentication tag.
    sealed: String,
}

/// The existing control-link action for a workspace compare-and-set.
pub const SAVE_ACTION: &str = "workspace.save";
/// The existing control-link topic for the current encrypted workspace.
pub const STATE_TOPIC: &str = "workspace.state";

/// A save request bound to the current authenticated control-link session.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveRequest {
    /// Public credential incarnation from the link handshake.
    pub session_incarnation: String,
    /// New head and its expected parent.
    pub envelope: Envelope,
}

/// Initial or changed workspace head sent only to the authenticated account.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateEvent {
    /// The current head, or no saved workspace yet.
    pub envelope: Option<Envelope>,
}

/// Compare-and-set outcome. A conflict is sent with the control result's OK bit clear.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SaveResult {
    /// The exact envelope is committed.
    Saved {
        /// Identity to match with the next authenticated snapshot.
        checkpoint: Checkpoint,
    },
    /// Another revision is current. Refresh from the state subscription.
    Conflict {
        /// Coordinator's current head hint. Authenticate the snapshot before using it.
        head: Option<Checkpoint>,
    },
}

/// Workspace refusals suitable for clients. No error includes account data.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// Invalid revision, encoding, document, or client state.
    #[error("invalid workspace data")]
    Invalid,
    /// The snapshot or local journal exceeds its byte limit.
    #[error("workspace data is too large")]
    TooLarge,
    /// The snapshot or journal failed AEAD authentication.
    #[error("workspace authentication failed")]
    Authentication,
    /// The operating system could not supply random bytes.
    #[error("workspace randomness is unavailable")]
    RandomUnavailable,
    /// First use requires a checkpoint from a trusted source outside the coordinator.
    #[error("a trusted workspace checkpoint is required")]
    TrustedCheckpointRequired,
    /// An authenticated snapshot contradicts a previously observed head.
    #[error("workspace history moved backwards or changed at a known revision")]
    Rollback,
    /// The local journal conflicts with the version kept in protected storage.
    #[error("workspace journal was replaced")]
    JournalReplaced,
    /// An edit could not be applied to the authenticated layout.
    #[error("workspace edit could not be applied")]
    Edit,
    /// An attempted save may have committed before its receipt was retired.
    #[error("workspace save confirmation was retired")]
    ReceiptRetired,
    /// The writer must archive its journal before starting from a recovered head.
    #[error("workspace recovery is required")]
    RecoveryRequired,
}

impl Envelope {
    /// The compare-and-set precondition. Absence means the account has no head.
    #[must_use]
    pub const fn parent(&self) -> Option<Checkpoint> {
        self.parent
    }

    /// Validate the public shape and compute the exact ciphertext's identity.
    ///
    /// # Errors
    /// Refuses malformed or oversized envelopes. Authentication is client-only.
    pub fn checkpoint(&self) -> Result<Checkpoint, Error> {
        let bytes = self.checked_bytes()?;
        Ok(self.identify(&bytes))
    }

    /// Include the clear parent in the identity as well as authenticating it with AEAD.
    fn identify(&self, bytes: &[u8]) -> Checkpoint {
        let mut digest = Sha256::new();
        digest.update(self.revision.to_be_bytes());
        if let Some(parent) = self.parent {
            digest.update(parent.revision.to_be_bytes());
            digest.update(parent.digest);
        }
        digest.update(bytes);
        Checkpoint {
            revision: self.revision,
            digest: digest.finalize().into(),
        }
    }

    /// Check revision continuity and bound the allocation before decoding.
    fn checked_bytes(&self) -> Result<Vec<u8>, Error> {
        if next_revision(self.parent)? != self.revision {
            return Err(Error::Invalid);
        }
        decode(&self.sealed, MAX_WORKSPACE_BYTES)
    }
}

/// Compute the revision the next envelope must carry.
fn next_revision(parent: Option<Checkpoint>) -> Result<u64, Error> {
    match parent {
        None => Ok(1),
        Some(parent) if (1..MAX_REVISION).contains(&parent.revision) => Ok(parent.revision + 1),
        Some(_) => Err(Error::Invalid),
    }
}

/// An account-bound view of the existing unlocked DEK. A caller can borrow it
/// for local workspace work without exposing the DEK itself.
pub struct WorkspaceKey<'a> {
    account: &'a str,
    dek: &'a AccountDek,
}

impl<'a> WorkspaceKey<'a> {
    /// Use an existing account DEK and the account ID it belongs to.
    ///
    /// # Errors
    /// Refuses an empty account ID or an ID longer than 128 bytes.
    pub fn new(account: &'a str, dek: &'a AccountDek) -> Result<Self, Error> {
        if account.is_empty() || account.len() > 128 {
            return Err(Error::Invalid);
        }
        Ok(Self { account, dek })
    }

    /// Encrypt the next document against the current authenticated checkpoint.
    ///
    /// # Errors
    /// Refuses an invalid revision, excess size or a sealing failure.
    pub fn seal(&self, parent: Option<Checkpoint>, document: &[u8]) -> Result<Envelope, Error> {
        let revision = next_revision(parent)?;
        let sealed = self.encrypt(
            &self.aad(b"snapshot", revision, parent),
            document,
            MAX_WORKSPACE_BYTES,
        )?;
        Ok(Envelope {
            revision,
            parent,
            sealed,
        })
    }

    /// Authenticate a received document and return its checkpoint and wiped plaintext.
    ///
    /// # Errors
    /// Refuses malformed input and ciphertext that fails authentication.
    pub fn open(&self, envelope: &Envelope) -> Result<(Checkpoint, Zeroizing<Vec<u8>>), Error> {
        let bytes = envelope.checked_bytes()?;
        let document = self.decrypt(
            &self.aad(b"snapshot", envelope.revision, envelope.parent),
            &bytes,
        )?;
        Ok((envelope.identify(&bytes), document))
    }

    /// Build unambiguous, domain-separated context for both the HKDF and AEAD.
    fn aad(&self, purpose: &[u8], revision: u64, parent: Option<Checkpoint>) -> Vec<u8> {
        let mut aad = b"infraternal/workspace/v1".to_vec();
        aad.push(0);
        aad.extend_from_slice(purpose);
        aad.push(0);
        aad.push(u8::try_from(self.account.len()).unwrap_or_default());
        aad.extend_from_slice(self.account.as_bytes());
        aad.extend_from_slice(&revision.to_be_bytes());
        if let Some(parent) = parent {
            aad.extend_from_slice(&parent.revision.to_be_bytes());
            aad.extend_from_slice(&parent.digest);
        }
        aad
    }

    /// Seal a bounded message with fresh salt and nonce, using the Secrets key derivation.
    fn encrypt(&self, aad: &[u8], plaintext: &[u8], limit: usize) -> Result<String, Error> {
        if plaintext.len() > limit {
            return Err(Error::TooLarge);
        }
        let prefix = crate::os_random::array::<PREFIX>().map_err(|_| Error::RandomUnavailable)?;
        let (salt, nonce) = prefix.split_at(WRAP_SALT_BYTES);
        let nonce = <[u8; WRAP_NONCE_BYTES]>::try_from(nonce).map_err(|_| Error::Invalid)?;
        let cipher =
            derived_cipher(salt, self.dek.as_bytes(), aad).map_err(|_| Error::Authentication)?;
        let mut bytes = Vec::with_capacity(plaintext.len() + OVERHEAD);
        bytes.extend_from_slice(&prefix);
        bytes.extend_from_slice(
            &cipher
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| Error::Authentication)?,
        );
        Ok(BASE64.encode(bytes))
    }

    /// Open a structurally checked sealed message using the same account and context.
    fn decrypt(&self, aad: &[u8], bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (prefix, ciphertext) = bytes.split_at(PREFIX);
        let (salt, nonce) = prefix.split_at(WRAP_SALT_BYTES);
        let nonce = <[u8; WRAP_NONCE_BYTES]>::try_from(nonce).map_err(|_| Error::Invalid)?;
        let cipher =
            derived_cipher(salt, self.dek.as_bytes(), aad).map_err(|_| Error::Authentication)?;
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Authentication)
    }
}

/// Reject oversized base64 before allocating and require the canonical spelling.
fn decode(sealed: &str, limit: usize) -> Result<Vec<u8>, Error> {
    if sealed.len() > ((limit + OVERHEAD) * 4).div_ceil(3) {
        return Err(Error::TooLarge);
    }
    let bytes = BASE64.decode(sealed).map_err(|_| Error::Invalid)?;
    if bytes.len() < OVERHEAD || bytes.len() > limit + OVERHEAD {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}
