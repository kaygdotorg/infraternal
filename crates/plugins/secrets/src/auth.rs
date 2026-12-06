//! Scoped HMAC-SHA256 transfer authorisation grants for explicit Secrets nodes.
//!
//! Every read, head, or conditional write against a Secrets node carries a
//! short-lived [`TransferGrant`] signed by the deployment authority. Grants are
//! bound to one `node_id`, one `vault_id`, one [`TransferAction`], and (for
//! writes) one `expected_generation`, preventing replay across nodes, vaults,
//! or actions.

use crate::envelope::{VaultId, validate_request_id};
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use aws_lc_rs::hmac;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Operation authorised by a [`TransferGrant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferAction {
    /// Read vault metadata (`head`) or download the encrypted envelope (`get`).
    Read,
    /// Perform a conditional encrypted envelope write (`put`).
    Write,
}

impl TransferAction {
    /// Returns the canonical lowercase action label embedded in signed grant payloads.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Errors returned when verifying a [`TransferGrant`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransferAuthError {
    /// The grant targets a different node than the receiving Secrets node.
    #[error("transfer grant is bound to a different node")]
    NodeMismatch,
    /// The grant targets a different vault than the requested operation.
    #[error("transfer grant is bound to a different vault")]
    VaultMismatch,
    /// The grant does not permit the requested action (`read` vs `write`).
    #[error("transfer grant does not authorise this action")]
    ActionMismatch,
    /// The grant's expected generation does not match the conditional write request.
    #[error("transfer grant expected generation mismatch")]
    ExpectedGenerationMismatch,
    /// The grant has passed its `expires_at` deadline.
    #[error("transfer grant has expired")]
    Expired,
    /// A grant field (`actor_id`, `node_id`, or `request_id`) is empty or malformed.
    #[error("transfer grant contains an invalid field")]
    MalformedField,
    /// The HMAC-SHA256 signature is missing, malformed, or invalid.
    #[error("transfer grant signature verification failed")]
    InvalidSignature,
}

/// Signed capability authorising one Secrets node transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferGrant {
    /// Target Secrets node identifier.
    pub node_id: String,
    /// Opaque vault identifier authorised by this grant.
    pub vault_id: VaultId,
    /// Permitted operation (`read` or `write`).
    pub action: TransferAction,
    /// Required conditional write base generation (`Some(n)` for `Write`, `None` for `Read`).
    pub expected_generation: Option<u64>,
    /// Opaque actor identifier (account or workload ID) for audit records.
    pub actor_id: String,
    /// Unique request identifier (`1..=64` ASCII `[A-Za-z0-9_-]`).
    pub request_id: String,
    /// Inclusive expiry timestamp in Unix seconds.
    pub expires_at: i64,
    /// Canonical unpadded base64url HMAC-SHA256 tag (32 bytes).
    pub signature: String,
}

/// Deployment authority key that signs and verifies [`TransferGrant`] tokens.
///
/// The raw secret bytes are zeroized on drop and redacted from `Debug` output.
#[derive(Clone)]
pub struct TransferAuthority([u8; 32]);

impl Drop for TransferAuthority {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for TransferAuthority {}

impl TransferAuthority {
    /// Constructs a [`TransferAuthority`] from a 32-byte shared HMAC key.
    #[must_use]
    pub const fn from_bytes(secret: [u8; 32]) -> Self {
        Self(secret)
    }

    /// Signs a scoped [`TransferGrant`] for one Secrets node transfer.
    ///
    /// # Errors
    /// Returns [`TransferAuthError::MalformedField`] if `node_id`, `actor_id`,
    /// or `request_id` is invalid, or if `expected_generation` is inconsistent
    /// with `action`.
    pub fn issue(
        &self,
        node_id: &str,
        vault_id: &VaultId,
        action: TransferAction,
        expected_generation: Option<u64>,
        actor_id: &str,
        request_id: &str,
        expires_at: i64,
    ) -> Result<TransferGrant, TransferAuthError> {
        validate_grant_fields(node_id, actor_id, request_id, action, expected_generation)?;
        let message = canonical_grant_message(
            node_id,
            vault_id,
            action,
            expected_generation,
            actor_id,
            request_id,
            expires_at,
        );
        let tag = sign_message(&self.0, message.as_bytes())?;
        Ok(TransferGrant {
            node_id: node_id.to_owned(),
            vault_id: vault_id.clone(),
            action,
            expected_generation,
            actor_id: actor_id.to_owned(),
            request_id: request_id.to_owned(),
            expires_at,
            signature: B64.encode(tag),
        })
    }

    /// Verifies `grant` in constant time against the receiving node, vault, action, and clock.
    ///
    /// # Errors
    /// Returns a [`TransferAuthError`] if any binding check, expiry check, or
    /// HMAC verification fails.
    pub fn verify(
        &self,
        grant: &TransferGrant,
        expected_node_id: &str,
        expected_vault_id: &VaultId,
        expected_action: TransferAction,
        expected_generation: Option<u64>,
        now_unix_secs: i64,
    ) -> Result<(), TransferAuthError> {
        validate_grant_fields(
            &grant.node_id,
            &grant.actor_id,
            &grant.request_id,
            grant.action,
            grant.expected_generation,
        )?;
        if grant.node_id != expected_node_id {
            return Err(TransferAuthError::NodeMismatch);
        }
        if &grant.vault_id != expected_vault_id {
            return Err(TransferAuthError::VaultMismatch);
        }
        if grant.action != expected_action {
            return Err(TransferAuthError::ActionMismatch);
        }
        if grant.expected_generation != expected_generation {
            return Err(TransferAuthError::ExpectedGenerationMismatch);
        }
        if now_unix_secs > grant.expires_at {
            return Err(TransferAuthError::Expired);
        }

        let tag_bytes = B64
            .decode(&grant.signature)
            .map_err(|_| TransferAuthError::InvalidSignature)?;
        if tag_bytes.len() != 32 || B64.encode(&tag_bytes) != grant.signature {
            return Err(TransferAuthError::InvalidSignature);
        }

        let message = canonical_grant_message(
            &grant.node_id,
            &grant.vault_id,
            grant.action,
            grant.expected_generation,
            &grant.actor_id,
            &grant.request_id,
            grant.expires_at,
        );
        if verify_message(&self.0, message.as_bytes(), &tag_bytes) {
            Ok(())
        } else {
            Err(TransferAuthError::InvalidSignature)
        }
    }
}

/// The HMAC-SHA256 tag of a canonical grant message, from AWS-LC on native hosts.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn sign_message(key: &[u8], message: &[u8]) -> Result<[u8; 32], TransferAuthError> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, message)
        .as_ref()
        .try_into()
        .map_err(|_| TransferAuthError::InvalidSignature)
}

/// The HMAC-SHA256 tag of a canonical grant message, from the browser backend.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn sign_message(key: &[u8], message: &[u8]) -> Result<[u8; 32], TransferAuthError> {
    crate::browser_crypto::hmac_sha256(key, message)
        .map_err(|_| TransferAuthError::InvalidSignature)
}

/// Checks a grant tag in constant time, with AWS-LC on native hosts.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn verify_message(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, key), message, tag).is_ok()
}

/// Checks a grant tag in constant time, with the browser backend.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn verify_message(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    crate::browser_crypto::hmac_sha256_verify(key, message, tag)
}

impl std::fmt::Debug for TransferAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TransferAuthority([REDACTED])")
    }
}

/// Validates grant identifiers and ensures `expected_generation` is present only for writes.
fn validate_grant_fields(
    node_id: &str,
    actor_id: &str,
    request_id: &str,
    action: TransferAction,
    expected_generation: Option<u64>,
) -> Result<(), TransferAuthError> {
    if !is_safe_identifier(node_id) || !is_safe_identifier(actor_id) {
        return Err(TransferAuthError::MalformedField);
    }
    validate_request_id(request_id).map_err(|_| TransferAuthError::MalformedField)?;
    match (action, expected_generation) {
        (TransferAction::Write, Some(_)) | (TransferAction::Read, None) => Ok(()),
        _ => Err(TransferAuthError::MalformedField),
    }
}

/// Checks that a node or actor identifier is bounded ASCII without delimiters or control bytes.
pub(crate) fn is_safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Builds the domain-separated canonical message authenticated by a [`TransferGrant`] HMAC.
fn canonical_grant_message(
    node_id: &str,
    vault_id: &VaultId,
    action: TransferAction,
    expected_generation: Option<u64>,
    actor_id: &str,
    request_id: &str,
    expires_at: i64,
) -> String {
    let gen_str = expected_generation.map_or_else(|| "none".to_owned(), |g| g.to_string());
    format!(
        "infraternal/secrets/grant/v1|{node_id}|{}|{}|{gen_str}|{actor_id}|{request_id}|{expires_at}",
        vault_id.as_str(),
        action.as_str(),
    )
}
