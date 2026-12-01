//! Writers that skip the checks every product writer goes through (#609).
//!
//! Only tests enable the `test-support` feature: they need to build vault files
//! that no reader accepts, and envelopes around arbitrary bytes. Product code
//! seals vaults with [`crate::kdbx::seal_kdbx_update`].

use crate::{
    envelope::{EnvelopeError, VaultEnvelope, VaultId, VaultKey},
    kdbx::KdbxError,
};
use keepass::Database;

/// Serializes `db` into KDBX 4.1 bytes without trimming or reopening it.
///
/// # Errors
/// Returns [`KdbxError::SaveFailed`] if serialization fails.
pub fn save_kdbx_bytes(db: &Database, vault_key: &VaultKey) -> Result<Vec<u8>, KdbxError> {
    crate::kdbx::save_kdbx_bytes(db, vault_key)
}

/// Seals arbitrary bytes into an authenticated envelope.
///
/// # Errors
/// Returns an [`EnvelopeError`] if `generation` is zero, `request_id` is invalid,
/// `payload` exceeds the size ceiling, or encryption fails.
pub fn seal_vault_envelope(
    vault_id: &VaultId,
    generation: u64,
    vault_key: &VaultKey,
    request_id: &str,
    payload: &[u8],
) -> Result<VaultEnvelope, EnvelopeError> {
    crate::envelope::seal_vault_envelope(vault_id, generation, vault_key, request_id, payload)
}
