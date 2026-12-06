//! Writers that skip the checks every product writer goes through, and a reader
//! that shows a vault file as written (#609).
//!
//! Only tests enable the `test-support` feature: they need to build vault files
//! that no reader accepts, envelopes around arbitrary bytes, and to see what a
//! sealed file holds. Product code seals vaults with
//! [`crate::kdbx::seal_kdbx_update`] and opens them with
//! [`crate::kdbx::open_kdbx_bytes`].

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

/// Opens a vault file without removing anything [`crate::kdbx::open_kdbx_bytes`]
/// removes, under the same reader limits.
///
/// # Errors
/// Returns [`KdbxError::OpenFailed`] if a reader would refuse the file.
pub fn open_kdbx_bytes_as_written(
    bytes: &[u8],
    vault_key: &VaultKey,
) -> Result<Database, KdbxError> {
    crate::kdbx::read_kdbx_bytes(bytes, vault_key)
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

/// Loopback-only HTTPS forwarding fixture for plaintext release tests.
#[cfg(all(target_os = "linux", feature = "credential-proxy"))]
pub mod proxy;
