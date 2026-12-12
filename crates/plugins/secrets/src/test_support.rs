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

/// Everything a device sends to write one vault file through
/// `secrets.vault.owner_put_chunk`, signed as the device signs it (#830, D434).
///
/// Tests take it apart to send what a hostile relay would: another file under
/// the same proof, a proof over another write, a key where none belongs.
pub struct OwnerUpload {
    /// The exact file bytes, as sent.
    pub raw: Vec<u8>,
    /// The vault the requests name.
    pub vault_id: VaultId,
    /// The request id the requests name.
    pub request_id: String,
    /// The chunks and their links.
    pub chain: crate::write_proof::WriteChain,
    /// The composite proof, unpadded base64url, sent on chunk 0.
    pub proof: String,
    /// The ciphertext digest sent on chunk 0 (64 lowercase hex).
    pub ciphertext_sha256: String,
    /// The public write key sent on chunk 0 of a create.
    pub write_public_key: Option<String>,
    /// The wrap sent on the final chunk of a create.
    pub wrap: Option<String>,
}

/// Signs the upload of `envelope` with the write key of `vault_key`, as the
/// write over `signed_expected`. A create passes its `wrap`: the chunks are
/// then cut small enough for chunk 0 to carry the key and the final chunk the
/// wrap, and the key is sent.
///
/// # Errors
/// A [`crate::write_proof::WriteProofError`] when the envelope cannot be
/// signed (an empty file, a request id the format refuses).
pub fn sign_owner_upload(
    vault_key: &VaultKey,
    envelope: &VaultEnvelope,
    signed_expected: u64,
    wrap: Option<&str>,
) -> Result<OwnerUpload, crate::write_proof::WriteProofError> {
    use crate::{
        owner::{CREATE_CHUNK_BYTES, CREATE_FIRST_CHUNK_BYTES, WRITE_FIRST_CHUNK_BYTES},
        plugin::MAX_VAULT_CHUNK_BYTES,
    };
    let (first, rest) = if wrap.is_some() {
        (CREATE_FIRST_CHUNK_BYTES, CREATE_CHUNK_BYTES)
    } else {
        (WRITE_FIRST_CHUNK_BYTES, MAX_VAULT_CHUNK_BYTES)
    };
    sign_owner_upload_cut(vault_key, envelope, signed_expected, wrap, first, rest)
}

/// [`sign_owner_upload`] with the chunk sizes chosen by the caller: chunk 0
/// holds `first` file bytes and every later chunk `rest`.
///
/// Tests of a hostile relay use it to add a field the honest layout has no room
/// for (a key on a later write, the proof again on chunk 1) and still keep each
/// request inside the 8 KiB action limit. The host then refuses the request
/// for that field and not for its size, which is what the test means to show.
///
/// # Errors
/// As [`sign_owner_upload`], and when `first` or `rest` is zero.
pub fn sign_owner_upload_cut(
    vault_key: &VaultKey,
    envelope: &VaultEnvelope,
    signed_expected: u64,
    wrap: Option<&str>,
    first: usize,
    rest: usize,
) -> Result<OwnerUpload, crate::write_proof::WriteProofError> {
    use crate::write_proof::{
        WriteChain, WriteProofError, WriteSigningKey, digest_from_hex, write_proof_message,
    };
    let raw = serde_json::to_vec(envelope).map_err(|_| WriteProofError::InvalidRequest)?;
    let chain = WriteChain::build(&raw, first, rest, wrap.map(str::as_bytes))?;
    let digest = digest_from_hex(&envelope.ciphertext_sha256)?;
    let message = write_proof_message(
        &envelope.vault_id,
        signed_expected,
        signed_expected.saturating_add(1),
        &envelope.request_id,
        raw.len() as u64,
        &digest,
        &chain.head,
    )?;
    let signer = WriteSigningKey::derive(vault_key, &envelope.vault_id);
    Ok(OwnerUpload {
        proof: signer.prove_write(&message)?,
        write_public_key: wrap.map(|_| signer.public().to_b64()),
        wrap: wrap.map(str::to_owned),
        ciphertext_sha256: envelope.ciphertext_sha256.clone(),
        vault_id: envelope.vault_id.clone(),
        request_id: envelope.request_id.clone(),
        chain,
        raw,
    })
}

impl OwnerUpload {
    /// One `owner_put_chunk` input per chunk, in order, for a write over
    /// `expected_generation`: chunk 0 carries the proof, the digest and any
    /// key; the final chunk any wrap; every chunk its link.
    #[must_use]
    pub fn requests(&self, expected_generation: u64) -> Vec<crate::owner::OwnerPutChunkRequest> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        let count = self.chain.chunks.len();
        self.chain
            .chunks
            .iter()
            .enumerate()
            .map(|(index, chunk)| {
                // A chunk past the end of a file someone shortened is sent empty, and refused.
                let end = (chunk.offset + chunk.len).min(self.raw.len());
                let start = chunk.offset.min(end);
                crate::owner::OwnerPutChunkRequest {
                    vault_id: self.vault_id.clone(),
                    expected_generation,
                    request_id: self.request_id.clone(),
                    total_bytes: self.raw.len(),
                    offset: chunk.offset,
                    data_b64: B64.encode(&self.raw[start..end]),
                    next_link: crate::write_proof::link_to_b64(&chunk.next_link),
                    write_proof: (index == 0).then(|| self.proof.clone()),
                    ciphertext_sha256: (index == 0).then(|| self.ciphertext_sha256.clone()),
                    write_public_key: self.write_public_key.clone().filter(|_| index == 0),
                    wrap: self.wrap.clone().filter(|_| index + 1 == count),
                }
            })
            .collect()
    }

    /// The proven write the host makes of this upload when every check holds:
    /// the chain checked chunk by chunk from the proof, against the write key
    /// of `vault_key`, for store-level tests that commit without the action
    /// layer. It counts as a create when the upload sends its key.
    ///
    /// # Errors
    /// [`crate::store::StorageError::ProofRefused`] when the proof or chain
    /// does not hold for `expected_generation`.
    pub fn proven(
        &self,
        vault_key: &VaultKey,
        expected_generation: u64,
    ) -> Result<crate::store::ProvenWrite, crate::store::StorageError> {
        use crate::{
            store::{ProvenWrite, StorageError},
            write_proof::{ChainCheck, WriteSigningKey, digest_from_hex},
        };
        let refused = |_| StorageError::ProofRefused;
        let key = WriteSigningKey::derive(vault_key, &self.vault_id).public();
        let mut chunks = self.chain.chunks.iter();
        let first = chunks.next().ok_or(StorageError::ProofRefused)?;
        let mut chain = ChainCheck::start(
            &key,
            &self.vault_id,
            expected_generation,
            &self.request_id,
            self.raw.len() as u64,
            &digest_from_hex(&self.ciphertext_sha256).map_err(refused)?,
            &self.raw[..first.len],
            &first.next_link,
            &self.proof,
        )
        .map_err(refused)?;
        for chunk in chunks {
            chain
                .next(
                    chunk.offset as u64,
                    &self.raw[chunk.offset..chunk.offset + chunk.len],
                    &chunk.next_link,
                )
                .map_err(refused)?;
        }
        ProvenWrite::from_chain(
            &chain,
            key,
            self.write_public_key.is_some(),
            self.wrap.clone(),
        )
    }
}
