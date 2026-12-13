//! Writers that skip the checks every product writer goes through, and a reader
//! that shows a vault file as written (#609).
//!
//! Only tests enable the `test-support` feature: they need to build vault files
//! that no reader accepts, envelopes around arbitrary bytes, and to see what a
//! sealed file holds. Product code seals vaults with
//! [`crate::kdbx::seal_kdbx_update`] and opens them with
//! [`crate::kdbx::open_kdbx_bytes`].
//!
//! It also signs uploads and create admissions the way a device does
//! ([`sign_owner_upload`], [`sign_create_request`]) and pins create keys in
//! memory ([`TestCreateKeys`]), so tests can drive a host end to end and take
//! the requests apart to send what a hostile relay would.

use crate::{
    create_admission::{OwnerCreateRequest, account_to_text},
    create_keys::{CreateKeySource, PinnedCreateKey},
    create_statement::{
        CreateError, CreatePublicKey, CreateSigningKey, GENESIS_DIGEST_BYTES,
        create_statement_message,
    },
    envelope::{EnvelopeError, VaultEnvelope, VaultId, VaultKey},
    kdbx::KdbxError,
    write_proof::WritePublicKey,
};
use keepass::Database;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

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
    /// The vault's public write key (unpadded base64url): what a create's
    /// admission names. No honest chunk carries it.
    pub public_key: String,
    /// A write key sent on chunk 0: `None` from the signers here, since no
    /// chunk carries one any more (contracts/secrets-create.md §6). Tests set
    /// it to send what a hostile relay would, and the host refuses it.
    pub write_public_key: Option<String>,
    /// The wrap sent on the final chunk of a create (and of a create sent
    /// again after a lost reply).
    pub wrap: Option<String>,
}

/// Signs the upload of `envelope` with the write key of `vault_key`, as the
/// write over `signed_expected`. A create passes its `wrap`: the chunks are
/// then cut in 2 KiB pieces so the final chunk has room for the wrap, chunk 0
/// is never the last one, and the create is admitted first with
/// [`OwnerUpload::public_key`].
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
        // A create's last chunk carries the wrap, so chunk 0 is never the whole file.
        let len = serde_json::to_vec(envelope)
            .map_err(|_| crate::write_proof::WriteProofError::InvalidRequest)?
            .len();
        (
            CREATE_FIRST_CHUNK_BYTES.min(len.saturating_sub(1)).max(1),
            CREATE_CHUNK_BYTES,
        )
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
        public_key: signer.public().to_b64(),
        write_public_key: None,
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
    /// key a test added; the final chunk any wrap; every chunk its link.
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
    /// layer. It is a write to an existing vault (no admission), so the store
    /// refuses it for a vault that does not exist yet; see
    /// [`Self::proven_create`].
    ///
    /// # Errors
    /// [`crate::store::StorageError::ProofRefused`] when the proof or chain
    /// does not hold for `expected_generation`.
    pub fn proven(
        &self,
        vault_key: &VaultKey,
        expected_generation: u64,
    ) -> Result<crate::store::ProvenWrite, crate::store::StorageError> {
        self.proven_from(vault_key, expected_generation, None)
    }

    /// Like [`Self::proven`], for a create (over generation 0) admitted with
    /// `origin`: what the host makes of an admitted create's upload.
    ///
    /// # Errors
    /// As [`Self::proven`].
    pub fn proven_create(
        &self,
        vault_key: &VaultKey,
        origin: crate::create_keys::CreateOrigin,
    ) -> Result<crate::store::ProvenWrite, crate::store::StorageError> {
        self.proven_from(vault_key, 0, Some(origin))
    }

    /// The shared body of [`Self::proven`] and [`Self::proven_create`].
    fn proven_from(
        &self,
        vault_key: &VaultKey,
        expected_generation: u64,
        origin: Option<crate::create_keys::CreateOrigin>,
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
        ProvenWrite::from_chain(&chain, key, origin, self.wrap.clone())
    }
}

/// An in-memory create key source for tests: a fixed genesis and host ID and
/// the pins a test sets, each parsed once when pinned, as a real source keeps
/// them. The genesis can be changed or removed to show the commit re-check.
pub struct TestCreateKeys {
    /// The verified genesis digest, or `None` for a host without one.
    genesis: Mutex<Option<[u8; GENESIS_DIGEST_BYTES]>>,
    /// This host's installation ID.
    host: [u8; 16],
    /// Parsed pins by account.
    pins: Mutex<HashMap<[u8; 16], Arc<PinnedCreateKey>>>,
}

impl Default for TestCreateKeys {
    /// [`TestCreateKeys::GENESIS`] and [`TestCreateKeys::HOST`], no pins.
    fn default() -> Self {
        Self {
            genesis: Mutex::new(Some(Self::GENESIS)),
            host: Self::HOST,
            pins: Mutex::new(HashMap::new()),
        }
    }
}

impl TestCreateKeys {
    /// The genesis digest a fresh source reports.
    pub const GENESIS: [u8; GENESIS_DIGEST_BYTES] = [0x47; GENESIS_DIGEST_BYTES];
    /// The installation ID a fresh source reports.
    pub const HOST: [u8; 16] = [0x48; 16];

    /// Pins `key` for `account`, replacing any earlier pin; `false` when the
    /// key does not parse (nothing changes then).
    #[must_use]
    pub fn pin(&self, account: [u8; 16], key: &CreatePublicKey) -> bool {
        let Ok(pinned) = PinnedCreateKey::new(key) else {
            return false;
        };
        self.pins
            .lock()
            .map(|mut pins| pins.insert(account, Arc::new(pinned)))
            .is_ok()
    }

    /// Removes `account`'s pin.
    pub fn unpin(&self, account: &[u8; 16]) {
        if let Ok(mut pins) = self.pins.lock() {
            pins.remove(account);
        }
    }

    /// Sets the genesis digest the source reports from now on.
    pub fn set_genesis(&self, genesis: Option<[u8; GENESIS_DIGEST_BYTES]>) {
        if let Ok(mut current) = self.genesis.lock() {
            *current = genesis;
        }
    }
}

impl CreateKeySource for TestCreateKeys {
    /// The pin [`TestCreateKeys::pin`] set for `account`.
    fn pinned(&self, account: &[u8; 16]) -> Option<Arc<PinnedCreateKey>> {
        self.pins.lock().ok()?.get(account).cloned()
    }

    /// The genesis [`TestCreateKeys::set_genesis`] set last.
    fn genesis_digest(&self) -> Option<[u8; GENESIS_DIGEST_BYTES]> {
        *self.genesis.lock().ok()?
    }

    /// [`TestCreateKeys::HOST`].
    fn host_id(&self) -> Option<[u8; 16]> {
        Some(self.host)
    }
}

/// Signs a `secrets.vault.owner_create` request as a device does: the ISC1
/// statement for `genesis`, `account`, `host`, `vault_id`, the write key
/// `write_key_b64` (unpadded base64url) and `not_after`, under `signer`.
///
/// # Errors
/// [`CreateError::Malformed`] when `write_key_b64` is not a write key;
/// [`CreateError::SigningFailed`] when signing fails.
pub fn sign_create_request(
    signer: &CreateSigningKey,
    genesis: &[u8; GENESIS_DIGEST_BYTES],
    account: &[u8; 16],
    host: &[u8; 16],
    vault_id: &VaultId,
    write_key_b64: &str,
    not_after: u64,
) -> Result<OwnerCreateRequest, CreateError> {
    let write_key = WritePublicKey::from_b64(write_key_b64).map_err(|_| CreateError::Malformed)?;
    let statement =
        create_statement_message(genesis, account, host, vault_id, &write_key, not_after);
    Ok(OwnerCreateRequest {
        vault_id: vault_id.clone(),
        account: account_to_text(account),
        not_after,
        write_public_key: write_key_b64.to_owned(),
        create_signature: signer.sign(&statement)?,
    })
}
