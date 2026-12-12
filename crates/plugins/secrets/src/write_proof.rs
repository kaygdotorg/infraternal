//! Per-vault write proofs: only a device that holds a vault's key can change what a Secrets host stores (#830, D495 Q6).
//!
//! The server relays vault calls between a person's devices and the host that stores the vault (D404), but it is
//! untrusted (D491): it must not be able to overwrite, replay, splice or replace a vault. So every write is signed
//! with a key that only the vault key can produce, and every chunk of the upload is chained to that signature.
//! The design, with the reasons and what it does not cover, is in `docs/design/secrets-write-proof.md`.
//!
//! - **Key (D434).** A composite ML-DSA-65 + Ed25519 key ([`infraternal_sig`], RFC 10073): both halves must verify.
//!   `seeds = HKDF-SHA256(ikm = vault key, salt = empty, info = "infraternal/secrets/write-key/v2|" + vault_id)`,
//!   64 bytes: the ML-DSA seed, then the Ed25519 seed. The host only ever sees the 1,984-byte public key, and a
//!   vault listing names it by its SHA-256 ([`WritePublicKey::sha256_hex`]).
//! - **Chain.** The sealed file (the exact envelope JSON bytes sent) is cut into chunks, and chunk `i` carries the
//!   32-byte link `h(i+1)` of the chunk after it ([`WriteChain`]). Each link hashes its chunk's index, offset, length
//!   and bytes together with the next link, and the last one is a terminator that binds the file length, the chunk
//!   count and, on a create, the vault's key wrap. So `h(0)` commits to every byte and to the order.
//! - **Proof.** One composite signature per write, sent on chunk 0, under the context
//!   [`labels::WRITE_CONTEXT`], over [`write_proof_message`]: the vault, the generation it replaces and the one it
//!   makes, the request id, the file length, the ciphertext digest and `h(0)`. The host computes `h(0)` from chunk 0 and the link it carries, checks
//!   the proof before it stages anything, then checks each later chunk against the link the chunk before it carried
//!   ([`ChainCheck`]). Nothing after chunk 0 needs a signature. A host's save receipt names the write by
//!   [`write_digest`], the SHA-256 of exactly those signed bytes (U5 contract §5, `contracts/u5-roles.md`).
//! - **Delete.** Signs [`delete_proof_message`] under [`labels::DELETE_CONTEXT`].
//!
//! Reads need no proof: the content is ciphertext either way. A read returns the stored key (or its hash in a list),
//! so a device can tell that a vault was created by someone else (a relay racing the first write) and refuse it.
//!
//! Every label, context and hash form lives in [`labels`]. The two contexts are the ones the U5 label registry reserves
//! for these proofs (`contracts/u5-roles.md` §7, frozen on `ju5-contract`); the vault is signed as its 16 raw bytes and
//! a key is named by the plain SHA-256 of its raw bytes, as in the U5 contract (§5, §6).
//!
//! This replaces the first version (`write/v1`), which signed with Ed25519 alone. Nothing stored the v1 format outside
//! tests, so there is no migration: a v1 key or proof is simply refused (wrong length).
//!
//! The whole module is built with the `codec` feature only: the message builders, the checks and signing
//! ([`WriteSigningKey`], which needs the vault key). The unlock-only build carries no signature code at all.

use crate::envelope::{VaultId, validate_request_id};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use infraternal_sig::{PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, Signature};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// The fixed strings of the write-proof format, in one place (D434, #830).
///
/// The two contexts are RFC 10073 `ctx` values reserved for these proofs in the U5 label registry
/// (`contracts/u5-roles.md` §7): a write proof never verifies as a delete, and neither verifies as any other composite
/// signature in the product. Hash labels end in a zero byte, so no label is a prefix of another and the fixed-width
/// fields after it cannot be read as part of the label.
pub mod labels {
    /// RFC 10073 context of a write proof.
    pub const WRITE_CONTEXT: &str = "infraternal/secrets/write/v2";
    /// RFC 10073 context of a delete proof.
    pub const DELETE_CONTEXT: &str = "infraternal/secrets/delete/v2";
    /// HKDF info prefix of the write key's seeds; the vault id follows it.
    pub const KEY_INFO: &str = "infraternal/secrets/write-key/v2|";
    /// Hash label of a chunk link.
    pub const LINK: &[u8] = b"infraternal secrets write link v1\0";
    /// Hash label of the chain terminator.
    pub const END: &[u8] = b"infraternal secrets write end v1\0";
}

/// Why a write key, proof or chunk was refused. Deliberately coarse: a caller learns only which check did not hold.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WriteProofError {
    /// The public key is not 1,984 bytes of canonical base64url, or its Ed25519 half is invalid, non-canonical or weak.
    #[error("invalid write key")]
    InvalidKey,
    /// The proof is malformed, or either half does not verify for this key and message.
    #[error("invalid write proof")]
    InvalidProof,
    /// A chunk does not continue the signed chain: wrong place, wrong bytes, wrong link, or the upload ended early.
    #[error("chunk does not follow the signed write")]
    InvalidChain,
    /// A field that goes into a signed message is not one the format allows (a request id, an empty chunk).
    #[error("invalid write request")]
    InvalidRequest,
}

/// A vault's public write key, as the Secrets host stores it beside the vault: ML-DSA-65 (1,952 bytes) then Ed25519 (32).
#[derive(Clone, PartialEq, Eq)]
pub struct WritePublicKey(Box<[u8; PUBLIC_KEY_BYTES]>);

impl std::fmt::Debug for WritePublicKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "WritePublicKey(sha256:{})", self.sha256_hex())
    }
}

impl WritePublicKey {
    /// Reads a key from unpadded base64url.
    ///
    /// The Ed25519 half must be canonical and not of small order (with such a key one signature can verify for many
    /// messages); [`infraternal_sig::PublicKey::from_bytes`] enforces both.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidKey`] for anything that is not exactly a valid composite public key.
    pub fn from_b64(text: &str) -> Result<Self, WriteProofError> {
        // Bound the text before decoding, so a huge input costs nothing.
        if text.len() != KEY_B64_LEN {
            return Err(WriteProofError::InvalidKey);
        }
        let bytes = B64.decode(text).map_err(|_| WriteProofError::InvalidKey)?;
        let bytes: Box<[u8; PUBLIC_KEY_BYTES]> = bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|_| WriteProofError::InvalidKey)?;
        Self::from_bytes(bytes)
    }

    /// Checks raw key bytes.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidKey`] as for [`Self::from_b64`].
    pub fn from_bytes(bytes: Box<[u8; PUBLIC_KEY_BYTES]>) -> Result<Self, WriteProofError> {
        PublicKey::from_bytes(&bytes).map_err(|_| WriteProofError::InvalidKey)?;
        Ok(Self(bytes))
    }

    /// The key as unpadded base64url (2,646 characters), the form a create and a head read carry.
    #[must_use]
    pub fn to_b64(&self) -> String {
        B64.encode(self.0.as_slice())
    }

    /// The raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// Lowercase hex SHA-256 of the raw key bytes: how a vault listing names the key, so a list page stays small. A
    /// device derives the key itself and compares this. Hex of [`Self::sha256`].
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        digest_to_hex(&self.sha256())
    }

    /// The key's short form (U5 contract §6): SHA-256 of the raw 1,984 bytes, no label, no length prefix. A save
    /// receipt's `write_key` is these bytes.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_slice()).into()
    }
}

/// Reads a 32-byte digest from 64 lowercase hex characters, the form envelopes and listings carry.
///
/// # Errors
/// [`WriteProofError::InvalidRequest`] for anything else.
pub fn digest_from_hex(text: &str) -> Result<[u8; 32], WriteProofError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(WriteProofError::InvalidRequest);
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(WriteProofError::InvalidRequest),
    };
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (nibble(bytes[2 * index])? << 4) | nibble(bytes[2 * index + 1])?;
    }
    Ok(out)
}

/// Lowercase hex of a 32-byte digest, the form envelopes and listings carry.
#[must_use]
pub fn digest_to_hex(bytes: &[u8; 32]) -> String {
    let mut out = [0u8; 64];
    // 64 bytes is exactly the hex of 32 bytes, so encoding cannot run out of room.
    base16ct::lower::encode_str(bytes, &mut out)
        .unwrap_or_default()
        .to_owned()
}

/// The 16 raw bytes of a vault id (`vault_` + 32 lowercase hex), the form every signed Secrets statement uses
/// (U5 contract §5).
#[must_use]
pub fn vault_bytes(vault_id: &VaultId) -> [u8; 16] {
    let hex = vault_id.as_str().as_bytes();
    let nibble = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        // A VaultId is validated as lowercase hex when parsed, so nothing else reaches here.
        _ => 0,
    };
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        let at = VAULT_ID_PREFIX_LEN + 2 * index;
        *byte = (nibble(hex[at]) << 4) | nibble(hex[at + 1]);
    }
    out
}

/// Length of the `vault_` prefix of a vault id.
const VAULT_ID_PREFIX_LEN: usize = 6;

/// The exact bytes a write proof signs, under [`labels::WRITE_CONTEXT`]:
///
/// ```text
/// vault [16] | expected_generation u64 | generation u64 | request_id_len u8 | request_id | total_bytes u64
///            | ciphertext_sha256 [32] | chain_head [32]
/// ```
///
/// Integers are big-endian. `generation` is the one the write makes (`expected_generation + 1`; the host checks the
/// envelope says the same before it commits). This is all a host knows when chunk 0 arrives, and it is enough: `h(0)` commits to every
/// byte of the sealed file (so to the envelope's generation, key binding, nonce and ciphertext) and, on a create, to the
/// key wrap. The ciphertext digest is carried as well so a host's save receipt can name the same value; the host checks
/// it against the envelope before it commits. The request id is 1 to 64 ASCII bytes and length-prefixed, and every other
/// field is fixed-width, so two different writes never give the same bytes. A host hashes these bytes into its save
/// receipt ([`write_digest`]).
///
/// # Errors
/// [`WriteProofError::InvalidRequest`] for a request id the envelope format does not allow.
pub fn write_proof_message(
    vault_id: &VaultId,
    expected_generation: u64,
    generation: u64,
    request_id: &str,
    total_bytes: u64,
    ciphertext_sha256: &[u8; 32],
    chain_head: &[u8; 32],
) -> Result<Vec<u8>, WriteProofError> {
    validate_request_id(request_id).map_err(|_| WriteProofError::InvalidRequest)?;
    let id_len = u8::try_from(request_id.len()).map_err(|_| WriteProofError::InvalidRequest)?;
    let mut out = Vec::with_capacity(16 + 8 + 8 + 1 + request_id.len() + 8 + 32 + 32);
    out.extend_from_slice(&vault_bytes(vault_id));
    out.extend_from_slice(&expected_generation.to_be_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.push(id_len);
    out.extend_from_slice(request_id.as_bytes());
    out.extend_from_slice(&total_bytes.to_be_bytes());
    out.extend_from_slice(ciphertext_sha256);
    out.extend_from_slice(chain_head);
    Ok(out)
}

/// `write_digest`: the SHA-256 of a [`write_proof_message`], which a host's save receipt (`ISR1`, U5 contract §5)
/// carries to name exactly this write. The host hashes the same bytes it verified the proof over.
#[must_use]
pub fn write_digest(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

/// The exact bytes a delete proof signs, under [`labels::DELETE_CONTEXT`]: `vault [16] | generation u64` (big-endian),
/// the generation being deleted.
#[must_use]
pub fn delete_proof_message(vault_id: &VaultId, generation: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&vault_bytes(vault_id));
    out.extend_from_slice(&generation.to_be_bytes());
    out
}

/// Checks a write proof (unpadded base64url of a 3,373-byte composite signature) over `message` under
/// [`labels::WRITE_CONTEXT`]. Both halves must verify (D434); the Ed25519 half is checked strictly, which refuses
/// non-canonical signatures.
///
/// # Errors
/// [`WriteProofError::InvalidKey`] when the stored key does not parse; [`WriteProofError::InvalidProof`] for any
/// malformed or wrong signature, including one where only one half holds or one made as a delete proof.
pub fn verify_write_proof(
    key: &WritePublicKey,
    message: &[u8],
    proof_b64: &str,
) -> Result<(), WriteProofError> {
    verify(key, labels::WRITE_CONTEXT, message, proof_b64)
}

/// Checks a delete proof over `message` under [`labels::DELETE_CONTEXT`], as [`verify_write_proof`] does for writes.
///
/// # Errors
/// As for [`verify_write_proof`].
pub fn verify_delete_proof(
    key: &WritePublicKey,
    message: &[u8],
    proof_b64: &str,
) -> Result<(), WriteProofError> {
    verify(key, labels::DELETE_CONTEXT, message, proof_b64)
}

/// Checks a composite proof under `context`.
fn verify(
    key: &WritePublicKey,
    context: &str,
    message: &[u8],
    proof_b64: &str,
) -> Result<(), WriteProofError> {
    let key = PublicKey::from_bytes(key.as_bytes()).map_err(|_| WriteProofError::InvalidKey)?;
    if proof_b64.len() != PROOF_B64_LEN {
        return Err(WriteProofError::InvalidProof);
    }
    let bytes = B64
        .decode(proof_b64)
        .map_err(|_| WriteProofError::InvalidProof)?;
    let bytes: [u8; SIGNATURE_BYTES] = bytes
        .try_into()
        .map_err(|_| WriteProofError::InvalidProof)?;
    key.verify(context, message, &Signature::from_bytes(bytes))
        .map_err(|_| WriteProofError::InvalidProof)
}

/// Length of a write key in unpadded base64url (2,646 characters).
pub const KEY_B64_LEN: usize = (PUBLIC_KEY_BYTES * 4).div_ceil(3);

/// Length of a proof in unpadded base64url (4,498 characters).
pub const PROOF_B64_LEN: usize = (SIGNATURE_BYTES * 4).div_ceil(3);

/// Length of a link in unpadded base64url (43 characters).
pub const LINK_B64_LEN: usize = 43;

/// The chunk length a link hashes, or `None` when `len` does not fit its u32 field.
///
/// Kept apart from [`chunk_link`] so the boundary (exactly `u32::MAX` fits, one more does not) can be tested without
/// allocating a 4 GiB chunk.
fn link_length(len: usize) -> Option<u32> {
    u32::try_from(len).ok()
}

/// Link `h(i)` of chunk `index` at `offset` holding `chunk`, followed by link `next`:
/// `SHA-256(LINK | index u32 BE | offset u64 BE | length u32 BE | chunk | next)`.
///
/// The fixed-width index, offset and length come before the variable bytes, and `next` is a fixed 32 bytes at the end,
/// so two different inputs never hash the same bytes. Returns `None` for a chunk whose length does not fit the u32
/// length field: a saturated length would let two chunks of different lengths hash the same field, so no link is made.
#[must_use]
pub fn chunk_link(index: u32, offset: u64, chunk: &[u8], next: &[u8; 32]) -> Option<[u8; 32]> {
    let length = link_length(chunk.len())?;
    let mut hash = Sha256::new();
    hash.update(labels::LINK);
    hash.update(index.to_be_bytes());
    hash.update(offset.to_be_bytes());
    hash.update(length.to_be_bytes());
    hash.update(chunk);
    hash.update(next);
    Some(hash.finalize().into())
}

/// The terminator, the link the last chunk carries:
/// `SHA-256(END | file length u64 BE | chunk count u32 BE | 0x00)` for a plain write, or
/// `SHA-256(END | file length | chunk count | 0x01 | SHA-256(wrap))` for a create, which binds the exact key-wrap bytes
/// the host stores with the vault (a relay cannot swap in a wrap of another key).
#[must_use]
pub fn chain_end(total_bytes: u64, chunks: u32, wrap: Option<&[u8]>) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(labels::END);
    hash.update(total_bytes.to_be_bytes());
    hash.update(chunks.to_be_bytes());
    match wrap {
        None => hash.update([0u8]),
        Some(wrap) => {
            hash.update([1u8]);
            hash.update(Sha256::digest(wrap));
        }
    }
    hash.finalize().into()
}

/// Reads a link from unpadded base64url.
///
/// # Errors
/// [`WriteProofError::InvalidChain`] for anything that is not exactly 32 bytes.
pub fn link_from_b64(text: &str) -> Result<[u8; 32], WriteProofError> {
    if text.len() != LINK_B64_LEN {
        return Err(WriteProofError::InvalidChain);
    }
    B64.decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(WriteProofError::InvalidChain)
}

/// A link as unpadded base64url (43 characters), the form a chunk request carries.
#[must_use]
pub fn link_to_b64(link: &[u8; 32]) -> String {
    B64.encode(link)
}

/// One chunk of a chained upload: where it sits in the file and the link it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainChunk {
    /// Byte offset of the chunk in the file.
    pub offset: usize,
    /// Byte length of the chunk (at least 1).
    pub len: usize,
    /// The link of the next chunk (or the terminator, on the last one), sent with this chunk.
    pub next_link: [u8; 32],
}

/// A file cut into chunks and chained, built backwards by the sender, which has the whole sealed file before it
/// uploads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteChain {
    /// `h(0)`, the link of chunk 0, which the write proof signs.
    pub head: [u8; 32],
    /// The chunks in upload order.
    pub chunks: Vec<ChainChunk>,
}

impl WriteChain {
    /// Cuts `file` into a first chunk of at most `first_chunk_bytes` and later ones of at most `chunk_bytes`, and
    /// chains them. A create passes its `wrap`; every other write passes `None`. A create's chunk 0 carries the proof
    /// and the 2,646-character key, so its sender keeps that chunk small to fit the relay frame.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidRequest`] for an empty file, a zero chunk size, a chunk longer than `u32::MAX` bytes, or
    /// more than `u32::MAX` chunks.
    pub fn build(
        file: &[u8],
        first_chunk_bytes: usize,
        chunk_bytes: usize,
        wrap: Option<&[u8]>,
    ) -> Result<Self, WriteProofError> {
        if file.is_empty() || first_chunk_bytes == 0 || chunk_bytes == 0 {
            return Err(WriteProofError::InvalidRequest);
        }
        let mut bounds = Vec::new();
        let mut offset = 0;
        while offset < file.len() {
            let size = if offset == 0 {
                first_chunk_bytes
            } else {
                chunk_bytes
            };
            let len = size.min(file.len() - offset);
            bounds.push((offset, len));
            offset += len;
        }
        let count = u32::try_from(bounds.len()).map_err(|_| WriteProofError::InvalidRequest)?;
        let mut next = chain_end(file.len() as u64, count, wrap);
        let mut chunks = Vec::with_capacity(bounds.len());
        for (index, &(offset, len)) in bounds.iter().enumerate().rev() {
            chunks.push(ChainChunk {
                offset,
                len,
                next_link: next,
            });
            // `index` < `count`, which fits in u32.
            next = chunk_link(
                u32::try_from(index).unwrap_or(u32::MAX),
                offset as u64,
                &file[offset..offset + len],
                &next,
            )
            .ok_or(WriteProofError::InvalidRequest)?;
        }
        chunks.reverse();
        Ok(Self { head: next, chunks })
    }
}

/// The host's check of a chained upload, one chunk at a time.
///
/// [`ChainCheck::start`] takes chunk 0 and its proof and refuses the upload unless the proof holds; [`ChainCheck::next`]
/// takes each later chunk in order; [`ChainCheck::finish`] confirms that the last link was the terminator for this file
/// length, chunk count and wrap. A refused chunk leaves the checker unusable in spirit: the caller must drop the staged
/// upload.
#[derive(Debug)]
pub struct ChainCheck {
    /// The ciphertext digest the proof signed; the envelope must carry the same one.
    ciphertext_sha256: [u8; 32],
    /// SHA-256 of the signed message, for the save receipt.
    write_digest: [u8; 32],
    /// Index the next chunk must have.
    index: u32,
    /// Offset the next chunk must start at.
    offset: u64,
    /// The file length the proof signed.
    total_bytes: u64,
    /// The link the next chunk must hash to.
    expected: [u8; 32],
}

impl ChainCheck {
    /// Checks chunk 0 of a write: computes `h(0)` from `chunk` and `next_link`, and verifies `proof_b64` over the
    /// [`write_proof_message`] with that head. Call it before staging anything, after checking that the vault is at
    /// `expected_generation`.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidRequest`] for an empty chunk, one longer than the file or than `u32::MAX` bytes, or a
    /// bad request id;
    /// [`WriteProofError::InvalidKey`] / [`WriteProofError::InvalidProof`] when the proof does not hold.
    pub fn start(
        key: &WritePublicKey,
        vault_id: &VaultId,
        expected_generation: u64,
        request_id: &str,
        total_bytes: u64,
        ciphertext_sha256: &[u8; 32],
        chunk: &[u8],
        next_link: &[u8; 32],
        proof_b64: &str,
    ) -> Result<Self, WriteProofError> {
        if chunk.is_empty() || chunk.len() as u64 > total_bytes {
            return Err(WriteProofError::InvalidRequest);
        }
        let head = chunk_link(0, 0, chunk, next_link).ok_or(WriteProofError::InvalidRequest)?;
        let generation = expected_generation
            .checked_add(1)
            .ok_or(WriteProofError::InvalidRequest)?;
        let message = write_proof_message(
            vault_id,
            expected_generation,
            generation,
            request_id,
            total_bytes,
            ciphertext_sha256,
            &head,
        )?;
        verify_write_proof(key, &message, proof_b64)?;
        Ok(Self {
            ciphertext_sha256: *ciphertext_sha256,
            write_digest: write_digest(&message),
            index: 1,
            offset: chunk.len() as u64,
            total_bytes,
            expected: *next_link,
        })
    }

    /// Checks the next chunk, which must start where the last one ended and hash to the link the last one carried.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidChain`] for an empty chunk, one past the file end, one longer than `u32::MAX` bytes, or
    /// one whose link differs (a changed, reordered, spliced or replayed chunk).
    pub fn next(
        &mut self,
        offset: u64,
        chunk: &[u8],
        next_link: &[u8; 32],
    ) -> Result<(), WriteProofError> {
        let end = self.offset.checked_add(chunk.len() as u64);
        if chunk.is_empty() || offset != self.offset || end.is_none_or(|end| end > self.total_bytes)
        {
            return Err(WriteProofError::InvalidChain);
        }
        let link = chunk_link(self.index, offset, chunk, next_link)
            .ok_or(WriteProofError::InvalidChain)?;
        if !constant_time_eq(&link, &self.expected) {
            return Err(WriteProofError::InvalidChain);
        }
        self.index = self
            .index
            .checked_add(1)
            .ok_or(WriteProofError::InvalidChain)?;
        self.offset = end.unwrap_or(self.total_bytes);
        self.expected = *next_link;
        Ok(())
    }

    /// The ciphertext digest the proof signed. Before it commits, the host checks that the assembled envelope's
    /// `ciphertext_sha256` (which it also checks against the ciphertext) is this one.
    #[must_use]
    pub const fn ciphertext_sha256(&self) -> &[u8; 32] {
        &self.ciphertext_sha256
    }

    /// The `write_digest` of this write ([`write_digest`] of the verified message), for the host's save receipt.
    #[must_use]
    pub const fn write_digest(&self) -> &[u8; 32] {
        &self.write_digest
    }

    /// Whether every byte of the file has arrived.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.offset == self.total_bytes
    }

    /// Confirms the upload is whole: every byte arrived, and the last link was the terminator for the file length, the
    /// chunk count and `wrap` (the create's key wrap, `None` for any other write). Only then may the host commit.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidChain`] for a truncated upload, a wrong chunk count, or another wrap.
    pub fn finish(&self, wrap: Option<&[u8]>) -> Result<(), WriteProofError> {
        if !self.complete()
            || !constant_time_eq(
                &chain_end(self.total_bytes, self.index, wrap),
                &self.expected,
            )
        {
            return Err(WriteProofError::InvalidChain);
        }
        Ok(())
    }
}

/// Compares two links without stopping at the first differing byte. Links are public, so this is hygiene rather than a
/// secrecy need.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A vault's private write key, derived from its vault key on the device that has the vault open. Its seeds and
/// expanded keys are wiped on drop ([`infraternal_sig::SecretKey`]).
pub struct WriteSigningKey(infraternal_sig::SecretKey);

impl WriteSigningKey {
    /// Derives the write key of vault `vault_id` from its vault key (see the module docs for the derivation).
    #[must_use]
    pub fn derive(vault_key: &crate::envelope::VaultKey, vault_id: &VaultId) -> Self {
        let mut seeds = zeroize::Zeroizing::new([0u8; infraternal_sig::SECRET_KEY_BYTES]);
        let info = format!("{}{}", labels::KEY_INFO, vault_id.as_str());
        hkdf::Hkdf::<Sha256>::new(None, vault_key.as_bytes())
            .expand(info.as_bytes(), seeds.as_mut())
            // 64 bytes is far below HKDF-SHA256's 8160-byte output limit, so expand cannot fail.
            .unwrap_or_else(|_| unreachable!("64-byte HKDF output"));
        Self(infraternal_sig::SecretKey::from_seed_bytes(seeds))
    }

    /// The public half, sent with the vault's first write.
    #[must_use]
    pub fn public(&self) -> WritePublicKey {
        WritePublicKey(Box::new(self.0.public_key().to_bytes()))
    }

    /// Signs a [`write_proof_message`] and returns the proof as unpadded base64url. The ML-DSA half is hedged with
    /// fresh randomness, so two proofs of one message differ; both verify.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidProof`] when the platform gives no randomness or signing fails.
    pub fn prove_write(&self, message: &[u8]) -> Result<String, WriteProofError> {
        self.prove(labels::WRITE_CONTEXT, message)
    }

    /// Signs a [`delete_proof_message`], as [`Self::prove_write`] does for writes.
    ///
    /// # Errors
    /// As for [`Self::prove_write`].
    pub fn prove_delete(&self, message: &[u8]) -> Result<String, WriteProofError> {
        self.prove(labels::DELETE_CONTEXT, message)
    }

    /// Signs `message` under `context`.
    fn prove(&self, context: &str, message: &[u8]) -> Result<String, WriteProofError> {
        let signature = self
            .0
            .sign(context, message)
            .map_err(|_| WriteProofError::InvalidProof)?;
        Ok(B64.encode(signature.as_bytes()))
    }
}

/// The format's tests and vectors, kept in their own file.
#[cfg(test)]
#[path = "write_proof_tests.rs"]
mod tests;
