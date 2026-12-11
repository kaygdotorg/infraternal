//! Per-vault write proofs: only a device that holds a vault's key can change what a Secrets node stores (#830, D495 Q6).
//!
//! The server relays vault calls between a person's devices and the node that stores the vault (D404), but it is untrusted
//! (D491): it must not be able to overwrite, replay or replace a vault. So every write carries an Ed25519 signature made
//! with a key that only the vault key can produce:
//!
//! - **Key.** `seed = HKDF-SHA256(ikm = vault key, salt = empty, info = "infraternal/secrets/write-key/v1|" + vault_id)`,
//!   and the signing key is the Ed25519 key of that seed. The node only ever sees the 32-byte public key.
//! - **Create.** The first write (expected generation 0) carries the public key, the vault's key wrap and a proof made
//!   with the key over [`create_proof_message`], which also binds the wrap. The node stores both with the vault and never
//!   replaces the key.
//! - **Every write.** The proof signs [`write_proof_message`]: the vault, the generation it replaces, and the envelope's
//!   generation, key binding, nonce, ciphertext digest and request id. The node checks that the digest matches the
//!   ciphertext it will store, so the signature covers the stored bytes without depending on how JSON is spelled.
//! - **Delete.** Signs [`delete_proof_message`].
//!
//! Reads need no proof: the content is ciphertext either way. A read returns the stored public key, so a device can tell
//! that a vault was created by someone else (a relay racing the first write) and refuse it.
//!
//! The whole module is built with the `codec` feature only: the message builders, [`verify_write_proof`] and signing
//! ([`WriteSigningKey`], which needs the vault key). The unlock-only build carries no signature code at all.
//!
//! Ed25519-only pending PQFIX (#830, D434); nothing calls this until the owner relay lands, and the relay must not land
//! before PQ/hybrid write proofs. Tracked in #903.

use crate::envelope::{VaultEnvelope, VaultId, validate_envelope_header};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signature, VerifyingKey};
use thiserror::Error;

/// Domain prefix of the signed write message (version 1).
const WRITE_DOMAIN: &str = "infraternal/secrets/write/v1";
/// Domain prefix of the signed delete message (version 1).
const DELETE_DOMAIN: &str = "infraternal/secrets/delete/v1";
/// HKDF info prefix of the write key; the vault id follows it.
const KEY_INFO: &str = "infraternal/secrets/write-key/v1|";

/// Why a write key or proof was refused. Deliberately coarse: a caller learns only that the proof does not hold.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WriteProofError {
    /// The public key is not 32 bytes of canonical base64url, or not a valid Ed25519 point.
    #[error("invalid write key")]
    InvalidKey,
    /// The proof is malformed or does not verify for this key and message.
    #[error("invalid write proof")]
    InvalidProof,
    /// The envelope is not one the format allows, so no message is built for it (see [`write_proof_message`]).
    #[error("invalid envelope for a write proof")]
    InvalidEnvelope,
}

/// A vault's public write key, as the Secrets node stores it beside the vault.
///
/// Ed25519-only pending PQFIX (#830, D434); nothing calls this until the owner relay lands, and the relay must not land
/// before PQ/hybrid write proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WritePublicKey([u8; 32]);

impl WritePublicKey {
    /// Reads a key from unpadded base64url.
    ///
    /// A point of small order (the identity, and the few points whose order divides 8) is refused: with such a key one
    /// signature can verify for many messages, so whoever stored it first could write anything later. A real write key
    /// is never one, since it is derived from a secret scalar.
    ///
    /// # Errors
    /// [`WriteProofError::InvalidKey`] for anything that is not exactly 32 bytes of a valid Ed25519 public key, or is
    /// a key of small order.
    pub fn from_b64(text: &str) -> Result<Self, WriteProofError> {
        let bytes = B64.decode(text).map_err(|_| WriteProofError::InvalidKey)?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| WriteProofError::InvalidKey)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| WriteProofError::InvalidKey)?;
        if key.is_weak() {
            return Err(WriteProofError::InvalidKey);
        }
        Ok(Self(bytes))
    }

    /// The key as unpadded base64url, the form requests and reads carry.
    #[must_use]
    pub fn to_b64(&self) -> String {
        B64.encode(self.0)
    }

    /// The raw 32 key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The bytes a write proof signs: `write/v1 | vault | expected generation | generation | binding | nonce | digest | request`.
///
/// The envelope's fields are checked first ([`validate_envelope_header`]): what passes is ids, decimal numbers, hex
/// and base64url, so no part can hold the `|` separator and two different envelopes never join into the same bytes.
/// The joined parts are checked for `|` as well, so a later change to the envelope rules cannot quietly reopen that.
/// For valid input the bytes are exactly those of the first version of this format, which nodes verify.
///
/// # Errors
/// [`WriteProofError::InvalidEnvelope`] for an envelope the format does not allow.
pub fn write_proof_message(
    vault_id: &VaultId,
    expected_generation: u64,
    envelope: &VaultEnvelope,
) -> Result<Vec<u8>, WriteProofError> {
    validate_envelope_header(envelope).map_err(|_| WriteProofError::InvalidEnvelope)?;
    let parts = [
        vault_id.as_str(),
        &envelope.account_key_binding,
        &envelope.nonce,
        &envelope.ciphertext_sha256,
        &envelope.request_id,
    ];
    if parts.iter().any(|part| part.contains('|')) {
        return Err(WriteProofError::InvalidEnvelope);
    }
    Ok(format!(
        "{WRITE_DOMAIN}|{}|{expected_generation}|{}|{}|{}|{}|{}",
        vault_id.as_str(),
        envelope.generation,
        envelope.account_key_binding,
        envelope.nonce,
        envelope.ciphertext_sha256,
        envelope.request_id,
    )
    .into_bytes())
}

/// The bytes the proof of a vault's first write signs: the [`write_proof_message`] for generation 0 followed by
/// `| sha256(wrap)`, the lowercase hex digest of the exact key-wrap bytes stored with the vault. Binding the wrap means a
/// relay cannot swap in a wrap of another key, which would make the vault unreadable on every other device.
///
/// # Errors
/// [`WriteProofError::InvalidEnvelope`] as for [`write_proof_message`].
pub fn create_proof_message(
    vault_id: &VaultId,
    envelope: &VaultEnvelope,
    wrap: &[u8],
) -> Result<Vec<u8>, WriteProofError> {
    use sha2::Digest as _;
    let mut message = write_proof_message(vault_id, 0, envelope)?;
    message.push(b'|');
    let mut hex = [0u8; 64];
    let digest = sha2::Sha256::digest(wrap);
    // 64 bytes is exactly the hex of a 32-byte digest, so encoding cannot run out of room.
    let hex = base16ct::lower::encode(&digest, &mut hex).unwrap_or_default();
    message.extend_from_slice(hex);
    Ok(message)
}

/// The bytes a delete proof signs: `delete/v1 | vault | generation being deleted`.
#[must_use]
pub fn delete_proof_message(vault_id: &VaultId, generation: u64) -> Vec<u8> {
    format!("{DELETE_DOMAIN}|{}|{generation}", vault_id.as_str()).into_bytes()
}

/// Checks a proof (unpadded base64url of a 64-byte Ed25519 signature) over `message` with strict verification, which
/// refuses non-canonical signatures and small-order keys.
///
/// # Errors
/// [`WriteProofError::InvalidKey`] when the stored key is not a valid point; [`WriteProofError::InvalidProof`] for any
/// malformed or wrong signature.
///
/// Ed25519-only pending PQFIX (#830, D434); nothing calls this until the owner relay lands, and the relay must not land
/// before PQ/hybrid write proofs.
pub fn verify_write_proof(
    key: &WritePublicKey,
    message: &[u8],
    proof_b64: &str,
) -> Result<(), WriteProofError> {
    let key = VerifyingKey::from_bytes(&key.0).map_err(|_| WriteProofError::InvalidKey)?;
    let bytes = B64
        .decode(proof_b64)
        .map_err(|_| WriteProofError::InvalidProof)?;
    let bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| WriteProofError::InvalidProof)?;
    key.verify_strict(message, &Signature::from_bytes(&bytes))
        .map_err(|_| WriteProofError::InvalidProof)
}

/// A vault's private write key, derived from its vault key on the device that has the vault open. Zeroised on drop.
///
/// Ed25519-only pending PQFIX (#830, D434); nothing calls this until the owner relay lands, and the relay must not land
/// before PQ/hybrid write proofs.
pub struct WriteSigningKey(ed25519_dalek::SigningKey);

impl WriteSigningKey {
    /// Derives the write key of vault `vault_id` from its vault key (see the module docs for the derivation).
    #[must_use]
    pub fn derive(vault_key: &crate::envelope::VaultKey, vault_id: &VaultId) -> Self {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        let info = format!("{KEY_INFO}{}", vault_id.as_str());
        hkdf::Hkdf::<sha2::Sha256>::new(None, vault_key.as_bytes())
            .expand(info.as_bytes(), seed.as_mut())
            // 32 bytes is far below HKDF-SHA256's 8160-byte output limit, so expand cannot fail.
            .unwrap_or_else(|_| unreachable!("32-byte HKDF output"));
        Self(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    /// The public half, to send with the vault's first write.
    #[must_use]
    pub fn public(&self) -> WritePublicKey {
        WritePublicKey(self.0.verifying_key().to_bytes())
    }

    /// Signs `message` and returns the proof as unpadded base64url.
    #[must_use]
    pub fn prove(&self, message: &[u8]) -> String {
        use ed25519_dalek::Signer as _;
        B64.encode(self.0.sign(message).to_bytes())
    }
}

/// Signing, strict verification, tampering and key parsing.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::VaultKey;

    /// A fixed vault id for the tests.
    fn id() -> VaultId {
        VaultId::generate().unwrap()
    }

    /// A structurally plausible envelope; only the fields the message reads matter here.
    fn envelope(vault_id: &VaultId, generation: u64) -> VaultEnvelope {
        VaultEnvelope {
            version: 1,
            vault_id: vault_id.clone(),
            generation,
            account_key_binding: "ab".repeat(32),
            nonce: "AAAAAAAAAAAAAAAA".into(),
            ciphertext: "AAAA".into(),
            ciphertext_sha256: "cd".repeat(32),
            request_id: "req-1".into(),
        }
    }

    /// The same vault key and id always give the same write key; another vault or key gives another.
    #[test]
    fn the_write_key_is_derived_from_the_vault_key_and_id() {
        let key = VaultKey::from_bytes([7; 32]);
        let vault = id();
        let a = WriteSigningKey::derive(&key, &vault).public();
        assert_eq!(a, WriteSigningKey::derive(&key, &vault).public());
        assert_ne!(a, WriteSigningKey::derive(&key, &id()).public());
        assert_ne!(
            a,
            WriteSigningKey::derive(&VaultKey::from_bytes([8; 32]), &vault).public()
        );
    }

    /// A proof verifies for its own message and key only.
    #[test]
    fn a_proof_holds_only_for_its_message_and_key() {
        let vault = id();
        let signer = WriteSigningKey::derive(&VaultKey::from_bytes([7; 32]), &vault);
        let env = envelope(&vault, 2);
        let message = write_proof_message(&vault, 1, &env).unwrap();
        let proof = signer.prove(&message);
        assert_eq!(
            verify_write_proof(&signer.public(), &message, &proof),
            Ok(())
        );

        let other = WriteSigningKey::derive(&VaultKey::from_bytes([9; 32]), &vault).public();
        assert_eq!(
            verify_write_proof(&other, &message, &proof),
            Err(WriteProofError::InvalidProof)
        );
        let mut changed = env.clone();
        changed.ciphertext_sha256 = "ce".repeat(32);
        for tampered in [
            write_proof_message(&vault, 2, &env).unwrap(),
            write_proof_message(&vault, 1, &changed).unwrap(),
            write_proof_message(&id(), 1, &env).unwrap(),
            delete_proof_message(&vault, 1),
        ] {
            assert_eq!(
                verify_write_proof(&signer.public(), &tampered, &proof),
                Err(WriteProofError::InvalidProof)
            );
        }
        let mut replayed = env;
        replayed.request_id = "req-2".into();
        assert_eq!(
            verify_write_proof(
                &signer.public(),
                &write_proof_message(&vault, 1, &replayed).unwrap(),
                &proof
            ),
            Err(WriteProofError::InvalidProof)
        );
    }

    /// A create proof binds the wrap: another wrap, or the plain write message, does not verify.
    #[test]
    fn a_create_proof_binds_the_wrap() {
        let vault = id();
        let signer = WriteSigningKey::derive(&VaultKey::from_bytes([7; 32]), &vault);
        let env = envelope(&vault, 1);
        let proof = signer.prove(&create_proof_message(&vault, &env, b"{\"wrap\":1}").unwrap());
        let key = signer.public();
        assert_eq!(
            verify_write_proof(
                &key,
                &create_proof_message(&vault, &env, b"{\"wrap\":1}").unwrap(),
                &proof
            ),
            Ok(())
        );
        for other in [
            create_proof_message(&vault, &env, b"{\"wrap\":2}").unwrap(),
            write_proof_message(&vault, 0, &env).unwrap(),
        ] {
            assert_eq!(
                verify_write_proof(&key, &other, &proof),
                Err(WriteProofError::InvalidProof)
            );
        }
    }

    /// The signed bytes for a valid envelope are pinned, so the format nodes verify cannot drift.
    #[test]
    fn the_signed_bytes_are_pinned() {
        let vault = VaultId::parse("vault_0123456789abcdef0123456789abcdef").unwrap();
        let env = envelope(&vault, 2);
        let write = format!(
            "infraternal/secrets/write/v1|{}|1|2|{}|AAAAAAAAAAAAAAAA|{}|req-1",
            vault.as_str(),
            "ab".repeat(32),
            "cd".repeat(32)
        );
        assert_eq!(
            write_proof_message(&vault, 1, &env).unwrap(),
            write.as_bytes()
        );
        // The hex is sha256("{}").
        let create = format!(
            "{}|44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            write.replace("|1|2|", "|0|2|")
        );
        assert_eq!(
            create_proof_message(&vault, &env, b"{}").unwrap(),
            create.as_bytes()
        );
    }

    /// A field that is not what the envelope format allows is refused before any message is built, so no two
    /// envelopes can join into the same signed bytes (Neon review of 8ca16b3a4b, P1-2).
    #[test]
    fn a_malformed_envelope_builds_no_message() {
        /// Turns a valid envelope into one malformed case.
        type Damage = fn(&mut VaultEnvelope);
        let vault = id();
        let good = envelope(&vault, 2);
        let cases: [(&str, Damage); 8] = [
            ("pipe in request id", |e| e.request_id = "a|b".into()),
            ("pipe in binding", |e| {
                e.account_key_binding = format!("{}|", "ab".repeat(31));
            }),
            ("pipe in nonce", |e| e.nonce = "AAAAAAAA|AAAAAAA".into()),
            ("pipe in digest", |e| {
                e.ciphertext_sha256 = format!("|{}", "c".repeat(63));
            }),
            ("short nonce", |e| e.nonce = "AAAA".into()),
            ("upper-case digest", |e| {
                e.ciphertext_sha256 = "CD".repeat(32);
            }),
            ("generation 0", |e| e.generation = 0),
            ("version 2", |e| e.version = 2),
        ];
        for (what, damage) in cases {
            let mut bad = good.clone();
            damage(&mut bad);
            assert_eq!(
                write_proof_message(&vault, 1, &bad),
                Err(WriteProofError::InvalidEnvelope),
                "{what}"
            );
            assert_eq!(
                create_proof_message(&vault, &bad, b"{}"),
                Err(WriteProofError::InvalidEnvelope),
                "{what}"
            );
        }
        assert!(write_proof_message(&vault, 1, &good).is_ok());
        assert!(create_proof_message(&vault, &good, b"{}").is_ok());
    }

    /// Malformed keys and proofs are refused, not panicked on.
    #[test]
    fn malformed_keys_and_proofs_are_refused() {
        let vault = id();
        let signer = WriteSigningKey::derive(&VaultKey::from_bytes([7; 32]), &vault);
        let public = signer.public();
        assert_eq!(WritePublicKey::from_b64(&public.to_b64()), Ok(public));
        for bad in ["", "AAAA", "not base64!", &B64.encode([0u8; 33])] {
            assert_eq!(
                WritePublicKey::from_b64(bad),
                Err(WriteProofError::InvalidKey)
            );
        }
        let message = delete_proof_message(&vault, 3);
        for bad in ["", "AAAA", &B64.encode([0u8; 64]), "%%%"] {
            assert_eq!(
                verify_write_proof(&public, &message, bad),
                Err(WriteProofError::InvalidProof)
            );
        }
        assert_eq!(
            verify_write_proof(&public, &message, &signer.prove(&message)),
            Ok(())
        );
    }

    /// Keys of small order (the identity, the point of order 2 and one of order 8) are refused when read: with such a
    /// key one signature can verify for many messages (Neon review of 8ca16b3a4b, P2-3).
    #[test]
    fn small_order_keys_are_refused() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        // y = -1 (mod 2^255 - 19), the point (0, -1).
        let mut order_two = [0xffu8; 32];
        order_two[0] = 0xec;
        order_two[31] = 0x7f;
        let order_eight = [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ];
        for weak in [identity, order_two, order_eight] {
            // Each is a valid encoding, so only the order check refuses it.
            assert!(VerifyingKey::from_bytes(&weak).is_ok(), "{weak:02x?}");
            assert_eq!(
                WritePublicKey::from_b64(&B64.encode(weak)),
                Err(WriteProofError::InvalidKey),
                "{weak:02x?}"
            );
        }
    }

    /// A proof whose S half is not reduced (S + L, which a lax verifier treats as S) is refused, so a proof cannot be
    /// re-spelled into a second valid one (Neon review of 8ca16b3a4b, P2-7).
    #[test]
    fn a_non_canonical_proof_is_refused() {
        /// The order L of the Ed25519 base point, little-endian.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let vault = id();
        let signer = WriteSigningKey::derive(&VaultKey::from_bytes([7; 32]), &vault);
        let message = delete_proof_message(&vault, 3);
        let mut proof = B64.decode(signer.prove(&message)).unwrap();
        // S lives in the second 32 bytes; S < L < 2^253, so S + L still fits.
        let mut carry = 0u16;
        for (byte, add) in proof[32..].iter_mut().zip(L) {
            let sum = u16::from(*byte) + u16::from(add) + carry;
            *byte = sum.to_le_bytes()[0];
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(
            verify_write_proof(&signer.public(), &message, &B64.encode(&proof)),
            Err(WriteProofError::InvalidProof)
        );
    }
}
