//! Tests for write proofs: the composite key (D434), both halves required, the chunk chain against reorder, splice,
//! truncation and replay, and the pinned format in `contracts/vectors/secrets/write-proof-v2-chain.json`.

use super::*;
use crate::envelope::VaultKey;

/// The largest chunk the host takes (`plugin::MAX_VAULT_CHUNK_BYTES`).
const CHUNK: usize = 4096;

/// A fresh vault id.
fn id() -> VaultId {
    VaultId::generate().unwrap()
}

/// The write key of `vault` under a fixed vault key.
fn signer(vault: &VaultId) -> WriteSigningKey {
    WriteSigningKey::derive(&VaultKey::from_bytes([7; 32]), vault)
}

/// A file of `len` bytes that differs at every offset, so a moved chunk never hashes the same by accident.
fn file(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap() ^ salt)
        .collect()
}

/// One signed upload: the chain and the proof over its head.
struct Upload {
    /// The vault written.
    vault: VaultId,
    /// The file sent.
    file: Vec<u8>,
    /// Its chunks and links.
    chain: WriteChain,
    /// The ciphertext digest signed with it.
    digest: [u8; 32],
    /// The proof sent on chunk 0.
    proof: String,
}

/// Signs `file` as the write over `expected` of `vault`, with request id `req`.
fn upload(
    key: &WriteSigningKey,
    vault: &VaultId,
    expected: u64,
    req: &str,
    file: Vec<u8>,
    wrap: Option<&[u8]>,
) -> Upload {
    let chain = WriteChain::build(&file, 500, CHUNK, wrap).unwrap();
    let digest = Sha256::digest(&file).into();
    let message = write_proof_message(
        vault,
        expected,
        expected + 1,
        req,
        file.len() as u64,
        &digest,
        &chain.head,
    )
    .unwrap();
    Upload {
        vault: vault.clone(),
        proof: key.prove_write(&message).unwrap(),
        file,
        chain,
        digest,
    }
}

/// Bytes of chunk `index` of `up`.
fn bytes(up: &Upload, index: usize) -> &[u8] {
    let chunk = &up.chain.chunks[index];
    &up.file[chunk.offset..chunk.offset + chunk.len]
}

/// Starts the host's check of `up` as the write over `expected` with request `req`.
fn start(
    key: &WritePublicKey,
    up: &Upload,
    expected: u64,
    req: &str,
) -> Result<ChainCheck, WriteProofError> {
    ChainCheck::start(
        key,
        &up.vault,
        expected,
        req,
        up.file.len() as u64,
        &up.digest,
        bytes(up, 0),
        &up.chain.chunks[0].next_link,
        &up.proof,
    )
}

/// Runs the whole host check of `up`, chunk by chunk, and finishes with `wrap`.
fn check_all(
    key: &WritePublicKey,
    up: &Upload,
    expected: u64,
    req: &str,
    wrap: Option<&[u8]>,
) -> Result<(), WriteProofError> {
    let mut check = start(key, up, expected, req)?;
    for (index, chunk) in up.chain.chunks.iter().enumerate().skip(1) {
        check.next(chunk.offset as u64, bytes(up, index), &chunk.next_link)?;
    }
    check.finish(wrap)
}

/// The same vault key and id always give the same composite key; another vault or key gives another.
#[test]
fn the_write_key_is_composite_and_derived_from_the_vault_key_and_id() {
    let vault = id();
    let a = signer(&vault).public();
    assert_eq!(a.as_bytes().len(), 1984, "ML-DSA-65 (1,952) + Ed25519 (32)");
    assert_eq!(a.to_b64().len(), KEY_B64_LEN);
    assert_eq!(WritePublicKey::from_b64(&a.to_b64()), Ok(a.clone()));
    assert_eq!(a, signer(&vault).public());
    assert_ne!(a, signer(&id()).public());
    assert_ne!(
        a,
        WriteSigningKey::derive(&VaultKey::from_bytes([8; 32]), &vault).public()
    );
    let hash = a.sha256_hex();
    assert_eq!(hash.len(), 64);
    assert!(
        hash.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
}

/// A proof verifies for its own message and key only; every field of the message is bound, and a write proof never
/// verifies as a delete proof or the other way round (their contexts differ, U5 contract §7).
#[test]
fn a_proof_holds_only_for_its_message_key_and_kind() {
    let vault = id();
    let key = signer(&vault);
    let (head, digest) = ([5u8; 32], [6u8; 32]);
    let message = write_proof_message(&vault, 1, 2, "req-1", 900, &digest, &head).unwrap();
    let proof = key.prove_write(&message).unwrap();
    assert_eq!(proof.len(), PROOF_B64_LEN);
    assert_eq!(verify_write_proof(&key.public(), &message, &proof), Ok(()));
    assert_eq!(
        verify_delete_proof(&key.public(), &message, &proof),
        Err(WriteProofError::InvalidProof)
    );
    let other = WriteSigningKey::derive(&VaultKey::from_bytes([9; 32]), &vault).public();
    assert_eq!(
        verify_write_proof(&other, &message, &proof),
        Err(WriteProofError::InvalidProof)
    );
    for tampered in [
        write_proof_message(&vault, 2, 3, "req-1", 900, &digest, &head).unwrap(),
        write_proof_message(&vault, 1, 3, "req-1", 900, &digest, &head).unwrap(),
        write_proof_message(&vault, 1, 2, "req-2", 900, &digest, &head).unwrap(),
        write_proof_message(&vault, 1, 2, "req-1", 901, &digest, &head).unwrap(),
        write_proof_message(&vault, 1, 2, "req-1", 900, &[7; 32], &head).unwrap(),
        write_proof_message(&vault, 1, 2, "req-1", 900, &digest, &[7; 32]).unwrap(),
        write_proof_message(&id(), 1, 2, "req-1", 900, &digest, &head).unwrap(),
    ] {
        assert_ne!(write_digest(&tampered), write_digest(&message));
        assert_eq!(
            verify_write_proof(&key.public(), &tampered, &proof),
            Err(WriteProofError::InvalidProof)
        );
    }
    let delete = delete_proof_message(&vault, 1);
    let delete_proof = key.prove_delete(&delete).unwrap();
    assert_eq!(
        verify_delete_proof(&key.public(), &delete, &delete_proof),
        Ok(())
    );
    assert_eq!(
        verify_write_proof(&key.public(), &delete, &delete_proof),
        Err(WriteProofError::InvalidProof)
    );
}

/// The signed messages are binary with the vault as its 16 raw bytes (U5 contract §5), and the request id is
/// length-prefixed so shifting a byte between it and the next field changes the message.
#[test]
fn the_signed_bytes_are_laid_out_as_documented() {
    let vault = VaultId::parse("vault_0123456789abcdef0123456789abcdef").unwrap();
    assert_eq!(
        vault_bytes(&vault),
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef
        ]
    );
    let message = write_proof_message(&vault, 2, 3, "ab", 3, &[4; 32], &[5; 32]).unwrap();
    let mut want = vault_bytes(&vault).to_vec();
    want.extend_from_slice(&2u64.to_be_bytes());
    want.extend_from_slice(&3u64.to_be_bytes());
    want.extend_from_slice(&[2, b'a', b'b']);
    want.extend_from_slice(&3u64.to_be_bytes());
    want.extend_from_slice(&[4; 32]);
    want.extend_from_slice(&[5; 32]);
    assert_eq!(message, want);
    let mut delete = vault_bytes(&vault).to_vec();
    delete.extend_from_slice(&9u64.to_be_bytes());
    assert_eq!(delete_proof_message(&vault, 9), delete);
    assert_eq!(digest_from_hex(&"ab".repeat(32)), Ok([0xab; 32]));
    for bad in [
        "",
        "AB".repeat(32).as_str(),
        &"a".repeat(63),
        &"g".repeat(64),
    ] {
        assert_eq!(
            digest_from_hex(bad),
            Err(WriteProofError::InvalidRequest),
            "{bad:?}"
        );
    }
}

/// Two different chains of one vault, generation and request give different signed messages, so different
/// `write_digest`s: a save receipt names one upload's exact bytes.
#[test]
fn two_chains_give_two_write_digests() {
    let vault = id();
    let key = signer(&vault);
    let a = upload(&key, &vault, 1, "req-1", file(900, 0), None);
    let b = upload(&key, &vault, 1, "req-1", file(900, 1), None);
    let c = WriteChain::build(&a.file, 300, CHUNK, None).unwrap();
    assert_ne!(a.chain.head, b.chain.head);
    assert_ne!(
        a.chain.head, c.head,
        "the same file cut another way is another chain"
    );
    let digest_of = |head: &[u8; 32]| {
        write_digest(&write_proof_message(&vault, 1, 2, "req-1", 900, &a.digest, head).unwrap())
    };
    assert_ne!(digest_of(&a.chain.head), digest_of(&b.chain.head));
    assert_ne!(digest_of(&a.chain.head), digest_of(&c.head));
    let check = check_start_ok(&key, &a);
    assert_eq!(*check.write_digest(), digest_of(&a.chain.head));
    assert_eq!(*check.ciphertext_sha256(), a.digest);
}

/// Starts the host's check of `up` as the write over 1 with request `req-1`.
fn check_start_ok(key: &WriteSigningKey, up: &Upload) -> ChainCheck {
    start(&key.public(), up, 1, "req-1").unwrap()
}

/// D434: both halves must verify. A signature whose Ed25519 half is the vault's own, but whose ML-DSA half comes from
/// another key, is refused, and so is the reverse. This is what an attacker who broke one algorithm could make.
#[test]
fn a_proof_that_holds_for_only_one_half_is_refused() {
    let vault = id();
    let key = signer(&vault);
    let message = delete_proof_message(&vault, 3);
    let seeds = key.0.seed_bytes();
    let mixed = |ml_dsa: [u8; 32], ed25519: [u8; 32]| {
        let mut both = zeroize::Zeroizing::new([0u8; 64]);
        both[..32].copy_from_slice(&ml_dsa);
        both[32..].copy_from_slice(&ed25519);
        WriteSigningKey(infraternal_sig::SecretKey::from_seed_bytes(both))
    };
    let own_ml_dsa: [u8; 32] = seeds[..32].try_into().unwrap();
    let own_ed25519: [u8; 32] = seeds[32..].try_into().unwrap();
    for (what, forger) in [
        ("classical half only", mixed([0x42; 32], own_ed25519)),
        ("post-quantum half only", mixed(own_ml_dsa, [0x42; 32])),
    ] {
        let proof = forger.prove_delete(&message).unwrap();
        assert_eq!(
            verify_delete_proof(&key.public(), &message, &proof),
            Err(WriteProofError::InvalidProof),
            "{what}"
        );
    }
}

/// A proof with a part stripped, zeroed or cut is refused, as are the 64-byte Ed25519 proofs of the old format.
#[test]
fn a_stripped_or_short_proof_is_refused() {
    let vault = id();
    let key = signer(&vault);
    let message = delete_proof_message(&vault, 3);
    let proof = B64.decode(key.prove_delete(&message).unwrap()).unwrap();
    let (ml_dsa, ed25519) = proof.split_at(SIGNATURE_BYTES - 64);
    let mut zeroed = proof.clone();
    zeroed[..ml_dsa.len()].fill(0);
    let mut ed_zeroed = proof.clone();
    ed_zeroed[ml_dsa.len()..].fill(0);
    for (what, bad) in [
        ("Ed25519 part alone", B64.encode(ed25519)),
        ("ML-DSA part alone", B64.encode(ml_dsa)),
        ("ML-DSA part zeroed", B64.encode(&zeroed)),
        ("Ed25519 part zeroed", B64.encode(&ed_zeroed)),
        ("one byte short", B64.encode(&proof[1..])),
        ("empty", String::new()),
        ("not base64", "%".repeat(PROOF_B64_LEN)),
    ] {
        assert_eq!(
            verify_delete_proof(&key.public(), &message, &bad),
            Err(WriteProofError::InvalidProof),
            "{what}"
        );
    }
}

/// Malformed keys are refused, including a composite key whose Ed25519 half is of small order.
#[test]
fn malformed_keys_are_refused() {
    let good = signer(&id()).public();
    let mut weak = *good.as_bytes();
    // The Ed25519 identity point, which verifies one signature for many messages.
    weak[1952..].fill(0);
    weak[1952] = 1;
    for (what, bad) in [
        ("empty", String::new()),
        ("old 32-byte key", B64.encode([9u8; 32])),
        ("one byte short", B64.encode(&good.as_bytes()[1..])),
        ("small-order Ed25519 half", B64.encode(weak)),
        ("not base64", "%".repeat(KEY_B64_LEN)),
    ] {
        assert_eq!(
            WritePublicKey::from_b64(&bad),
            Err(WriteProofError::InvalidKey),
            "{what}"
        );
    }
}

/// An upload of any size checks end to end: one chunk, an exact multiple, and a long create.
#[test]
fn a_chained_upload_checks_end_to_end() {
    let vault = id();
    let key = signer(&vault);
    for (len, wrap) in [
        (1, None),
        (500, None),
        (500 + CHUNK, None),
        (500 + 3 * CHUNK + 7, None),
        (20_000, Some(&b"{\"wrap\":1}"[..])),
    ] {
        let expected = u64::from(wrap.is_none());
        let up = upload(&key, &vault, expected, "req-1", file(len, 0), wrap);
        assert_eq!(
            check_all(&key.public(), &up, expected, "req-1", wrap),
            Ok(()),
            "{len} bytes"
        );
        assert_eq!(up.chain.chunks.iter().map(|c| c.len).sum::<usize>(), len);
    }
}

/// The host refuses a reordered chunk at the first one out of place.
#[test]
fn a_reordered_chunk_is_refused() {
    let vault = id();
    let key = signer(&vault);
    let up = upload(&key, &vault, 1, "req-1", file(500 + 3 * CHUNK, 0), None);
    let mut check = start(&key.public(), &up, 1, "req-1").unwrap();
    let (one, two) = (&up.chain.chunks[1], &up.chain.chunks[2]);
    // Chunk 2 sent where chunk 1 belongs, at chunk 1's offset (same length) and at its own.
    assert_eq!(
        check.next(one.offset as u64, bytes(&up, 2), &two.next_link),
        Err(WriteProofError::InvalidChain)
    );
    assert_eq!(
        check.next(two.offset as u64, bytes(&up, 2), &two.next_link),
        Err(WriteProofError::InvalidChain)
    );
}

/// A chunk from another write (same vault and key, same place) is refused: the server cannot splice two writes.
#[test]
fn a_chunk_spliced_from_another_write_is_refused() {
    let vault = id();
    let key = signer(&vault);
    let a = upload(&key, &vault, 1, "req-1", file(500 + 2 * CHUNK, 0), None);
    let b = upload(&key, &vault, 1, "req-2", file(500 + 2 * CHUNK, 9), None);
    let mut check = start(&key.public(), &a, 1, "req-1").unwrap();
    let spliced = &b.chain.chunks[1];
    assert_eq!(
        check.next(spliced.offset as u64, bytes(&b, 1), &spliced.next_link),
        Err(WriteProofError::InvalidChain)
    );
    // Changing one byte of a chunk, or only the link it carries, is refused the same way.
    let mut changed = bytes(&a, 1).to_vec();
    changed[17] ^= 1;
    let own = &a.chain.chunks[1];
    assert_eq!(
        check.next(own.offset as u64, &changed, &own.next_link),
        Err(WriteProofError::InvalidChain)
    );
    assert_eq!(
        check.next(own.offset as u64, bytes(&a, 1), &[0; 32]),
        Err(WriteProofError::InvalidChain)
    );
    assert_eq!(
        check.next(own.offset as u64, bytes(&a, 1), &own.next_link),
        Ok(())
    );
}

/// A truncated upload never finishes, and a shorter length cannot be claimed: it is signed.
#[test]
fn a_truncated_upload_is_refused() {
    let vault = id();
    let key = signer(&vault);
    let up = upload(&key, &vault, 1, "req-1", file(500 + 2 * CHUNK, 0), None);
    let mut check = start(&key.public(), &up, 1, "req-1").unwrap();
    let one = &up.chain.chunks[1];
    check
        .next(one.offset as u64, bytes(&up, 1), &one.next_link)
        .unwrap();
    assert!(!check.complete());
    assert_eq!(check.finish(None), Err(WriteProofError::InvalidChain));
    // The same chunk 0 offered as a write of only its first two chunks: the length is in the signed message.
    let short = ChainCheck::start(
        &key.public(),
        &vault,
        1,
        "req-1",
        (500 + CHUNK) as u64,
        &up.digest,
        bytes(&up, 0),
        &up.chain.chunks[0].next_link,
        &up.proof,
    );
    assert_eq!(short.err(), Some(WriteProofError::InvalidProof));
    // A chunk past the signed length is refused.
    let last = &up.chain.chunks[2];
    let mut long = bytes(&up, 2).to_vec();
    long.push(0);
    assert_eq!(
        check.next(last.offset as u64, &long, &last.next_link),
        Err(WriteProofError::InvalidChain)
    );
}

/// The link's length field takes a chunk of exactly `u32::MAX` bytes and refuses one byte more, with no allocation
/// (P3-2 of the PQFIX review; the port review asked for the boundary itself to be tested).
#[cfg(target_pointer_width = "64")]
#[test]
fn the_link_length_field_takes_exactly_u32_max() {
    let max = usize::try_from(u32::MAX).unwrap();
    assert_eq!(super::link_length(max), Some(u32::MAX));
    assert_eq!(super::link_length(max + 1), None);
    assert_eq!(super::link_length(0), Some(0));
}

/// A chunk whose length does not fit the link's u32 length field gets no link, so the host refuses it at chunk 0 and
/// later, instead of hashing a saturated length that a chunk of another length would share (P3-2 of the PQFIX review).
///
/// The oversized chunk is a zeroed allocation one byte past `u32::MAX`. The operating system maps zeroed memory on
/// first touch, and every check refuses on the length before reading a byte, so the test uses no real memory for it.
///
/// It is ignored by default: on a device with strict overcommit or an address-space limit the allocation itself fails
/// and aborts the whole test binary. [`the_link_length_field_takes_exactly_u32_max`] covers the boundary without it.
#[cfg(target_pointer_width = "64")]
#[test]
#[ignore = "allocates 4 GiB of lazily zeroed memory; run with --ignored"]
fn a_chunk_too_long_for_its_length_field_is_refused() {
    let huge = vec![0u8; usize::try_from(u32::MAX).unwrap() + 1];
    assert_eq!(chunk_link(0, 0, &huge, &[0; 32]), None);

    let vault = id();
    let key = signer(&vault);
    let up = upload(&key, &vault, 1, "req-1", file(500 + CHUNK, 0), None);
    let at_start = ChainCheck::start(
        &key.public(),
        &vault,
        1,
        "req-1",
        u64::MAX,
        &up.digest,
        &huge,
        &up.chain.chunks[0].next_link,
        &up.proof,
    );
    assert_eq!(at_start.err(), Some(WriteProofError::InvalidRequest));

    let mut check = start(&key.public(), &up, 1, "req-1").unwrap();
    // Let the signed length run past the huge chunk, so only its length field can refuse it.
    check.total_bytes = u64::MAX;
    let one = &up.chain.chunks[1];
    assert_eq!(
        check.next(one.offset as u64, &huge, &one.next_link),
        Err(WriteProofError::InvalidChain)
    );
    // The refusal changed nothing: the real chunk 1 still follows.
    check
        .next(one.offset as u64, bytes(&up, 1), &one.next_link)
        .unwrap();
}

/// A chain whose last chunk claims a shorter file than the terminator says (a server that re-cuts the file into a
/// sound-looking chain of its own) cannot reach the signed head; and a valid chain cannot end before its terminator.
#[test]
fn a_chain_ends_only_at_its_terminator() {
    let vault = id();
    let key = signer(&vault);
    let up = upload(&key, &vault, 1, "req-1", file(10, 0), None);
    // A one-chunk file: chunk 0 carries the terminator directly.
    assert_eq!(up.chain.chunks.len(), 1);
    assert_eq!(up.chain.chunks[0].next_link, chain_end(10, 1, None));
    let check = start(&key.public(), &up, 1, "req-1").unwrap();
    assert_eq!(check.finish(None), Ok(()));
    assert_eq!(
        check.finish(Some(b"{}")),
        Err(WriteProofError::InvalidChain),
        "a plain write has no wrap"
    );
}

/// Chunk 0 of a write replayed into another vault, another generation or another request is refused before anything is
/// staged, including with the other vault's own key.
#[test]
fn chunk_zero_replayed_elsewhere_is_refused() {
    let vault = id();
    let key = signer(&vault);
    let up = upload(&key, &vault, 4, "req-1", file(900, 0), None);
    assert!(start(&key.public(), &up, 4, "req-1").is_ok());
    assert_eq!(
        start(&key.public(), &up, 5, "req-1").err(),
        Some(WriteProofError::InvalidProof),
        "another generation"
    );
    assert_eq!(
        start(&key.public(), &up, 4, "req-2").err(),
        Some(WriteProofError::InvalidProof),
        "another request"
    );
    let other = id();
    let moved = Upload {
        vault: other.clone(),
        file: up.file.clone(),
        chain: up.chain.clone(),
        proof: up.proof.clone(),
        digest: up.digest,
    };
    let mut claimed = Upload {
        vault: vault.clone(),
        file: up.file.clone(),
        chain: up.chain.clone(),
        proof: up.proof.clone(),
        digest: up.digest,
    };
    claimed.digest[0] ^= 1;
    assert_eq!(
        start(&key.public(), &claimed, 4, "req-1").err(),
        Some(WriteProofError::InvalidProof),
        "another ciphertext digest"
    );
    assert_eq!(
        start(&key.public(), &moved, 4, "req-1").err(),
        Some(WriteProofError::InvalidProof),
        "same key, other vault"
    );
    assert_eq!(
        start(&signer(&other).public(), &moved, 4, "req-1").err(),
        Some(WriteProofError::InvalidProof),
        "other vault's key"
    );
}

/// A create binds its wrap through the terminator: another wrap, or none, does not finish.
#[test]
fn a_create_binds_its_wrap() {
    let vault = id();
    let key = signer(&vault);
    let wrap = b"{\"wrap\":1}";
    let up = upload(&key, &vault, 0, "req-1", file(1200, 0), Some(wrap));
    assert_eq!(
        check_all(&key.public(), &up, 0, "req-1", Some(wrap)),
        Ok(())
    );
    assert_eq!(
        check_all(&key.public(), &up, 0, "req-1", Some(b"{\"wrap\":2}")),
        Err(WriteProofError::InvalidChain)
    );
    assert_eq!(
        check_all(&key.public(), &up, 0, "req-1", None),
        Err(WriteProofError::InvalidChain)
    );
}

/// Bad inputs build no chain and no message.
#[test]
fn bad_inputs_build_nothing() {
    assert_eq!(
        WriteChain::build(&[], 1, 1, None),
        Err(WriteProofError::InvalidRequest)
    );
    assert_eq!(
        WriteChain::build(b"x", 0, 1, None),
        Err(WriteProofError::InvalidRequest)
    );
    assert_eq!(
        WriteChain::build(b"xy", 1, 0, None),
        Err(WriteProofError::InvalidRequest)
    );
    for bad in ["", "a|b", "a b", &"a".repeat(65)] {
        assert_eq!(
            write_proof_message(&id(), 1, 2, bad, 1, &[0; 32], &[0; 32]),
            Err(WriteProofError::InvalidRequest),
            "{bad:?}"
        );
    }
    assert_eq!(link_from_b64("AAAA"), Err(WriteProofError::InvalidChain));
    assert_eq!(link_from_b64(&B64.encode([3u8; 32])), Ok([3u8; 32]));
}

/// Reads a vector file under `contracts/vectors/secrets`.
fn vector(name: &str) -> serde_json::Value {
    let path = format!(
        "{}/../../../contracts/vectors/secrets/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Decodes lowercase hex.
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The chain vector, generated independently with Python's hashlib: every link, both terminators, the head, the exact
/// signed write and delete messages and `write_digest`. Pins the format, so a change to any label or field order fails
/// here and in the Node check of the browser module.
#[test]
fn the_chain_vector_holds() {
    let vector = vector("write-proof-v2-chain.json");
    let text = |name: &str| vector[name].as_str().unwrap().to_owned();
    let number = |name: &str| vector[name].as_u64().unwrap();
    assert_eq!(
        (text("write_context"), text("delete_context")),
        (
            labels::WRITE_CONTEXT.to_owned(),
            labels::DELETE_CONTEXT.to_owned()
        )
    );
    let vault = VaultId::parse(&text("vault_id")).unwrap();
    assert_eq!(
        text("key_info"),
        format!("{}{}", labels::KEY_INFO, vault.as_str())
    );
    let file = text("file").into_bytes();
    let wrap = text("wrap").into_bytes();
    let first = usize::try_from(number("first_chunk_bytes")).unwrap();
    let rest = usize::try_from(number("chunk_bytes")).unwrap();
    let chain = WriteChain::build(&file, first, rest, Some(&wrap)).unwrap();
    let places: Vec<(u64, u64)> = vector["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["offset"].as_u64().unwrap(), c["len"].as_u64().unwrap()))
        .collect();
    let built: Vec<(u64, u64)> = chain
        .chunks
        .iter()
        .map(|c| (c.offset as u64, c.len as u64))
        .collect();
    assert_eq!(built, places);
    let links: Vec<String> = chain
        .chunks
        .iter()
        .map(|c| digest_to_hex(&c.next_link))
        .collect();
    let want: Vec<String> = vector["next_links_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(links, want);
    let count = u32::try_from(chain.chunks.len()).unwrap();
    let total = file.len() as u64;
    assert_eq!(
        digest_to_hex(&chain_end(total, count, Some(&wrap))),
        text("end_hex")
    );
    assert_eq!(
        digest_to_hex(&chain_end(total, count, None)),
        text("plain_end_hex")
    );
    assert_eq!(digest_to_hex(&chain.head), text("chain_head_hex"));
    let digest = digest_from_hex(&text("ciphertext_sha256_hex")).unwrap();
    let message = write_proof_message(
        &vault,
        number("expected_generation"),
        number("generation"),
        &text("request_id"),
        total,
        &digest,
        &chain.head,
    )
    .unwrap();
    assert_eq!(message, unhex(&text("message_hex")));
    assert_eq!(
        digest_to_hex(&write_digest(&message)),
        text("write_digest_hex")
    );
    assert_eq!(
        delete_proof_message(&vault, number("delete_generation")),
        unhex(&text("delete_message_hex"))
    );
}

/// Writes the signature vector for the chain vector's messages: the write key derived from a fixed vault key, its
/// short form, and one write proof and one delete proof. Run by hand with `--ignored` and
/// `WRITE_PROOF_VECTOR_OUT=<path>` (ML-DSA signing is hedged, so each run records another valid proof); the result is
/// committed as `contracts/vectors/secrets/write-proof-v2-signature.json`.
#[test]
#[ignore = "writes the signature vector; run by hand after a format change"]
fn write_the_signature_vector() {
    let Ok(out) = std::env::var("WRITE_PROOF_VECTOR_OUT") else {
        return;
    };
    let chain = vector("write-proof-v2-chain.json");
    let vault_key = [0x5au8; 32];
    let vault = VaultId::parse(chain["vault_id"].as_str().unwrap()).unwrap();
    let key = WriteSigningKey::derive(&VaultKey::from_bytes(vault_key), &vault);
    let message = unhex(chain["message_hex"].as_str().unwrap());
    let delete = unhex(chain["delete_message_hex"].as_str().unwrap());
    let vector = serde_json::json!({
        "about": "Write proof v2 signatures (#830, D434): the composite ML-DSA-65 + Ed25519 write key derived from vault_key_hex by HKDF-SHA256 (info key_info of write-proof-v2-chain.json), its short form (SHA-256 of the raw 1,984 bytes, U5 §6), and one valid proof over that vector's write message and one over its delete message. Written by write_proof_tests.rs write_the_signature_vector; checked by the_signature_vector_holds and crates/plugins/secrets/wasm/tests/vault.mjs.",
        "vault_key_hex": digest_to_hex(&vault_key),
        "vault_id": vault.as_str(),
        "write_key_b64": key.public().to_b64(),
        "write_key_sha256": key.public().sha256_hex(),
        "proof_b64": key.prove_write(&message).unwrap(),
        "delete_proof_b64": key.prove_delete(&delete).unwrap(),
    });
    std::fs::write(out, serde_json::to_string_pretty(&vector).unwrap() + "\n").unwrap();
}

/// Flips the last bit of byte `at` of a base64url proof and re-encodes it, to damage one half of the composite.
fn flip(proof_b64: &str, at: usize) -> String {
    let mut bytes = B64.decode(proof_b64).unwrap();
    bytes[at] ^= 1;
    B64.encode(bytes)
}

/// The blessed signature vector, `contracts/vectors/secrets/write-proof-v2-signature.json`, still holds.
///
/// The key is derived again from `vault_key_hex` and compared byte for byte, with its short form. The proofs are not
/// compared, because the ML-DSA half of a composite signature is hedged with fresh randomness on every signing
/// (`infraternal_sig::SecretKey::sign`); both are verified instead, and one flipped byte in either half must fail. The
/// Ed25519 half is deterministic, so it must equal what this code signs now over the same message.
#[test]
fn the_signature_vector_holds() {
    let chain = vector("write-proof-v2-chain.json");
    let vector = vector("write-proof-v2-signature.json");
    let text = |name: &str| vector[name].as_str().unwrap().to_owned();
    assert_eq!(text("vault_id"), chain["vault_id"].as_str().unwrap());
    let vault = VaultId::parse(&text("vault_id")).unwrap();
    let vault_key: [u8; 32] = unhex(&text("vault_key_hex")).try_into().unwrap();
    let key = WriteSigningKey::derive(&VaultKey::from_bytes(vault_key), &vault);
    let public = WritePublicKey::from_b64(&text("write_key_b64")).unwrap();
    assert_eq!(
        key.public().as_bytes(),
        public.as_bytes(),
        "the derived key"
    );
    assert_eq!(key.public().to_b64(), text("write_key_b64"));
    assert_eq!(
        public.sha256_hex(),
        text("write_key_sha256"),
        "the short form"
    );

    let message = unhex(chain["message_hex"].as_str().unwrap());
    let delete = unhex(chain["delete_message_hex"].as_str().unwrap());
    assert_eq!(
        verify_write_proof(&public, &message, &text("proof_b64")),
        Ok(())
    );
    assert_eq!(
        verify_delete_proof(&public, &delete, &text("delete_proof_b64")),
        Ok(())
    );
    let ed25519_at = SIGNATURE_BYTES - 64;
    for (what, context, proof, message, fresh) in [
        (
            "write",
            labels::WRITE_CONTEXT,
            text("proof_b64"),
            &message,
            key.prove_write(&message).unwrap(),
        ),
        (
            "delete",
            labels::DELETE_CONTEXT,
            text("delete_proof_b64"),
            &delete,
            key.prove_delete(&delete).unwrap(),
        ),
    ] {
        assert_eq!(verify(&public, context, message, &proof), Ok(()), "{what}");
        for (half, at) in [("ML-DSA", 0), ("Ed25519", ed25519_at)] {
            assert_eq!(
                verify(&public, context, message, &flip(&proof, at)),
                Err(WriteProofError::InvalidProof),
                "{what} with a flipped {half} byte"
            );
        }
        assert_eq!(
            B64.decode(&proof).unwrap()[ed25519_at..],
            B64.decode(&fresh).unwrap()[ed25519_at..],
            "{what}: the deterministic Ed25519 half"
        );
    }
}
