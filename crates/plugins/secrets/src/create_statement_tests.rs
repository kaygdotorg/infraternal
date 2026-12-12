//! Tests for signed creates: the create key derivation, the ISC1 statement, both signature halves required, the
//! context kept apart from the write and delete proofs, and the pinned format in
//! `contracts/vectors/secrets/signed-create-*.json` (`contracts/secrets-create.md` sections 2-4, 9 and 12).

use super::*;
use crate::envelope::VaultKey;
use crate::write_proof::{
    WriteSigningKey, labels as write_labels, verify_delete_proof, verify_write_proof,
};

/// Offset of the Ed25519 half in a composite signature: the ML-DSA-65 half comes first, 3,309 bytes.
const ED25519_AT: usize = SIGNATURE_BYTES - 64;

/// A fixed account key for the unit tests.
fn dek() -> AccountDek {
    AccountDek::from_bytes([0x11; 32])
}

/// A fixed account ID for the unit tests.
const ACCOUNT: [u8; 16] = [0x22; 16];

/// A fixed vault for the unit tests.
fn vault() -> VaultId {
    VaultId::parse("vault_00112233445566778899aabbccddeeff").unwrap()
}

/// The write key of `vault` under a fixed vault key.
fn write_key(vault: &VaultId, seed: u8) -> WritePublicKey {
    WriteSigningKey::derive(&VaultKey::from_bytes([seed; 32]), vault).public()
}

/// A statement whose every field differs from every other field, so a moved or skipped field shows.
fn statement() -> CreateStatement {
    CreateStatement {
        genesis_digest: [0x33; GENESIS_DIGEST_BYTES],
        account: ACCOUNT,
        host: [0x44; 16],
        vault: vault_bytes(&vault()),
        write_key_sha256: write_key(&vault(), 7).sha256(),
        not_after: 1_800_000_000,
    }
}

/// Decodes a base64url signature into raw bytes.
fn raw(signature_b64: &str) -> [u8; SIGNATURE_BYTES] {
    *signature_from_b64(signature_b64).unwrap().as_bytes()
}

/// Encodes raw signature bytes as base64url.
fn text(signature: &[u8]) -> String {
    B64.encode(signature)
}

/// Each field, changed alone, changes the statement at exactly that field's bytes, and the signature made for the
/// unchanged statement then fails. The host builds the statement from its own values, so this is what makes a
/// statement for another vault, host, write key, genesis, account or time useless (section 10).
#[test]
fn every_field_changes_the_statement_and_breaks_the_signature() {
    let key = CreateSigningKey::derive(&dek(), &ACCOUNT);
    let public = key.public();
    let base = statement();
    let base_bytes = base.to_bytes();
    let signature = key.sign(&base_bytes).unwrap();
    assert_eq!(
        verify_create_statement(&public, &base_bytes, &signature),
        Ok(())
    );

    let changes: [(&str, usize, usize, CreateStatement); 6] = [
        (
            "genesis_digest",
            4,
            64,
            CreateStatement {
                genesis_digest: [0x34; 64],
                ..base.clone()
            },
        ),
        (
            "account",
            68,
            16,
            CreateStatement {
                account: [0x23; 16],
                ..base.clone()
            },
        ),
        (
            "host",
            84,
            16,
            CreateStatement {
                host: [0x45; 16],
                ..base.clone()
            },
        ),
        (
            "vault",
            100,
            16,
            CreateStatement {
                vault: [0x01; 16],
                ..base.clone()
            },
        ),
        (
            "write_key_sha256",
            116,
            32,
            CreateStatement {
                write_key_sha256: [0x66; 32],
                ..base.clone()
            },
        ),
        (
            "not_after",
            148,
            8,
            CreateStatement {
                not_after: base.not_after + 1,
                ..base.clone()
            },
        ),
    ];
    for (field, offset, width, changed) in changes {
        let bytes = changed.to_bytes();
        assert_ne!(bytes, base_bytes, "{field}");
        for (at, (a, b)) in bytes.iter().zip(&base_bytes).enumerate() {
            if !(offset..offset + width).contains(&at) {
                assert_eq!(a, b, "{field} changed byte {at}, outside its field");
            }
        }
        assert_ne!(
            bytes[offset..offset + width],
            base_bytes[offset..offset + width],
            "{field}"
        );
        assert_eq!(CreateStatement::parse(&bytes), Ok(changed), "{field}");
        assert_eq!(
            verify_create_statement(&public, &bytes, &signature),
            Err(CreateError::BadSignature),
            "{field}"
        );
    }

    // The typed builder: another vault or another write key gives another statement.
    let built = |vault: &VaultId, key: &WritePublicKey| {
        create_statement_message(
            &base.genesis_digest,
            &base.account,
            &base.host,
            vault,
            key,
            base.not_after,
        )
    };
    assert_eq!(built(&vault(), &write_key(&vault(), 7)), base_bytes);
    let other_vault = VaultId::parse("vault_ffeeddccbbaa99887766554433221100").unwrap();
    assert_ne!(built(&other_vault, &write_key(&vault(), 7)), base_bytes);
    assert_ne!(built(&vault(), &write_key(&vault(), 8)), base_bytes);
}

/// A signature by the create key under the write or delete context never verifies as a create, and a create signature
/// never verifies as a write or delete proof, even over the same bytes (section 10, "another context").
#[test]
fn a_write_or_delete_signature_never_verifies_as_a_create() {
    let key = CreateSigningKey::derive(&dek(), &ACCOUNT);
    let public = key.public();
    let bytes = statement().to_bytes();
    for context in [write_labels::WRITE_CONTEXT, write_labels::DELETE_CONTEXT] {
        let other = text(key.0.sign(context, &bytes).unwrap().as_bytes());
        assert_eq!(
            verify_create_statement(&public, &bytes, &other),
            Err(CreateError::BadSignature),
            "{context}"
        );
    }
    let create = key.sign(&bytes).unwrap();
    assert_eq!(verify_create_statement(&public, &bytes, &create), Ok(()));
    let as_write_key = WritePublicKey::from_bytes(Box::new(*public.as_bytes())).unwrap();
    assert!(verify_write_proof(&as_write_key, &bytes, &create).is_err());
    assert!(verify_delete_proof(&as_write_key, &bytes, &create).is_err());
    assert_ne!(labels::CREATE_CONTEXT, write_labels::WRITE_CONTEXT);
    assert_ne!(labels::CREATE_CONTEXT, write_labels::DELETE_CONTEXT);
}

/// Both halves must verify (D434): a flipped bit or a zeroed half in either one is refused.
#[test]
fn flipping_either_half_of_the_signature_is_refused() {
    let key = CreateSigningKey::derive(&dek(), &ACCOUNT);
    let public = key.public();
    let bytes = statement().to_bytes();
    let good = raw(&key.sign(&bytes).unwrap());
    for at in [0, ED25519_AT - 1, ED25519_AT, SIGNATURE_BYTES - 1] {
        let mut bad = good;
        bad[at] ^= 1;
        assert_eq!(
            verify_create_statement(&public, &bytes, &text(&bad)),
            Err(CreateError::BadSignature),
            "bit flipped at byte {at}"
        );
    }
    let mut ml_dsa_zeroed = good;
    ml_dsa_zeroed[..ED25519_AT].fill(0);
    let mut ed25519_zeroed = good;
    ed25519_zeroed[ED25519_AT..].fill(0);
    for (name, bad) in [
        ("ML-DSA zeroed", ml_dsa_zeroed),
        ("Ed25519 zeroed", ed25519_zeroed),
    ] {
        assert_eq!(
            verify_create_statement(&public, &bytes, &text(&bad)),
            Err(CreateError::BadSignature),
            "{name}"
        );
    }
}

/// A half alone, a truncated or a long signature, and non-canonical base64url are `malformed`, refused before any
/// verify.
#[test]
fn a_half_alone_or_a_truncated_signature_is_malformed() {
    let key = CreateSigningKey::derive(&dek(), &ACCOUNT);
    let public = key.public();
    let bytes = statement().to_bytes();
    let good = raw(&key.sign(&bytes).unwrap());
    let mut long = good.to_vec();
    long.push(0);
    for (name, bad) in [
        ("ML-DSA half alone", text(&good[..ED25519_AT])),
        ("Ed25519 half alone", text(&good[ED25519_AT..])),
        ("one byte short", text(&good[..SIGNATURE_BYTES - 1])),
        ("one byte long", text(&long)),
        ("empty", String::new()),
    ] {
        assert_eq!(
            signature_from_b64(&bad).map(|_| ()),
            Err(CreateError::Malformed),
            "{name}"
        );
        assert_eq!(
            verify_create_statement(&public, &bytes, &bad),
            Err(CreateError::Malformed),
            "{name}"
        );
    }
    // Right length, but the last character carries non-zero trailing bits (non-canonical base64url).
    let mut noncanonical = text(&good).into_bytes();
    let last = noncanonical.len() - 1;
    // A canonical last character encodes two bits and four zero bits (A, Q, g or w); `B` sets a trailing bit.
    noncanonical[last] = b'B';
    let noncanonical = String::from_utf8(noncanonical).unwrap();
    assert_eq!(
        signature_from_b64(&noncanonical).map(|_| ()),
        Err(CreateError::Malformed)
    );
}

/// The parser refuses anything but exactly 156 bytes starting with `ISC1`: one byte short, one byte of trailing data,
/// empty, and another marker. A good statement round-trips.
#[test]
fn a_short_long_or_trailing_statement_is_refused() {
    let bytes = statement().to_bytes();
    assert_eq!(CreateStatement::parse(&bytes), Ok(statement()));
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    let mut marker = bytes;
    marker[3] = b'2';
    for (name, bad) in [
        ("one byte short", &bytes[..STATEMENT_BYTES - 1]),
        ("trailing byte", trailing.as_slice()),
        ("empty", &[][..]),
        ("ISC2 marker", marker.as_slice()),
    ] {
        assert_eq!(
            CreateStatement::parse(bad),
            Err(CreateError::InvalidStatement),
            "{name}"
        );
    }
}

/// The derivation binds the account and the account key: another account under the same `AccountDek`, or another
/// `AccountDek` for the same account, gives another key, and the same inputs always give the same key (one pin serves
/// every device of the account).
#[test]
fn another_account_or_account_key_derives_another_key() {
    let one = CreateSigningKey::derive(&dek(), &ACCOUNT).public();
    assert_eq!(CreateSigningKey::derive(&dek(), &ACCOUNT).public(), one);
    let mut other_account = ACCOUNT;
    other_account[15] ^= 1;
    assert_ne!(
        CreateSigningKey::derive(&dek(), &other_account).public(),
        one
    );
    assert_ne!(
        CreateSigningKey::derive(&AccountDek::from_bytes([0x12; 32]), &ACCOUNT).public(),
        one
    );
    let info = key_info(&ACCOUNT);
    assert_eq!(info.len(), 50);
    assert_eq!(&info[..34], labels::KEY_INFO.as_bytes());
    assert_eq!(&info[34..], &ACCOUNT);
}

/// The window of section 3 at its edges: the last second and the farthest `not_after` are still accepted, one second
/// beyond either is refused, and a clock at the end of u64 does not wrap.
#[test]
fn the_time_window_holds_at_its_edges() {
    let not_after = 1_800_000_000;
    assert_eq!(check_not_after(not_after, not_after), Ok(()));
    assert_eq!(
        check_not_after(not_after + 1, not_after),
        Err(CreateError::Expired)
    );
    assert_eq!(check_not_after(not_after - 3600, not_after), Ok(()));
    assert_eq!(
        check_not_after(not_after - 3601, not_after),
        Err(CreateError::NotAfterTooFar)
    );
    assert_eq!(
        check_not_after(not_after - DEVICE_NOT_AFTER_SECS, not_after),
        Ok(())
    );
    assert_eq!(check_not_after(u64::MAX, u64::MAX), Ok(()));
    assert_eq!(
        check_not_after(0, u64::MAX),
        Err(CreateError::NotAfterTooFar)
    );
}

/// A key that is a half alone, or whose Ed25519 half is the small-order identity point, is `malformed`.
#[test]
fn a_half_key_or_a_weak_key_is_malformed() {
    let public = CreateSigningKey::derive(&dek(), &ACCOUNT).public();
    assert_eq!(
        CreatePublicKey::from_b64(&public.to_b64()),
        Ok(public.clone())
    );
    let bytes = public.as_bytes();
    let ed25519_at = PUBLIC_KEY_BYTES - 32;
    assert_eq!(
        CreatePublicKey::from_b64(&B64.encode(&bytes[ed25519_at..])),
        Err(CreateError::Malformed)
    );
    assert_eq!(
        CreatePublicKey::from_b64(&B64.encode(&bytes[..ed25519_at])),
        Err(CreateError::Malformed)
    );
    let mut weak = Box::new(*bytes);
    weak[ed25519_at..].fill(0);
    weak[ed25519_at] = 1;
    assert_eq!(
        CreatePublicKey::from_bytes(weak.clone()),
        Err(CreateError::Malformed)
    );
    assert_eq!(
        CreatePublicKey::from_b64(&B64.encode(weak.as_slice())),
        Err(CreateError::Malformed)
    );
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
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Decodes lowercase hex into a fixed-width array.
fn unhex_n<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

/// Reads a string field.
fn field_str<'a>(value: &'a serde_json::Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("missing string {name}"))
}

/// Reads an integer field.
fn field_u64(value: &serde_json::Value, name: &str) -> u64 {
    value[name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing integer {name}"))
}

/// The key vector: the HKDF info, the 64 seed bytes, the public key, its Ed25519 half and its short form are byte-exact;
/// another account under the same `AccountDek` gives the listed short form; the vault write key the statement names
/// is the PQFIX one.
#[test]
fn the_key_vector_holds() {
    let file = vector("signed-create-key-v1.json");
    let ck = &file["create_key"];
    let dek = AccountDek::from_bytes(unhex_n(field_str(ck, "account_dek_hex")));
    let account: [u8; 16] = unhex_n(field_str(ck, "account_hex"));
    assert_eq!(field_str(&ck["hkdf"], "info_prefix"), labels::KEY_INFO);
    assert_eq!(field_u64(&ck["hkdf"], "length"), SECRET_KEY_BYTES as u64);
    assert_eq!(
        key_info(&account).to_vec(),
        unhex(field_str(&ck["hkdf"], "info_hex"))
    );
    let key = CreateSigningKey::derive(&dek, &account);
    assert_eq!(
        key.0.seed_bytes().to_vec(),
        unhex(field_str(ck, "seeds_hex"))
    );
    assert_eq!(
        key.0.seed_bytes()[..32].to_vec(),
        unhex(field_str(ck, "mldsa65_seed_hex"))
    );
    assert_eq!(
        key.0.seed_bytes()[32..].to_vec(),
        unhex(field_str(ck, "ed25519_seed_hex"))
    );
    let public = key.public();
    assert_eq!(field_u64(ck, "public_key_bytes"), PUBLIC_KEY_BYTES as u64);
    assert_eq!(public.to_b64(), field_str(ck, "public_key_b64url"));
    assert_eq!(
        public.as_bytes()[PUBLIC_KEY_BYTES - 32..].to_vec(),
        unhex(field_str(ck, "ed25519_public_hex"))
    );
    assert_eq!(
        public.sha256().to_vec(),
        unhex(field_str(ck, "public_key_sha256"))
    );
    assert_eq!(
        CreatePublicKey::from_b64(field_str(ck, "public_key_b64url")),
        Ok(public)
    );

    let other = &file["other_account_create_key"];
    let other_account: [u8; 16] = unhex_n(field_str(other, "account_hex"));
    assert_eq!(
        key_info(&other_account).to_vec(),
        unhex(field_str(other, "info_hex"))
    );
    let other_key = CreateSigningKey::derive(&dek, &other_account).public();
    assert_eq!(
        other_key.sha256().to_vec(),
        unhex(field_str(other, "public_key_sha256"))
    );

    let wk = &file["write_key"];
    assert_eq!(field_str(wk, "info_prefix"), write_labels::KEY_INFO);
    let vault = VaultId::parse(field_str(wk, "vault_id")).unwrap();
    let write = WriteSigningKey::derive(
        &VaultKey::from_bytes(unhex_n(field_str(wk, "vault_key_hex"))),
        &vault,
    )
    .public();
    assert_eq!(write.to_b64(), field_str(wk, "public_key_b64url"));
    assert_eq!(
        write.sha256().to_vec(),
        unhex(field_str(wk, "write_key_sha256"))
    );
}

/// The pinned statement keys of the vector files: the derived create key, the other account's key (same
/// `AccountDek`) and the vault write key, by short form, plus the statement inputs.
struct Keys {
    /// The account's create key.
    create: CreateSigningKey,
    /// The create key of the other account in the key vector.
    other_account: CreatePublicKey,
    /// The vault write key the statement names.
    write: WritePublicKey,
    /// The vault it belongs to.
    vault: VaultId,
}

/// Derives the vector keys from `signed-create-key-v1.json`.
fn keys() -> Keys {
    let file = vector("signed-create-key-v1.json");
    let ck = &file["create_key"];
    let dek = AccountDek::from_bytes(unhex_n(field_str(ck, "account_dek_hex")));
    let wk = &file["write_key"];
    let vault = VaultId::parse(field_str(wk, "vault_id")).unwrap();
    Keys {
        create: CreateSigningKey::derive(&dek, &unhex_n(field_str(ck, "account_hex"))),
        other_account: CreateSigningKey::derive(
            &dek,
            &unhex_n(field_str(&file["other_account_create_key"], "account_hex")),
        )
        .public(),
        write: WriteSigningKey::derive(
            &VaultKey::from_bytes(unhex_n(field_str(wk, "vault_key_hex"))),
            &vault,
        )
        .public(),
        vault,
    }
}

/// The statement vector: the builder gives the 156 bytes byte for byte and every field at its listed offset; the
/// parser reads them back; the listed signature verifies with the derived key (the ML-DSA half is hedged, so it is
/// verified, not compared) and our own signature's Ed25519 half equals the listed one byte for byte.
#[test]
fn the_statement_vector_holds() {
    let file = vector("signed-create-statement-v1.json");
    let keys = keys();
    assert_eq!(field_str(&file, "context"), labels::CREATE_CONTEXT);
    assert_eq!(field_u64(&file, "statement_bytes"), STATEMENT_BYTES as u64);
    let inputs = &file["inputs"];
    assert_eq!(field_str(inputs, "vault_id"), keys.vault.as_str());
    assert_eq!(
        keys.write.sha256().to_vec(),
        unhex(field_str(inputs, "write_key_sha256"))
    );
    let genesis: [u8; 64] = unhex_n(field_str(inputs, "genesis_digest_hex"));
    let account: [u8; 16] = unhex_n(field_str(inputs, "account_hex"));
    let host: [u8; 16] = unhex_n(field_str(inputs, "host_hex"));
    let not_after = field_u64(inputs, "not_after");
    let bytes = create_statement_message(
        &genesis,
        &account,
        &host,
        &keys.vault,
        &keys.write,
        not_after,
    );
    assert_eq!(bytes.to_vec(), unhex(field_str(&file, "statement_hex")));

    let mut covered = 0;
    for field in file["layout"].as_array().unwrap() {
        let offset = usize::try_from(field_u64(field, "offset")).unwrap();
        let width = usize::try_from(field_u64(field, "width")).unwrap();
        assert_eq!(offset, covered, "{}", field_str(field, "field"));
        assert_eq!(
            bytes[offset..offset + width].to_vec(),
            unhex(field_str(field, "hex")),
            "{}",
            field_str(field, "field")
        );
        covered += width;
    }
    assert_eq!(covered, STATEMENT_BYTES);
    assert_eq!(&bytes[..4], labels::MARKER);

    let parsed = CreateStatement::parse(&bytes).unwrap();
    assert_eq!(
        parsed,
        CreateStatement {
            genesis_digest: genesis,
            account,
            host,
            vault: vault_bytes(&keys.vault),
            write_key_sha256: keys.write.sha256(),
            not_after,
        }
    );

    let public = keys.create.public();
    assert_eq!(
        public.sha256().to_vec(),
        unhex(field_str(&file, "create_public_key_sha256"))
    );
    let signature = &file["signature"];
    let listed = field_str(signature, "signature_b64url");
    assert_eq!(listed.len(), SIGNATURE_B64_LEN);
    assert_eq!(verify_create_statement(&public, &bytes, listed), Ok(()));
    let ed25519_half = unhex(field_str(signature, "ed25519_half_hex"));
    assert_eq!(raw(listed)[ED25519_AT..].to_vec(), ed25519_half);
    let ours = key_sign(&keys.create, labels::CREATE_CONTEXT, &bytes);
    assert_eq!(ours[ED25519_AT..].to_vec(), ed25519_half);
    assert_eq!(
        verify_create_statement(&public, &bytes, &text(&ours)),
        Ok(())
    );

    assert_eq!(
        check_not_after(field_u64(&file["time"], "now"), not_after),
        Ok(())
    );
    assert_eq!(public.to_b64().len(), KEY_B64_LEN);
}

/// Signs with the create key's composite key under any context, for the vector checks of other contexts.
fn key_sign(key: &CreateSigningKey, context: &str, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
    *key.0.sign(context, message).unwrap().as_bytes()
}

/// The refusal vector: every case is refused with the reason it lists, every accepted time boundary is accepted, and
/// every `builder_output_checks` case is refused by the parser. Cases are dispatched on their `reason`, and an
/// unknown reason fails the test, so a case added to the file cannot pass unchecked.
#[test]
fn the_refusal_vector_holds() {
    let file = vector("signed-create-refusals-v1.json");
    let statement_file = vector("signed-create-statement-v1.json");
    let keys = keys();
    let public = keys.create.public();
    let base_statement: [u8; STATEMENT_BYTES] =
        unhex_n(field_str(&statement_file, "statement_hex"));
    let base_signature = field_str(&statement_file["signature"], "signature_b64url").to_owned();
    let key_by_short_form = |hex: &str| -> CreatePublicKey {
        let want = unhex(hex);
        if public.sha256().to_vec() == want {
            public.clone()
        } else if keys.other_account.sha256().to_vec() == want {
            keys.other_account.clone()
        } else {
            panic!("unknown key {hex}")
        }
    };

    let mut checked = 0;
    for case in file["statements"].as_array().unwrap() {
        let name = field_str(case, "name");
        let signature = case["signature_b64url"]
            .as_str()
            .map_or_else(|| base_signature.clone(), str::to_owned);
        if case.get("signature_b64url").is_none() {
            assert!(
                field_str(case, "signature").starts_with("the valid signature"),
                "{name}"
            );
        }
        let statement = case
            .get("host_statement_hex")
            .map_or(base_statement, |hex| unhex_n(hex.as_str().unwrap()));
        let key = case.get("public_key_sha256").map_or_else(
            || public.clone(),
            |hex| key_by_short_form(hex.as_str().unwrap()),
        );
        match field_str(case, "reason") {
            "bad_signature" => {
                if let Some(context) = case.get("context") {
                    // A create signature checked by a verifier of another context.
                    assert_eq!(
                        context.as_str(),
                        Some(write_labels::WRITE_CONTEXT),
                        "{name}"
                    );
                    let as_write_key =
                        WritePublicKey::from_bytes(Box::new(*key.as_bytes())).unwrap();
                    assert!(
                        verify_write_proof(&as_write_key, &statement, &signature).is_err(),
                        "{name}"
                    );
                    assert_eq!(
                        verify_create_statement(&key, &statement, &signature),
                        Ok(()),
                        "{name}"
                    );
                } else {
                    assert_eq!(
                        verify_create_statement(&key, &statement, &signature),
                        Err(CreateError::BadSignature),
                        "{name}"
                    );
                }
                assert_eq!(
                    CreateStatement::parse(&statement)
                        .as_ref()
                        .map(CreateStatement::to_bytes),
                    Ok(statement),
                    "{name}"
                );
            }
            "malformed" => {
                assert_eq!(
                    signature_from_b64(&signature).map(|_| ()),
                    Err(CreateError::Malformed),
                    "{name}"
                );
                assert_eq!(
                    verify_create_statement(&key, &statement, &signature),
                    Err(CreateError::Malformed),
                    "{name}"
                );
            }
            "expired" => {
                assert_eq!(
                    check_not_after(field_u64(case, "now"), field_u64(case, "not_after")),
                    Err(CreateError::Expired),
                    "{name}"
                );
            }
            "not_after_too_far" => {
                assert_eq!(
                    check_not_after(field_u64(case, "now"), field_u64(case, "not_after")),
                    Err(CreateError::NotAfterTooFar),
                    "{name}"
                );
                // The signature itself is good: only the window refuses it.
                assert_eq!(
                    verify_create_statement(&key, &statement, &signature),
                    Ok(()),
                    "{name}"
                );
                assert_eq!(
                    CreateStatement::parse(&statement).unwrap().not_after,
                    field_u64(case, "not_after"),
                    "{name}"
                );
            }
            other => panic!("{name}: unknown reason {other}"),
        }
        // Where the vector lists an Ed25519 half, our own signer reproduces it byte for byte (Ed25519 is
        // deterministic); the ML-DSA half is hedged and only verified.
        if let Some(half) = case.get("ed25519_half_hex") {
            let half = unhex(half.as_str().unwrap());
            assert_eq!(raw(&signature)[ED25519_AT..].to_vec(), half, "{name}");
            match name {
                "not_after_too_far" => {
                    let ours = key_sign(&keys.create, labels::CREATE_CONTEXT, &statement);
                    assert_eq!(ours[ED25519_AT..].to_vec(), half, "{name}");
                }
                "signed_under_write_context" => {
                    let ours = key_sign(&keys.create, write_labels::WRITE_CONTEXT, &statement);
                    assert_eq!(ours[ED25519_AT..].to_vec(), half, "{name}");
                }
                "signed_by_write_key" => {
                    // A real signature by the write key over the statement: it verifies with that key, not the
                    // create key.
                    let by_write =
                        CreatePublicKey::from_bytes(Box::new(*keys.write.as_bytes())).unwrap();
                    assert_eq!(
                        verify_create_statement(&by_write, &statement, &signature),
                        Ok(()),
                        "{name}"
                    );
                }
                _ => {}
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 18, "statement cases");

    let mut keys_checked = 0;
    for case in file["keys"].as_array().unwrap() {
        assert_eq!(field_str(case, "reason"), "malformed");
        assert_eq!(
            CreatePublicKey::from_b64(field_str(case, "public_key_b64url")),
            Err(CreateError::Malformed),
            "{}",
            field_str(case, "name")
        );
        keys_checked += 1;
    }
    assert_eq!(keys_checked, 2, "key cases");

    let mut accepted = 0;
    for case in file["accept"].as_array().unwrap() {
        assert_eq!(
            check_not_after(field_u64(case, "now"), field_u64(case, "not_after")),
            Ok(()),
            "{}",
            field_str(case, "name")
        );
        accepted += 1;
    }
    assert_eq!(accepted, 2, "accept cases");

    let mut builder_checked = 0;
    for case in file["builder_output_checks"]["cases"].as_array().unwrap() {
        assert_eq!(
            CreateStatement::parse(&unhex(field_str(case, "statement_hex"))),
            Err(CreateError::InvalidStatement),
            "{}",
            field_str(case, "name")
        );
        builder_checked += 1;
    }
    assert_eq!(builder_checked, 3, "builder output cases");
}
