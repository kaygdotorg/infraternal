//! Tests for the device-side vault client: create, add, replace with history, seal and commit, reopen, foreign entries.

use super::*;
use crate::{
    kdbx::{add_login_entry, history_len},
    unlock::{AccountDek, AccountWrapKind, wrap_account_dek},
};

/// The account every test session belongs to.
const USER: &str = "user-1";

/// An unlocked session for `USER` with a fixed account key.
fn session() -> VaultUnlockSession {
    let prf = [0x11u8; 32];
    let wrap = wrap_account_dek(
        &prf,
        &AccountDek::from_bytes([0x22u8; 32]),
        USER,
        AccountWrapKind::Passkey,
    )
    .unwrap();
    let mut session = VaultUnlockSession::new(USER, "device-1").unwrap();
    session.unlock_with_passkey_prf(Some(&prf), &wrap).unwrap();
    session
}

/// One item field, built from plain strings.
fn field(id: &str, key: &str, field_type: &str, value: &str) -> ItemField {
    ItemField {
        id: id.into(),
        key: key.into(),
        field_type: field_type.into(),
        value: Zeroizing::new(value.into()),
    }
}

/// A login with the three standard fields and one extra hidden field.
fn login() -> Vec<ItemField> {
    vec![
        field("user", "Username", "text", "kayg"),
        field("password", "Password", "hidden", "correct horse"),
        field("site", "Website", "url", "https://example.com"),
        field("pin", "PIN", "hidden", "0042"),
    ]
}

/// A new vault survives seal, commit and opening on a second device with its order, types and values.
#[test]
fn a_new_vault_round_trips_through_seal_commit_and_open() {
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    assert_eq!(vault.generation(), 0);
    let id = vault
        .add_item("example.com", ItemKind::Login, &login())
        .unwrap();
    let envelope = vault.seal("req-1").unwrap();
    assert_eq!(envelope.generation, 1);
    vault.committed(&envelope).unwrap();
    assert_eq!(vault.generation(), 1);

    // A second device opens the stored file with the wrap alone.
    let other = OpenVault::open(
        &session,
        vault.id(),
        &wrap,
        Some(vault.binding()),
        &envelope,
        1,
    )
    .unwrap();
    let items = other.items();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, id);
    assert_eq!(items[0].name, "example.com");
    assert_eq!(items[0].kind, ItemKind::Login);
    assert_eq!(
        items[0].fields,
        login(),
        "order, names, types and values survive"
    );
    assert!(items[0].changed.is_some());
}

/// Standard fields land on standard KDBX keys, and hidden values are protected strings.
#[test]
fn standard_fields_use_standard_keys_and_secrets_are_protected() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    vault.add_item("x", ItemKind::Login, &login()).unwrap();
    let entry = vault.db.iter_all_entries().next().unwrap();
    assert_eq!(entry.get(fields::USERNAME), Some("kayg"));
    assert_eq!(entry.get(fields::URL), Some("https://example.com"));
    assert!(entry.fields[fields::PASSWORD].is_protected());
    assert!(entry.fields["infraternal.f.pin"].is_protected());
    assert!(!entry.fields[fields::USERNAME].is_protected());
}

/// A replace snapshots the old version and removes deleted fields from the current one.
#[test]
fn replacing_an_item_keeps_the_old_version_in_history_and_drops_deleted_fields() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    let id = vault.add_item("x", ItemKind::Login, &login()).unwrap();
    let mut next = login();
    next.retain(|field| field.id != "pin");
    next[1].value = Zeroizing::new("new password".into());
    vault.replace_item(&id, "renamed", &next).unwrap();

    let item = &vault.items()[0];
    assert_eq!(item.name, "renamed");
    assert_eq!(item.fields, next);
    let entry = vault.db.iter_all_entries().next().unwrap();
    assert!(
        !entry.fields.contains_key("infraternal.f.pin"),
        "a deleted field's value goes from the current version"
    );
    assert_eq!(history_len(&entry), 1);
}

/// Bad ids, duplicates, unknown types and too many fields are refused before the vault changes.
#[test]
fn bad_items_are_refused_before_anything_changes() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    for bad in [
        vec![field("a b", "x", "text", "")],
        vec![field("", "x", "text", "")],
        vec![field("a", "x", "text", ""), field("a", "y", "text", "")],
        vec![field("a", "x", "script", "")],
    ] {
        assert!(matches!(
            vault.add_item("x", ItemKind::Note, &bad),
            Err(VaultClientError::InvalidItem(_))
        ));
    }
    let many: Vec<ItemField> = (0..=MAX_ITEM_FIELDS)
        .map(|i| field(&format!("f{i}"), "x", "text", ""))
        .collect();
    assert!(vault.add_item("x", ItemKind::Note, &many).is_err());
    assert_eq!(vault.items().len(), 0);
    assert!(matches!(
        vault.replace_item("no-such-id", "x", &[]),
        Err(VaultClientError::ItemNotFound)
    ));
}

/// The same file committed twice is refused, so a replay cannot roll the vault back.
#[test]
fn a_file_that_is_not_the_next_generation_is_not_taken() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    let first = vault.seal("req-1").unwrap();
    vault.committed(&first).unwrap();
    // The same file again would roll back: generation 1 is not 2.
    assert!(matches!(
        vault.committed(&first),
        Err(VaultClientError::Envelope(_))
    ));
    assert_eq!(vault.generation(), 1);
}

/// Sealing alone keeps the unsaved edit and the generation, so a refused write loses nothing.
#[test]
fn a_refused_write_keeps_unsaved_changes() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    vault.add_item("x", ItemKind::Login, &login()).unwrap();
    let _not_stored = vault.seal("req-1").unwrap();
    assert_eq!(vault.items().len(), 1, "sealing alone changes nothing");
    assert_eq!(vault.generation(), 0);
}

/// A locked session can neither create nor open a vault.
#[test]
fn a_locked_session_cannot_create_or_open() {
    let locked = VaultUnlockSession::new(USER, "device-1").unwrap();
    assert!(matches!(
        OpenVault::create(&locked, "Personal"),
        Err(VaultClientError::Unlock(UnlockError::Locked))
    ));
}

/// An entry another app wrote shows its standard fields, then its other strings.
#[test]
fn an_entry_written_elsewhere_shows_its_strings() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    add_login_entry(
        &mut vault.db,
        "Forge",
        "https://git.example.com",
        "kayg",
        "pw",
    )
    .unwrap();
    let id = vault.db.iter_all_entries().next().unwrap().id();
    let mut entry = vault.db.entry_mut(id).unwrap();
    entry.set_protected("Recovery", "r3c0v3ry");
    entry.set_unprotected("Account", "42");
    let item = &vault.items()[0];
    assert_eq!(item.kind, ItemKind::Login);
    let summary: Vec<(&str, &str, &str)> = item
        .fields
        .iter()
        .map(|f| (f.id.as_str(), f.field_type.as_str(), f.value.as_str()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("user", "text", "kayg"),
            ("password", "hidden", "pw"),
            ("site", "url", "https://git.example.com"),
            ("f0", "text", "42"),
            ("f1", "hidden", "r3c0v3ry"),
        ]
    );
}

/// The JSON bytes of `envelope` as `seal`'s caller sends them.
fn bytes_of(envelope: &VaultEnvelope) -> Vec<u8> {
    serde_json::to_vec(envelope).unwrap()
}

/// A sealed file's upload is signed with the composite write key and checks chunk by chunk as a host checks it, and a
/// second device derives the same key. A create needs its wrap, a later write refuses one (#830, D434).
#[test]
fn a_sealed_file_is_signed_for_upload_with_the_composite_write_key() {
    use crate::write_proof::{ChainCheck, WriteProofError, digest_from_hex};
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    let wrap_json = serde_json::to_vec(&wrap).unwrap();
    let key = vault.write_public_key();
    assert_eq!(key.as_bytes().len(), 1984);
    let first = vault.seal("req-1").unwrap();
    let file = bytes_of(&first);
    assert!(matches!(
        vault.sign_upload(&file, None, 256, 4096),
        Err(VaultClientError::WriteProof(
            WriteProofError::InvalidRequest
        ))
    ));
    let up = vault
        .sign_upload(&file, Some(&wrap_json), 256, 4096)
        .unwrap();
    assert_eq!(up.expected_generation, 0);
    assert_eq!(up.total_bytes, file.len());
    assert_eq!(up.write_public_key.as_ref(), Some(&key));
    assert_eq!(up.write_key_sha256, key.sha256_hex());
    assert!(up.chunks[0].len <= 256 && up.chunks.len() >= 2);

    // The host's check, chunk by chunk.
    let part = |i: usize| &file[up.chunks[i].offset..up.chunks[i].offset + up.chunks[i].len];
    let digest = digest_from_hex(&first.ciphertext_sha256).unwrap();
    let start = |expected: u64| {
        ChainCheck::start(
            &key,
            vault.id(),
            expected,
            "req-1",
            file.len() as u64,
            &digest,
            part(0),
            &up.chunks[0].next_link,
            &up.write_proof,
        )
    };
    let mut check = start(0).unwrap();
    assert_eq!(
        check.write_digest(),
        &up.write_digest,
        "the host and the device name the same write"
    );
    for (i, chunk) in up.chunks.iter().enumerate().skip(1) {
        check
            .next(chunk.offset as u64, part(i), &chunk.next_link)
            .unwrap();
    }
    check.finish(Some(&wrap_json)).unwrap();
    assert!(
        start(1).is_err(),
        "the proof names the generation it replaces"
    );

    vault.committed(&first).unwrap();
    let other = OpenVault::open(&session, vault.id(), &wrap, None, &first, 1).unwrap();
    assert_eq!(other.write_public_key(), key);
    let second = vault.seal("req-2").unwrap();
    let file2 = bytes_of(&second);
    assert!(
        vault
            .sign_upload(&file2, Some(&wrap_json), 2048, 4096)
            .is_err(),
        "a later write carries no wrap"
    );
    let up2 = vault.sign_upload(&file2, None, 2048, 4096).unwrap();
    assert_eq!(
        (up2.expected_generation, up2.write_public_key.is_none()),
        (1, true)
    );
}

/// The vault's name travels inside the encrypted file: a second device reads it, and empty names are refused.
#[test]
fn the_vault_name_is_stored_inside_the_file() {
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Home").unwrap();
    assert!(OpenVault::create(&session, "  ").is_err());
    vault.rename("House").unwrap();
    assert!(vault.rename("").is_err());
    let first = vault.seal("req-1").unwrap();
    assert!(!first.ciphertext.contains("House"));
    vault.committed(&first).unwrap();
    let other = OpenVault::open(&session, vault.id(), &wrap, None, &first, 1).unwrap();
    assert_eq!(other.name(), "House");
}

/// The vault signs only the exact file it sealed last: another vault's file, another generation, another key binding,
/// a damaged file, one it never sealed, or the same envelope spelled differently get no proof, so the module is no
/// signing oracle (Neon review of 8ca16b3a4b, P1-2).
#[test]
fn a_vault_proves_only_the_file_it_sealed() {
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    let wrap_json = serde_json::to_vec(&wrap).unwrap();
    let sign = |vault: &OpenVault, file: &[u8], wrap: Option<&[u8]>| {
        vault.sign_upload(file, wrap, 2048, 4096)
    };
    let (mut other, _) = OpenVault::create(&session, "Other").unwrap();
    let foreign = other.seal("req-9").unwrap();
    let mut renamed = foreign.clone();
    renamed.vault_id = vault.id().clone();
    assert!(
        sign(&vault, &bytes_of(&renamed), Some(&wrap_json)).is_err(),
        "before any seal"
    );

    let sealed = vault.seal("req-1").unwrap();
    let mut generation = sealed.clone();
    generation.generation = 2;
    let mut binding = sealed.clone();
    binding.account_key_binding = "00".repeat(32);
    let mut request = sealed.clone();
    request.request_id = "req-2".into();
    let mut damaged = sealed.clone();
    damaged.nonce = "not|base64".into();
    let mut spaced = b" ".to_vec();
    spaced.extend_from_slice(&bytes_of(&sealed));
    for (what, file) in [
        ("another vault's file", bytes_of(&foreign)),
        ("another vault's file under this id", bytes_of(&renamed)),
        ("another generation", bytes_of(&generation)),
        ("another key binding", bytes_of(&binding)),
        ("a file this vault did not seal", bytes_of(&request)),
        ("a damaged file", bytes_of(&damaged)),
        ("the sealed file spelled differently", spaced),
        ("no file", Vec::new()),
    ] {
        assert!(
            matches!(
                sign(&vault, &file, Some(&wrap_json)),
                Err(VaultClientError::NotSealedHere)
            ),
            "{what}"
        );
    }
    assert!(sign(&vault, &bytes_of(&sealed), Some(&wrap_json)).is_ok());

    // A newer seal replaces the one before; after the commit the vault is at generation 1 and signs no create.
    let again = vault.seal("req-3").unwrap();
    assert!(
        sign(&vault, &bytes_of(&sealed), Some(&wrap_json)).is_err(),
        "an older seal"
    );
    vault.committed(&again).unwrap();
    assert!(
        sign(&vault, &bytes_of(&again), None).is_err(),
        "a file already stored"
    );
    let next = vault.seal("req-4").unwrap();
    assert!(sign(&vault, &bytes_of(&next), None).is_ok());
    assert!(
        sign(&vault, &bytes_of(&next), Some(&wrap_json)).is_err(),
        "a create at generation 1"
    );
    let reader = OpenVault::open(&session, vault.id(), &wrap, None, &again, 1).unwrap();
    assert!(
        sign(&reader, &bytes_of(&next), None).is_err(),
        "another copy's seal"
    );
}

/// A create signs only the wrap `create` made (JU5 P3): a corrupt wrap, another vault's, one whose ciphertext the
/// account key cannot open, or one with an extra field gets no proof; the same wrap spelled differently does.
#[test]
fn a_create_signs_only_the_wrap_it_made() {
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    let (_, foreign) = OpenVault::create(&session, "Other").unwrap();
    let file = bytes_of(&vault.seal("req-1").unwrap());
    let mut garbled = wrap.clone();
    garbled.ciphertext = garbled.ciphertext.chars().rev().collect();
    let mut extra = serde_json::to_value(&wrap).unwrap();
    extra["note"] = serde_json::Value::from("x");
    for (what, sent) in [
        ("corrupt bytes", b"corrupt-wrap".to_vec()),
        ("empty", Vec::new()),
        (
            "another vault's wrap",
            serde_json::to_vec(&foreign).unwrap(),
        ),
        (
            "a ciphertext the account key cannot open",
            serde_json::to_vec(&garbled).unwrap(),
        ),
        ("an unknown field", serde_json::to_vec(&extra).unwrap()),
    ] {
        assert!(
            matches!(
                vault.sign_upload(&file, Some(&sent), 256, 2048),
                Err(VaultClientError::NotCreatedHere)
            ),
            "{what}"
        );
    }
    let spaced = serde_json::to_vec_pretty(&wrap).unwrap();
    assert!(vault.sign_upload(&file, Some(&spaced), 256, 2048).is_ok());
    assert!(
        vault
            .sign_upload(&file, Some(&serde_json::to_vec(&wrap).unwrap()), 256, 2048)
            .is_ok()
    );
    // Opened from storage, a vault is past its create and signs no wrap at all.
    vault
        .committed(&serde_json::from_slice(&file).unwrap())
        .unwrap();
    let next = bytes_of(&vault.seal("req-2").unwrap());
    assert!(
        vault
            .sign_upload(&next, Some(&serde_json::to_vec(&wrap).unwrap()), 2048, 4096)
            .is_err()
    );
}

/// A device refuses a vault whose stored write key is not the one its vault key makes, in either form a host reports
/// it (JU5 P2): a relay that raced the first write with its own key cannot have that vault used here.
#[test]
fn a_foreign_write_key_is_refused() {
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    let first = vault.seal("req-1").unwrap();
    vault.committed(&first).unwrap();
    let opened = OpenVault::open(&session, vault.id(), &wrap, None, &first, 1).unwrap();
    let own = opened.write_public_key();
    opened.check_write_key(&own.sha256_hex()).unwrap();
    opened.check_write_key(&own.to_b64()).unwrap();
    let (other, _) = OpenVault::create(&session, "Other").unwrap();
    let foreign = other.write_public_key();
    for (what, reported) in [
        ("another key's short form", foreign.sha256_hex()),
        ("another key", foreign.to_b64()),
        ("upper-case hex of its own", own.sha256_hex().to_uppercase()),
        ("nothing", String::new()),
        ("not a key", "x".repeat(2646)),
    ] {
        assert!(
            matches!(
                opened.check_write_key(&reported),
                Err(VaultClientError::ForeignWriteKey)
            ),
            "{what}"
        );
    }
}

/// Stores `layout` as the first item's field layout, then seals and reopens the vault, so the layout is read back
/// from a real KDBX file as another writer could have made it.
fn crafted(layout: &str) -> OpenVault {
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    let id = vault.add_item("x", ItemKind::Login, &login()).unwrap();
    let entry_id = vault.entry_id(&id).unwrap();
    let mut entry = vault.db.entry_mut(entry_id).unwrap();
    set_custom(&mut entry, FIELDS_KEY, layout.to_owned());
    let sealed = vault.seal("req-1").unwrap();
    vault.committed(&sealed).unwrap();
    OpenVault::open(&session, vault.id(), &wrap, None, &sealed, 1).unwrap()
}

/// A layout from an opened file is held to the same limits as an edit: it cannot repeat one value thousands of
/// times, name ids no edit could, or run past the field count (Neon review of 8ca16b3a4b, P2-2).
#[test]
fn a_crafted_layout_cannot_amplify_or_invent_fields() {
    let one = r#"{"id":"password","key":"Password","type":"hidden"}"#;
    let repeated = format!("[{}]", vec![one; 5000].join(","));
    let too_many = format!(
        "[{}]",
        (0..=MAX_ITEM_FIELDS)
            .map(|i| format!(r#"{{"id":"f{i}","key":"x","type":"text"}}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let bad_id = r#"[{"id":"../user","key":"x","type":"text"}]"#.to_owned();
    let long_key = format!(
        r#"[{{"id":"user","key":"{}","type":"text"}}]"#,
        "k".repeat(MAX_NAME_BYTES + 1)
    );
    let oversize = format!(
        r#"[{{"id":"user","key":"{}","type":"text"}}]"#,
        " ".repeat(MAX_LAYOUT_BYTES)
    );
    for (what, layout) in [
        ("one id 5000 times", repeated),
        ("too many fields", too_many),
        ("an id no edit could make", bad_id),
        ("a name past the limit", long_key),
        ("a layout longer than any edit writes", oversize),
    ] {
        let items = crafted(&layout).items();
        let item_fields = &items[0].fields;
        assert!(item_fields.len() <= MAX_ITEM_FIELDS, "{what}");
        let mut ids: Vec<&str> = item_fields.iter().map(|f| f.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), item_fields.len(), "{what}: ids repeat");
        assert!(
            check_item("x", item_fields).is_ok(),
            "{what}: not an item an edit could make"
        );
        // The values are still shown, read as a file without our layout.
        assert!(
            item_fields
                .iter()
                .any(|f| f.value.as_str() == "correct horse" && f.field_type == "hidden"),
            "{what}: the password is still there and hidden"
        );
    }
}

/// A protected string is a secret whatever the layout says, so a layout cannot turn a password into plain text that
/// lists would show (Neon review of 8ca16b3a4b, P2-2).
#[test]
fn a_layout_cannot_downgrade_a_protected_value() {
    let layout = r#"[{"id":"user","key":"Username","type":"text"},{"id":"password","key":"Password","type":"text"},{"id":"pin","key":"PIN","type":"url"}]"#;
    let items = crafted(layout).items();
    let types: Vec<(&str, &str)> = items[0]
        .fields
        .iter()
        .map(|f| (f.id.as_str(), f.field_type.as_str()))
        .collect();
    assert_eq!(
        types,
        vec![("user", "text"), ("password", "hidden"), ("pin", "hidden")]
    );
}

/// One field's value is read from its own item: the right value, and no value for an unknown item or field
/// (Neon review of 8ca16b3a4b, P2-1).
#[test]
fn one_field_is_read_without_listing_the_vault() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    let first = vault.add_item("a", ItemKind::Login, &login()).unwrap();
    let mut other = login();
    other[1].value = Zeroizing::new("another password".into());
    let second = vault.add_item("b", ItemKind::Login, &other).unwrap();
    assert_eq!(
        vault.field_value(&first, "password").unwrap().as_str(),
        "correct horse"
    );
    assert_eq!(
        vault.field_value(&second, "password").unwrap().as_str(),
        "another password"
    );
    assert_eq!(vault.field_value(&second, "pin").unwrap().as_str(), "0042");
    for (item, field) in [(first.as_str(), "nope"), ("no-such-item", "password")] {
        assert!(matches!(
            vault.field_value(item, field),
            Err(VaultClientError::ItemNotFound)
        ));
    }
}

/// The wipe run when a vault closes clears every plain string of the current items, group names and the vault name,
/// which the KDBX library itself drops without wiping (Neon review of 8ca16b3a4b, P3-1).
#[test]
fn closing_a_vault_wipes_its_plain_strings() {
    let session = session();
    let (mut vault, _) = OpenVault::create(&session, "Personal").unwrap();
    vault.add_item("x", ItemKind::Login, &login()).unwrap();
    wipe_plain_values(&mut vault.db);
    let entry = vault.db.iter_all_entries().next().unwrap();
    let mut plain = 0;
    for (key, value) in &entry.fields {
        if !value.is_protected() {
            plain += 1;
            assert!(value.get().is_empty(), "{key} kept its plain value");
        }
    }
    assert!(plain >= 3, "title, user name and website are plain strings");
    assert!(!entry.custom_data.values().any(
        |item| matches!(&item.value, Some(CustomDataValue::String(text)) if !text.is_empty())
    ));
    assert_eq!(vault.name(), "");
    assert_eq!(vault.db.root().name, "");
}

/// `{:?}` of an item or a field names its layout but prints no value and no item name (Neon review of 8ca16b3a4b, P1-1).
#[test]
fn debug_output_prints_no_value() {
    let item = Item {
        id: "id-1".into(),
        name: "bank.example".into(),
        kind: ItemKind::Login,
        changed: None,
        fields: login(),
    };
    let printed = format!("{item:?} {:?} {item:#?}", item.fields[1]);
    for value in [
        "kayg",
        "correct horse",
        "https://example.com",
        "0042",
        "bank.example",
    ] {
        assert!(!printed.contains(value), "{value:?} leaked into Debug");
    }
    assert!(printed.contains("password") && printed.contains("hidden"));
}

/// A stored file that was changed, cut short or paired with another vault's key wrap does not open, even when its
/// digest was recomputed to match (Neon review of 8ca16b3a4b, P2-7).
#[test]
fn a_tampered_truncated_or_rewrapped_file_does_not_open() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use sha2::Digest as _;

    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    vault.add_item("x", ItemKind::Login, &login()).unwrap();
    let envelope = vault.seal("req-1").unwrap();
    vault.committed(&envelope).unwrap();
    let open = |wrap: &VaultKeyWrap, envelope: &VaultEnvelope| {
        OpenVault::open(
            &session,
            vault.id(),
            wrap,
            Some(vault.binding()),
            envelope,
            1,
        )
    };
    assert!(open(&wrap, &envelope).is_ok());

    // The ciphertext changed in a chosen way, with or without a digest that matches it.
    let with_ciphertext = |bytes: &[u8], fix_digest: bool| {
        let mut changed = envelope.clone();
        changed.ciphertext = B64.encode(bytes);
        if fix_digest {
            let mut hex = [0u8; 64];
            let digest = sha2::Sha256::digest(bytes);
            changed.ciphertext_sha256 = base16ct::lower::encode_str(&digest, &mut hex)
                .unwrap()
                .to_owned();
        }
        changed
    };
    let ciphertext = B64.decode(&envelope.ciphertext).unwrap();
    let mut flipped = ciphertext.clone();
    flipped[ciphertext.len() / 2] ^= 1;
    let cases = [
        ("one byte flipped", with_ciphertext(&flipped, true)),
        (
            "one byte flipped, old digest",
            with_ciphertext(&flipped, false),
        ),
        (
            "tag cut off",
            with_ciphertext(&ciphertext[..ciphertext.len() - 16], true),
        ),
        (
            "last byte cut off",
            with_ciphertext(&ciphertext[..ciphertext.len() - 1], true),
        ),
        ("empty", with_ciphertext(&[], true)),
    ];
    for (what, changed) in cases {
        assert!(open(&wrap, &changed).is_err(), "{what} opened");
    }
    let mut renonced = envelope.clone();
    renonced.nonce = B64.encode([0u8; 12]);
    assert!(open(&wrap, &renonced).is_err(), "another nonce opened");

    // Another vault's wrap unwraps another key: the file and its binding refuse it.
    let (_, other_wrap) = OpenVault::create(&session, "Other").unwrap();
    assert!(
        open(&other_wrap, &envelope).is_err(),
        "a foreign wrap opened"
    );
}
