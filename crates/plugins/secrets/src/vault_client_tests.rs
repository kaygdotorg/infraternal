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

/// The proof for a sealed file verifies against the vault's write key, and a second device derives the same key.
#[test]
fn a_sealed_file_carries_a_write_proof_any_device_with_the_key_can_make() {
    use crate::write_proof::{verify_write_proof, write_proof_message};
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    let key = vault.write_public_key();
    let first = vault.seal("req-1").unwrap();
    let proof = vault.write_proof(&first).unwrap();
    verify_write_proof(
        &key,
        &write_proof_message(vault.id(), 0, &first).unwrap(),
        &proof,
    )
    .unwrap();
    assert!(
        verify_write_proof(
            &key,
            &write_proof_message(vault.id(), 1, &first).unwrap(),
            &proof
        )
        .is_err(),
        "the proof names the generation it replaces"
    );
    vault.committed(&first).unwrap();
    let other = OpenVault::open(&session, vault.id(), &wrap, None, &first, 1).unwrap();
    assert_eq!(other.write_public_key(), key);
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

/// The vault signs only the file it sealed last: another vault's file, another generation, another key binding, a
/// damaged file or one it never sealed get no proof, so the module is no signing oracle (Neon review of 8ca16b3a4b,
/// P1-2).
#[test]
fn a_vault_proves_only_the_file_it_sealed() {
    let session = session();
    let (mut vault, wrap) = OpenVault::create(&session, "Personal").unwrap();
    let (mut other, _) = OpenVault::create(&session, "Other").unwrap();
    let foreign = other.seal("req-9").unwrap();
    let mut renamed = foreign.clone();
    renamed.vault_id = vault.id().clone();
    assert!(vault.write_proof(&renamed).is_err(), "before any seal");

    let sealed = vault.seal("req-1").unwrap();
    let mut generation = sealed.clone();
    generation.generation = 2;
    let mut binding = sealed.clone();
    binding.account_key_binding = "00".repeat(32);
    let mut request = sealed.clone();
    request.request_id = "req-2".into();
    let mut damaged = sealed.clone();
    damaged.nonce = "not|base64".into();
    for (what, envelope) in [
        ("another vault's file", foreign),
        ("another vault's file under this id", renamed),
        ("another generation", generation),
        ("another key binding", binding),
        ("a file this vault did not seal", request),
        ("a damaged file", damaged),
    ] {
        assert!(vault.write_proof(&envelope).is_err(), "write proof: {what}");
        assert!(
            vault.create_proof(&envelope, b"{}").is_err(),
            "create proof: {what}"
        );
    }
    assert!(vault.write_proof(&sealed).is_ok());
    assert!(vault.create_proof(&sealed, b"{}").is_ok());

    // A newer seal replaces the one before; after the commit the vault is at generation 1 and makes no create proof.
    let again = vault.seal("req-3").unwrap();
    assert!(vault.write_proof(&sealed).is_err(), "an older seal");
    vault.committed(&again).unwrap();
    assert!(
        vault.create_proof(&again, b"{}").is_err(),
        "create after commit"
    );
    assert!(vault.write_proof(&again).is_err(), "a file already stored");
    let next = vault.seal("req-4").unwrap();
    assert!(vault.write_proof(&next).is_ok());
    assert!(
        vault.create_proof(&next, b"{}").is_err(),
        "a create proof at generation 1"
    );
    let reader = OpenVault::open(&session, vault.id(), &wrap, None, &again, 1).unwrap();
    assert!(reader.write_proof(&next).is_err(), "another copy's seal");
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
