//! Task 4 contract tests and measurements: pinned `keepass-rs` KDBX 4.1 round-trip,
//! synthetic external link edit, field change markers, one-click restore in one
//! conditional write, malformed input rejection, and version-history growth (#609, D405).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_secrets::test_support::save_kdbx_bytes;
use infraternal_plugin_secrets::{
    auth::{TransferAction, TransferAuthority},
    envelope::{VaultId, VaultKey, verify_and_open_vault_envelope},
    kdbx::{
        ChangeKind, EditableField, KdbxError, add_login_entry, apply_field_edit,
        commit_kdbx_update, history_len, new_kdbx_database, open_kdbx_bytes, read_entry_field,
        read_field_change_marker, restore_entry_version, seal_kdbx_update,
    },
    store::{SecretsNodeStore, StorageError, WriteReceipt},
};
use std::{fs, time::Instant};
use tempfile::TempDir;

/// Applies the history limits to `db`, as a successful save does.
fn apply_save_limits(db: &mut keepass::Database) {
    let key = VaultKey::from_bytes([0x31u8; 32]);
    seal_kdbx_update(
        db,
        &VaultId::generate().expect("os random"),
        0,
        &key,
        "req-limits",
    )
    .unwrap()
    .adopt();
}

/// Fixed current timestamp in Unix seconds.
const NOW: i64 = 1_795_920_000;
/// Standard five-minute transfer grant expiry.
const EXPIRES: i64 = NOW + 300;

/// Proves a synthetic external link edit applies directly with field attribution and
/// one-click restore brings back the earlier version in one conditional KDBX write
/// while preserving the link edit in history.
#[test]
fn synthetic_link_edit_and_one_click_restore_in_single_conditional_writes() {
    let tmp = TempDir::new().unwrap();
    let authority = TransferAuthority::from_bytes([0x61u8; 32]);
    let store = SecretsNodeStore::new(
        "node-secrets-1",
        tmp.path().join("vaults"),
        authority.clone(),
    );
    store.set_role_enabled(true);

    let vault_id = VaultId::generate().expect("os random");
    let vault_key = VaultKey::generate().expect("os random");

    // Generation 1: create KDBX 4.1 vault with one login entry.
    let mut db = new_kdbx_database();
    let entry_id = add_login_entry(
        &mut db,
        "Home internet",
        "https://account.example",
        "household",
        "initial-pw-1",
    )
    .unwrap();
    let write_g1 = authority
        .issue(
            "node-secrets-1",
            &vault_id,
            TransferAction::Write,
            Some(0),
            "member-robin",
            "req-kdbx-1",
            EXPIRES,
        )
        .unwrap();
    let receipt_g1 = commit_kdbx_update(
        &store,
        &write_g1,
        &vault_id,
        0,
        &vault_key,
        &mut db,
        "req-kdbx-1",
        NOW,
    )
    .unwrap();
    assert_eq!(receipt_g1.generation, 1);

    // Generation 2: synthetic external actor ("link 1") edits Username directly without a review queue.
    let read_grant = authority
        .issue(
            "node-secrets-1",
            &vault_id,
            TransferAction::Read,
            None,
            "member-robin",
            "req-read-1",
            EXPIRES,
        )
        .unwrap();
    let env_g1 = store.get(&read_grant, &vault_id, NOW).unwrap();
    let kdbx_g1 = verify_and_open_vault_envelope(&env_g1, &vault_id, 1, &vault_key).unwrap();
    let mut db_g2 = open_kdbx_bytes(&kdbx_g1, &vault_key).unwrap();
    apply_field_edit(
        &mut db_g2,
        entry_id,
        EditableField::Username,
        "household-new",
        "link 1",
        "2026-11-29T10:42:00Z",
        ChangeKind::Link,
    )
    .unwrap();

    let write_g2 = authority
        .issue(
            "node-secrets-1",
            &vault_id,
            TransferAction::Write,
            Some(1),
            "member-robin",
            "req-kdbx-2",
            EXPIRES,
        )
        .unwrap();
    let receipt_g2 = commit_kdbx_update(
        &store,
        &write_g2,
        &vault_id,
        1,
        &vault_key,
        &mut db_g2,
        "req-kdbx-2",
        NOW,
    )
    .unwrap();
    assert_eq!(receipt_g2.generation, 2);

    // Re-open generation 2 from disk and verify attribution marker + preserved history.
    let env_g2 = store.get(&read_grant, &vault_id, NOW).unwrap();
    let kdbx_g2 = verify_and_open_vault_envelope(&env_g2, &vault_id, 2, &vault_key).unwrap();
    let mut db_reopened = open_kdbx_bytes(&kdbx_g2, &vault_key).unwrap();
    {
        let entry = db_reopened.entry(entry_id).unwrap();
        assert_eq!(
            read_entry_field(&entry, EditableField::Username)
                .as_deref()
                .map(String::as_str),
            Some("household-new")
        );
        assert_eq!(
            read_entry_field(&entry, EditableField::Password)
                .as_deref()
                .map(String::as_str),
            Some("initial-pw-1")
        );
        let marker = read_field_change_marker(&entry, EditableField::Username).unwrap();
        assert_eq!(marker.actor, "link 1");
        assert_eq!(marker.changed_at_utc, "2026-11-29T10:42:00Z");
        assert_eq!(marker.kind, ChangeKind::Link);
        assert_eq!(history_len(&entry), 1);
        let hist0 = &entry.history.as_ref().unwrap().get_entries()[0];
        assert_eq!(
            read_entry_field(hist0, EditableField::Username)
                .as_deref()
                .map(String::as_str),
            Some("household")
        );
    }

    // Confirm Secrets node disk bytes hold zero plaintext or link attribution strings.
    let on_disk = fs::read(store.envelope_path(&vault_id)).unwrap();
    for secret in [b"household-new".as_slice(), b"initial-pw-1", b"link 1"] {
        assert!(
            !on_disk.windows(secret.len()).any(|w| w == secret),
            "plaintext or encrypted attribution leaked onto storage node disk"
        );
    }

    // Generation 3: one-click restore of history index 0 in one conditional KDBX write.
    restore_entry_version(
        &mut db_reopened,
        entry_id,
        0,
        "member-robin",
        "2026-11-29T10:45:00Z",
    )
    .unwrap();

    // A stale expected_generation (1 instead of 2) is rejected before touching disk.
    let stale_grant = authority
        .issue(
            "node-secrets-1",
            &vault_id,
            TransferAction::Write,
            Some(1),
            "member-robin",
            "req-kdbx-stale",
            EXPIRES,
        )
        .unwrap();
    assert!(matches!(
        commit_kdbx_update(
            &store,
            &stale_grant,
            &vault_id,
            1,
            &vault_key,
            &mut db_reopened,
            "req-kdbx-stale",
            NOW
        ),
        Err(KdbxError::Storage(StorageError::StaleGeneration {
            current: 2
        }))
    ));

    // Conditional write against generation 2 commits generation 3.
    let write_g3 = authority
        .issue(
            "node-secrets-1",
            &vault_id,
            TransferAction::Write,
            Some(2),
            "member-robin",
            "req-kdbx-3",
            EXPIRES,
        )
        .unwrap();
    let receipt_g3 = commit_kdbx_update(
        &store,
        &write_g3,
        &vault_id,
        2,
        &vault_key,
        &mut db_reopened,
        "req-kdbx-3",
        NOW,
    )
    .unwrap();
    assert_eq!(receipt_g3.generation, 3);

    // Re-open generation 3 and verify original username is restored AND link edit stays in history.
    let env_g3 = store.get(&read_grant, &vault_id, NOW).unwrap();
    let kdbx_g3 = verify_and_open_vault_envelope(&env_g3, &vault_id, 3, &vault_key).unwrap();
    let db_g3 = open_kdbx_bytes(&kdbx_g3, &vault_key).unwrap();
    let entry_g3 = db_g3.entry(entry_id).unwrap();
    assert_eq!(
        read_entry_field(&entry_g3, EditableField::Username)
            .as_deref()
            .map(String::as_str),
        Some("household")
    );
    let restore_marker = read_field_change_marker(&entry_g3, EditableField::Username).unwrap();
    assert_eq!(restore_marker.actor, "member-robin");
    assert_eq!(restore_marker.changed_at_utc, "2026-11-29T10:45:00Z");
    assert_eq!(restore_marker.kind, ChangeKind::Restore);

    assert_eq!(history_len(&entry_g3), 2);
    let history = entry_g3.history.as_ref().unwrap().get_entries();
    assert_eq!(
        read_entry_field(&history[0], EditableField::Username)
            .as_deref()
            .map(String::as_str),
        Some("household-new")
    );
    let preserved_link_marker =
        read_field_change_marker(&history[0], EditableField::Username).unwrap();
    assert_eq!(preserved_link_marker.actor, "link 1");
    assert_eq!(preserved_link_marker.kind, ChangeKind::Link);
    assert_eq!(
        read_entry_field(&history[1], EditableField::Username)
            .as_deref()
            .map(String::as_str),
        Some("household")
    );
}

/// Proves malformed KDBX bytes and wrong vault keys fail closed cleanly with `KdbxError::OpenFailed`.
#[test]
fn malformed_kdbx_or_wrong_key_fails_closed() {
    let key_a = VaultKey::generate().expect("os random");
    let key_b = VaultKey::generate().expect("os random");
    let mut db = new_kdbx_database();
    let _ = add_login_entry(&mut db, "Mail", "https://mail.example", "robin", "pw-123").unwrap();
    let valid_bytes = save_kdbx_bytes(&db, &key_a).unwrap();

    // Wrong vault key fails closed.
    assert!(matches!(
        open_kdbx_bytes(&valid_bytes, &key_b),
        Err(KdbxError::OpenFailed)
    ));

    // Truncated KDBX header fails closed without panicking.
    assert!(matches!(
        open_kdbx_bytes(&valid_bytes[..16], &key_a),
        Err(KdbxError::OpenFailed)
    ));

    // Truncated HMAC block stream fails closed.
    assert!(matches!(
        open_kdbx_bytes(&valid_bytes[..valid_bytes.len() - 40], &key_a),
        Err(KdbxError::OpenFailed)
    ));
}

/// Measures KDBX 4.1 file size and save/open/restore latency across 0, 10, 50, and 100 item versions.
#[test]
fn measure_version_history_growth_and_latency() {
    let vault_key = VaultKey::generate().expect("os random");
    let mut db = new_kdbx_database();
    let target_id = add_login_entry(
        &mut db,
        "Primary login",
        "https://service.example",
        "user-v0",
        "secret-v0",
    )
    .unwrap();
    for idx in 1..100 {
        let _ = add_login_entry(
            &mut db,
            &format!("Service {idx}"),
            &format!("https://svc-{idx}.example"),
            &format!("acct-{idx}"),
            &format!("pw-{idx}-0123456789abcdef"),
        )
        .unwrap();
    }

    let mut applied = 0usize;
    for target_versions in [0usize, 10, 50, 100] {
        while applied < target_versions {
            applied += 1;
            apply_field_edit(
                &mut db,
                target_id,
                EditableField::Username,
                &format!("user-v{applied}"),
                "link 1",
                "2026-11-29T10:42:00Z",
                ChangeKind::Link,
            )
            .unwrap();
        }

        let t_save = Instant::now();
        let bytes = save_kdbx_bytes(&db, &vault_key).unwrap();
        let save_ms = t_save.elapsed().as_secs_f64() * 1000.0;

        let t_open = Instant::now();
        let mut reopened = open_kdbx_bytes(&bytes, &vault_key).unwrap();
        let open_ms = t_open.elapsed().as_secs_f64() * 1000.0;

        let restore_ms = if target_versions > 0 {
            let t_restore = Instant::now();
            restore_entry_version(
                &mut reopened,
                target_id,
                target_versions - 1,
                "member-robin",
                "2026-11-29T11:00:00Z",
            )
            .unwrap();
            let restored_bytes = save_kdbx_bytes(&reopened, &vault_key).unwrap();
            assert!(restored_bytes.len() > 64);
            t_restore.elapsed().as_secs_f64() * 1000.0
        } else {
            0.0
        };

        eprintln!(
            "HISTORY_BENCH versions={target_versions} kdbx_bytes={} save_ms={save_ms:.2} open_ms={open_ms:.2} restore_ms={restore_ms:.2}",
            bytes.len()
        );
        assert_eq!(history_len(&db.entry(target_id).unwrap()), target_versions);
    }
}

/// Verifies `<History>` enforces both version-count and byte-size caps, dropping oldest snapshots first (J1464 P1-2).
#[test]
fn history_cap_prunes_oldest_by_version_count_and_bytes() {
    use infraternal_plugin_secrets::kdbx::{
        DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY, DEFAULT_HISTORY_MAX_VERSIONS, HistoryPolicy,
        configure_history_policy, history_policy,
    };

    let mut db = new_kdbx_database();
    assert_eq!(
        history_policy(&db),
        HistoryPolicy {
            max_versions: DEFAULT_HISTORY_MAX_VERSIONS,
            max_bytes_per_entry: DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY,
        }
    );

    // 1. Version-count cap: with max_versions = 3, 5 edits retain only the 3 newest snapshots.
    configure_history_policy(
        &mut db,
        HistoryPolicy {
            max_versions: 3,
            max_bytes_per_entry: 512 * 1024,
        },
    );
    let id = add_login_entry(&mut db, "Cap", "https://cap.example", "u0", "p0").unwrap();
    for i in 1..=5 {
        apply_field_edit(
            &mut db,
            id,
            EditableField::Username,
            &format!("u{i}"),
            "link 1",
            "2026-11-29T10:42:00Z",
            ChangeKind::Link,
        )
        .unwrap();
    }
    apply_save_limits(&mut db);
    let entry = db.entry(id).unwrap();
    assert_eq!(history_len(&entry), 3);
    // Oldest snapshots (u0, u1) were dropped; newest-first history holds u4, u3, u2.
    let hist = entry.history.as_ref().unwrap().get_entries();
    assert_eq!(hist[0].get("UserName"), Some("u4"));
    assert_eq!(hist[2].get("UserName"), Some("u2"));

    // 2. Byte-size cap: repeated edits to a large note cannot grow history past max_bytes_per_entry.
    configure_history_policy(
        &mut db,
        HistoryPolicy {
            max_versions: 100,
            max_bytes_per_entry: 16 * 1024,
        },
    );
    let note_id = add_login_entry(&mut db, "BigNote", "https://note.example", "u", "p").unwrap();
    for i in 0..8 {
        let big_note = format!("v{i}-{}", "x".repeat(6 * 1024));
        apply_field_edit(
            &mut db,
            note_id,
            EditableField::Notes,
            &big_note,
            "link 1",
            "2026-11-29T10:43:00Z",
            ChangeKind::Link,
        )
        .unwrap();
    }
    apply_save_limits(&mut db);
    let note_entry = db.entry(note_id).unwrap();
    // Each 6 KiB note snapshot fits at most 2 inside a 16 KiB byte cap.
    assert!(history_len(&note_entry) <= 2);
}

/// Verifies `FieldChangeMarker.changed_at_utc` requires strict RFC 3339 UTC format (J1464 P2-3).
#[test]
fn change_marker_rejects_invalid_timestamps() {
    let mut db = new_kdbx_database();
    let id = add_login_entry(&mut db, "Ts", "https://ts.example", "u", "p").unwrap();
    for bad in [
        "not-a-date",
        "2026-02-30T12:00:00Z",
        "2025-02-29T12:00:00Z",
        "2026-11-29 10:00:00",
        "2026-11-29T25:00:00Z",
        "2026-11-29T10:00:00+02:00",
    ] {
        assert!(matches!(
            apply_field_edit(
                &mut db,
                id,
                EditableField::Username,
                "u2",
                "link 1",
                bad,
                ChangeKind::Link,
            ),
            Err(KdbxError::InvalidAttribution)
        ));
    }
    // Valid leap-day UTC timestamp succeeds.
    apply_field_edit(
        &mut db,
        id,
        EditableField::Username,
        "u2",
        "link 1",
        "2024-02-29T23:59:59Z",
        ChangeKind::Link,
    )
    .unwrap();
}

/// Verifies `restore_entry_version` updates `last_modification`, enforces `Protected` on
/// restored passwords, and skips pushing a duplicate snapshot on a no-op restore (J1464 P2-4).
#[test]
fn restore_updates_mtime_enforces_protected_and_skips_noop() {
    let mut db = new_kdbx_database();
    let id = add_login_entry(&mut db, "Restore", "https://r.example", "u1", "p1").unwrap();
    apply_field_edit(
        &mut db,
        id,
        EditableField::Password,
        "p2",
        "link 1",
        "2026-11-29T10:42:00Z",
        ChangeKind::Link,
    )
    .unwrap();

    // Simulate an external KDBX history snapshot where Password was stored unprotected,
    // and rewind current entry's last_modification to epoch.
    {
        let mut entry = db.entry_mut(id).unwrap();
        entry.times.last_modification = Some(keepass::db::Times::epoch());
        let mut hist0 = entry.history.as_ref().unwrap().get_entries()[0].clone();
        hist0.fields.insert(
            "Password".to_owned(),
            keepass::db::Value::unprotected("p1-external".to_owned()),
        );
        let mut rebuilt = keepass::db::History::default();
        rebuilt.add_entry(hist0);
        entry.history = Some(rebuilt);
    }

    restore_entry_version(&mut db, id, 0, "member-robin", "2026-11-29T11:00:00Z").unwrap();
    {
        let entry = db.entry(id).unwrap();
        // 1. last_modification was updated from epoch.
        assert_ne!(
            entry.times.last_modification,
            Some(keepass::db::Times::epoch())
        );
        // 2. Restored Password is enforced as Value::Protected.
        let pw_val = entry.fields.get("Password").unwrap();
        assert!(pw_val.is_protected(), "restored password must be Protected");
        assert_eq!(pw_val.get(), "p1-external");
        assert_eq!(history_len(&entry), 2);
    }

    // 3. Restoring a snapshot identical to the current entry is a no-op (no duplicate history).
    {
        let mut entry = db.entry_mut(id).unwrap();
        let dup = entry.clone();
        entry.history.as_mut().unwrap().add_entry(dup);
    }
    let before_noop = history_len(&db.entry(id).unwrap());
    // `History::add_entry` inserts at index 0 (newest first), so the duplicate is at index 0.
    restore_entry_version(&mut db, id, 0, "member-robin", "2026-11-29T11:05:00Z").unwrap();
    assert_eq!(history_len(&db.entry(id).unwrap()), before_noop);
}

/// Verifies `safe_open_limits()` rejects hostile KDBX files: oversized Argon2 memory,
/// outer gzip bombs (> 16 MiB decompressed), deep `<Group>` nesting (> 32), and excessive
/// `<History>` counts (> 500) (J1464 P1-1).
#[test]
fn safe_open_limits_rejects_hostile_kdbx_files() {
    use infraternal_plugin_secrets::kdbx::{MAX_OPEN_GROUP_DEPTH, MAX_OPEN_HISTORY_PER_ENTRY};
    use keepass::config::KdfConfig;

    let vault_key = VaultKey::from_bytes([0x66u8; 32]);

    // 1. Oversized Argon2 memory (> 64 MiB): rejected before key derivation.
    let mut big_kdf_db = new_kdbx_database();
    if let KdfConfig::Argon2 { version, .. } | KdfConfig::Argon2id { version, .. } =
        big_kdf_db.config.kdf_config
    {
        big_kdf_db.config.kdf_config = KdfConfig::Argon2id {
            iterations: 1,
            memory: 65 * 1024 * 1024,
            parallelism: 1,
            version,
        };
    }
    let big_kdf_bytes = save_kdbx_bytes(&big_kdf_db, &vault_key).unwrap();
    assert!(matches!(
        open_kdbx_bytes(&big_kdf_bytes, &vault_key),
        Err(KdbxError::OpenFailed)
    ));

    // 2. Outer gzip bomb: 17 MiB repeated note compresses to ~20 KiB, exceeds 16 MiB open limit.
    let mut bomb_db = new_kdbx_database();
    let bomb_id = add_login_entry(&mut bomb_db, "Bomb", "https://bomb.example", "u", "p").unwrap();
    let big_note = "A".repeat(17 * 1024 * 1024);
    bomb_db
        .entry_mut(bomb_id)
        .unwrap()
        .set_unprotected("Notes", big_note);
    let bomb_bytes = save_kdbx_bytes(&bomb_db, &vault_key).unwrap();
    assert!(
        bomb_bytes.len() < 256 * 1024,
        "gzip bomb should be tiny on disk"
    );
    assert!(matches!(
        open_kdbx_bytes(&bomb_bytes, &vault_key),
        Err(KdbxError::OpenFailed)
    ));

    // 3. Deep <Group> nesting (> MAX_OPEN_GROUP_DEPTH = 32): rejected cleanly without stack overflow.
    let mut deep_db = new_kdbx_database();
    let mut parent_id = deep_db.root().id();
    for i in 0..=(MAX_OPEN_GROUP_DEPTH + 4) {
        let mut parent = deep_db.group_mut(parent_id).unwrap();
        let mut child = parent.add_group();
        child.name = format!("g{i}");
        parent_id = child.id();
    }
    let deep_bytes = save_kdbx_bytes(&deep_db, &vault_key).unwrap();
    assert!(matches!(
        open_kdbx_bytes(&deep_bytes, &vault_key),
        Err(KdbxError::OpenFailed)
    ));

    // 4. Excessive <History> entries on one entry (> MAX_OPEN_HISTORY_PER_ENTRY = 500): rejected.
    let mut hist_db = new_kdbx_database();
    let hid = add_login_entry(&mut hist_db, "HistBomb", "https://h.example", "u0", "p").unwrap();
    {
        let mut entry = hist_db.entry_mut(hid).unwrap();
        let snap = entry.clone();
        let history = entry
            .history
            .get_or_insert_with(keepass::db::History::default);
        for _ in 0..=(MAX_OPEN_HISTORY_PER_ENTRY + 5) {
            history.add_entry(snap.clone());
        }
    }
    let hist_bytes = save_kdbx_bytes(&hist_db, &vault_key).unwrap();
    assert!(matches!(
        open_kdbx_bytes(&hist_bytes, &vault_key),
        Err(KdbxError::OpenFailed)
    ));

    // 5. Compressed XML <Binary Compressed="True"> attachment bomb (4 x 5 MiB = 20 MiB > 16 MiB
    // cumulative limit) from a 1.5 KiB file is rejected by safe_open_limits() with exact error (J1468 Nit 1).
    let bomb_fixture = include_bytes!("fixtures/hostile_attachment_bomb.kdbx");
    let mut cursor = std::io::Cursor::new(bomb_fixture.as_slice());
    let res = keepass::Database::open_with_limits(
        &mut cursor,
        keepass::DatabaseKey::new().with_password("bomb-test-password-2026"),
        infraternal_plugin_secrets::kdbx::safe_open_limits(),
    );
    assert!(
        matches!(
            res,
            Err(keepass::db::DatabaseOpenError::ResourceLimitExceeded(
                keepass::config::ResourceLimitError::AttachmentDecompressedSizeExceeded { .. }
            ))
        ),
        "20 MiB compressed XML attachment bomb must return AttachmentDecompressedSizeExceeded, got {res:?}"
    );
}

/// Verifies untrusted `db.meta` cannot raise or disable `history_policy` ceilings, and that
/// restoring the oldest snapshot when `history_len == max_versions` works cleanly (J1468 P1-1).
#[test]
fn history_policy_clamps_untrusted_meta_and_restore_works_at_cap() {
    use infraternal_plugin_secrets::kdbx::{
        DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY, DEFAULT_HISTORY_MAX_VERSIONS, HistoryPolicy,
        MAX_HISTORY_BYTES_PER_ENTRY_HARD_CAP, MAX_HISTORY_VERSIONS_HARD_CAP,
        configure_history_policy, history_policy,
    };

    let mut db = new_kdbx_database();
    // Hostile -1 ("unlimited" in KDBX) falls back to defaults.
    db.meta.history_max_items = Some(-1);
    db.meta.history_max_size = Some(-1);
    assert_eq!(
        history_policy(&db),
        HistoryPolicy {
            max_versions: DEFAULT_HISTORY_MAX_VERSIONS,
            max_bytes_per_entry: DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY,
        }
    );

    // Hostile huge values clamp to hard ceilings (500 versions, 2 MiB bytes).
    db.meta.history_max_items = Some(10_000);
    db.meta.history_max_size = Some(isize::MAX);
    assert_eq!(
        history_policy(&db),
        HistoryPolicy {
            max_versions: MAX_HISTORY_VERSIONS_HARD_CAP,
            max_bytes_per_entry: MAX_HISTORY_BYTES_PER_ENTRY_HARD_CAP,
        }
    );

    // Restoring the oldest version when history_len == max_versions stays at cap and succeeds.
    configure_history_policy(
        &mut db,
        HistoryPolicy {
            max_versions: 3,
            max_bytes_per_entry: 512 * 1024,
        },
    );
    let id = add_login_entry(&mut db, "AtCap", "https://cap.example", "u0", "p0").unwrap();
    for i in 1..=3 {
        apply_field_edit(
            &mut db,
            id,
            EditableField::Username,
            &format!("u{i}"),
            "link 1",
            "2026-11-30T02:00:00Z",
            ChangeKind::Link,
        )
        .unwrap();
    }
    assert_eq!(history_len(&db.entry(id).unwrap()), 3);
    // Index 2 is the oldest retained version (`u0`).
    restore_entry_version(&mut db, id, 2, "member-robin", "2026-11-30T02:05:00Z").unwrap();
    apply_save_limits(&mut db);
    let entry = db.entry(id).unwrap();
    assert_eq!(
        read_entry_field(&entry, EditableField::Username)
            .as_deref()
            .map(String::as_str),
        Some("u0")
    );
    assert_eq!(history_len(&entry), 3);

    let key = VaultKey::from_bytes([0x88u8; 32]);
    let saved = save_kdbx_bytes(&db, &key).unwrap();
    let reopened = open_kdbx_bytes(&saved, &key).unwrap();
    assert_eq!(history_len(&reopened.entry(id).unwrap()), 3);
}

/// Proves KDBX 4.1 interoperability with an external implementation (`pykeepass 4.2.0`):
/// opens a real `pykeepass`-written KDBX 4.1 fixture with `<History>`, verifies all fields
/// and history snapshots, and optionally exports an infraternal-written KDBX 4.1 file when
/// `SECRETS_INTEROP_OUT` is set so `pykeepass` verifies the reverse direction (J1464 P1-4).
#[test]
fn kdbx41_interop_opens_pykeepass_fixture_with_history() {
    let fixture = include_bytes!("fixtures/pykeepass_4_1_history.kdbx");
    let mut cursor = std::io::Cursor::new(fixture.as_slice());
    let db = keepass::Database::open_with_limits(
        &mut cursor,
        keepass::DatabaseKey::new().with_password("interop-test-password-2026"),
        infraternal_plugin_secrets::kdbx::safe_open_limits(),
    )
    .expect("open pykeepass KDBX 4.1 fixture");

    let root = db.root();
    let entry = root
        .entry_by_name("Example Service")
        .expect("Example Service entry");
    assert_eq!(entry.get_username(), Some("alice-v3@example.com"));
    assert_eq!(entry.get_password(), Some("current-secret-3"));
    assert_eq!(entry.get_url(), Some("https://example.com"));
    let history = entry
        .history
        .as_ref()
        .expect("pykeepass history")
        .get_entries();
    assert_eq!(history.len(), 2);
    let hist_users: Vec<Option<&str>> = history.iter().map(|e| e.get_username()).collect();
    assert!(hist_users.contains(&Some("alice@example.com")));
    assert!(hist_users.contains(&Some("alice-v2@example.com")));

    // Reverse direction: build a KDBX 4.1 database with <History> + infraternal.change.*
    // custom data, save it with a known password, and optionally write to SECRETS_INTEROP_OUT
    // for external reader verification (pykeepass 4.2.0 in the test VM).
    let mut out_db = new_kdbx_database();
    let eid = add_login_entry(
        &mut out_db,
        "Infraternal Entry",
        "https://app.example",
        "bob-v1",
        "pw-v1",
    )
    .unwrap();
    apply_field_edit(
        &mut out_db,
        eid,
        EditableField::Username,
        "bob-v2",
        "link 1",
        "2026-11-30T01:00:00Z",
        ChangeKind::Link,
    )
    .unwrap();
    let mut out_bytes = Vec::new();
    out_db
        .save(
            &mut out_bytes,
            keepass::DatabaseKey::new().with_password("infraternal-interop-2026"),
        )
        .expect("save KDBX 4.1 for interop");
    if let Ok(path) = std::env::var("SECRETS_INTEROP_OUT") {
        std::fs::write(&path, &out_bytes).expect("write SECRETS_INTEROP_OUT");
    }
}

/// A vault file cannot switch version history off: zero in `db.meta` means the default,
/// so the next edit still keeps the version it replaced.
#[test]
fn untrusted_meta_cannot_turn_history_off() {
    use infraternal_plugin_secrets::kdbx::{
        HistoryPolicy, configure_history_policy, history_policy,
    };

    for (items, size) in [
        (Some(0), Some(512 * 1024)),
        (Some(100), Some(0)),
        (Some(0), Some(0)),
    ] {
        let mut db = new_kdbx_database();
        let id = add_login_entry(&mut db, "Keep", "https://keep.example", "before", "p0").unwrap();
        db.meta.history_max_items = items;
        db.meta.history_max_size = size;
        assert_eq!(history_policy(&db), HistoryPolicy::default());
        apply_field_edit(
            &mut db,
            id,
            EditableField::Username,
            "after",
            "link 1",
            "2026-11-30T02:00:00Z",
            ChangeKind::Link,
        )
        .unwrap();
        assert_eq!(history_len(&db.entry(id).unwrap()), 1, "{items:?} {size:?}");
    }

    // A setting of zero is stored as the default too, so writing and reading agree.
    let mut db = new_kdbx_database();
    configure_history_policy(
        &mut db,
        HistoryPolicy {
            max_versions: 0,
            max_bytes_per_entry: 0,
        },
    );
    assert_eq!(db.meta.history_max_items, Some(100));
    assert_eq!(db.meta.history_max_size, Some(512 * 1024));
}

/// One storage node, vault and writer for tests that save whole vaults.
struct SaveFixture {
    _dir: TempDir,
    authority: TransferAuthority,
    store: SecretsNodeStore,
    vault_id: VaultId,
    vault_key: VaultKey,
}

impl SaveFixture {
    /// Creates an enabled node with an unused vault.
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let authority = TransferAuthority::from_bytes([0x62u8; 32]);
        let store = SecretsNodeStore::new(
            "node-secrets-1",
            dir.path().join("vaults"),
            authority.clone(),
        );
        store.set_role_enabled(true);
        Self {
            _dir: dir,
            authority,
            store,
            vault_id: VaultId::generate().expect("os random"),
            vault_key: VaultKey::generate().expect("os random"),
        }
    }

    /// Saves `db` as the generation after `expected`.
    fn commit(&self, db: &mut keepass::Database, expected: u64) -> Result<WriteReceipt, KdbxError> {
        let request_id = format!("req-save-{expected}");
        let grant = self
            .authority
            .issue(
                "node-secrets-1",
                &self.vault_id,
                TransferAction::Write,
                Some(expected),
                "member-robin",
                &request_id,
                EXPIRES,
            )
            .unwrap();
        commit_kdbx_update(
            &self.store,
            &grant,
            &self.vault_id,
            expected,
            &self.vault_key,
            db,
            &request_id,
            NOW,
        )
    }

    /// Reads the node's copy at `generation` and opens it as a reader would.
    fn stored(&self, generation: u64) -> keepass::Database {
        let grant = self
            .authority
            .issue(
                "node-secrets-1",
                &self.vault_id,
                TransferAction::Read,
                None,
                "member-robin",
                "req-save-read",
                EXPIRES,
            )
            .unwrap();
        let envelope = self.store.get(&grant, &self.vault_id, NOW).unwrap();
        let bytes =
            verify_and_open_vault_envelope(&envelope, &self.vault_id, generation, &self.vault_key)
                .unwrap();
        assert_eq!(envelope.generation, generation);
        open_kdbx_bytes(&bytes, &self.vault_key).expect("the stored vault opens")
    }
}

/// A save whose result no reader could open is refused, and the node keeps the last good copy.
#[test]
fn save_that_cannot_be_opened_again_is_refused() {
    let fixture = SaveFixture::new();
    let mut db = new_kdbx_database();
    let good = add_login_entry(&mut db, "Good", "https://good.example", "u", "p").unwrap();
    for note in ["first", "second", "third"] {
        edit_notes(&mut db, good, note);
    }
    fixture.commit(&mut db, 0).unwrap();

    // 300 current notes of 60 KiB are about 18 MiB, over the 16 MiB reader limit.
    for index in 0..300 {
        let id =
            add_login_entry(&mut db, &format!("n{index}"), "https://n.example", "u", "p").unwrap();
        db.entry_mut(id)
            .unwrap()
            .set_unprotected("Notes", "x".repeat(60 * 1024));
    }
    let refused = fixture.commit(&mut db, 1).expect_err("must refuse");
    assert!(
        refused.to_string().contains("could not be opened again"),
        "unclear refusal: {refused}"
    );
    assert_eq!(fixture.stored(1).num_entries(), 1);
    assert_eq!(
        history_len(&db.entry(good).unwrap()),
        3,
        "a refused save costs no history"
    );
}

/// Replaces the notes of `id` as a link edit would.
fn edit_notes(db: &mut keepass::Database, id: keepass::db::EntryId, note: &str) {
    apply_field_edit(
        db,
        id,
        EditableField::Notes,
        note,
        "link 1",
        "2026-11-30T02:00:00Z",
        ChangeKind::Link,
    )
    .unwrap();
}

/// Returns the notes held by history version `index` of `id`.
fn old_notes(db: &keepass::Database, id: keepass::db::EntryId, index: usize) -> String {
    let entry = db.entry(id).unwrap();
    let version = &entry.history.as_ref().unwrap().get_entries()[index];
    version.get("Notes").unwrap_or_default().to_owned()
}

/// One undo always exists: the version just replaced is kept even when it alone
/// is larger than the per-item byte limit.
#[test]
fn newest_old_version_survives_a_byte_limit_smaller_than_it() {
    use infraternal_plugin_secrets::kdbx::{HistoryPolicy, configure_history_policy};

    let mut db = new_kdbx_database();
    configure_history_policy(
        &mut db,
        HistoryPolicy {
            max_versions: 100,
            max_bytes_per_entry: 16 * 1024,
        },
    );
    let id = add_login_entry(&mut db, "Large", "https://large.example", "u", "p").unwrap();
    let large = "L".repeat(64 * 1024);
    edit_notes(&mut db, id, &large);
    edit_notes(&mut db, id, "short");
    apply_save_limits(&mut db);
    assert_eq!(history_len(&db.entry(id).unwrap()), 1);
    assert_eq!(old_notes(&db, id, 0), large);
    restore_entry_version(&mut db, id, 0, "member-robin", "2026-11-30T02:05:00Z").unwrap();
    assert_eq!(db.entry(id).unwrap().get("Notes"), Some(large.as_str()));

    // A one-byte limit from a vault file still leaves the previous version.
    configure_history_policy(
        &mut db,
        HistoryPolicy {
            max_versions: 100,
            max_bytes_per_entry: 1,
        },
    );
    edit_notes(&mut db, id, "third");
    edit_notes(&mut db, id, "fourth");
    apply_save_limits(&mut db);
    assert_eq!(history_len(&db.entry(id).unwrap()), 1);
    assert_eq!(old_notes(&db, id, 0), "third");
}

/// The oldest version is dropped first even when a file lists versions oldest
/// first, and every edit records when the new current version was written.
#[test]
fn item_history_drops_the_oldest_time_first_and_stamps_edits() {
    use infraternal_plugin_secrets::kdbx::{HistoryPolicy, configure_history_policy};
    use keepass::db::{History, Times};

    let mut db = new_kdbx_database();
    configure_history_policy(
        &mut db,
        HistoryPolicy {
            max_versions: 2,
            max_bytes_per_entry: 512 * 1024,
        },
    );
    let id = add_login_entry(&mut db, "Order", "https://order.example", "u", "p").unwrap();
    {
        let mut entry = db.entry_mut(id).unwrap();
        let mut older = entry.clone();
        older.set_unprotected("Notes", "oldest");
        older.times.last_modification = Some(Times::epoch());
        let mut newer = entry.clone();
        newer.set_unprotected("Notes", "newer");
        // `add_entry` inserts at the front, so this lists the oldest version first.
        let mut history = History::default();
        history.add_entry(newer);
        history.add_entry(older);
        entry.history = Some(history);
        entry.set_unprotected("Notes", "current");
        entry.times.last_modification = Some(Times::epoch());
    }
    edit_notes(&mut db, id, "next");
    apply_save_limits(&mut db);
    assert_eq!(history_len(&db.entry(id).unwrap()), 2);
    assert_eq!(old_notes(&db, id, 0), "current");
    assert_eq!(old_notes(&db, id, 1), "newer");
    assert_ne!(
        db.entry(id).unwrap().times.last_modification,
        Some(Times::epoch()),
        "an edit stamps the current version"
    );
}

/// Hands out the modification times of test edits: one second apart and strictly
/// increasing, starting from a fixed instant.
///
/// The vault history budget drops old versions oldest first across items, and
/// real edit times have one-second resolution. With wall-clock times, the edits
/// that happen to share a second tie, so how many small first versions go before
/// the large ones (and so the kept count) depended on machine load. An explicit
/// clock makes the order, and every count derived from it, exact.
struct EditClock {
    /// Seconds after the Unix epoch of the last time handed out.
    seconds: u64,
}

impl EditClock {
    /// Starts a clock at 2026-01-01T00:00:00Z, far from the epoch that stale
    /// versions carry.
    fn new() -> Self {
        Self {
            seconds: 1_767_225_600,
        }
    }

    /// Sets `times` to the next time, one second after the previous one.
    fn stamp(&mut self, times: &mut keepass::db::Times) {
        self.seconds += 1;
        times.last_modification =
            Some(keepass::db::Times::epoch() + std::time::Duration::from_secs(self.seconds));
    }
}

/// Adds `count` items and edits each one's note `edits` times with `note`.
///
/// Every old version carries a time from `clock`, in edit order. With `stale`
/// set, these items' old versions carry the epoch time instead.
fn add_edited_items(
    db: &mut keepass::Database,
    clock: &mut EditClock,
    count: usize,
    edits: usize,
    note: &str,
    stale: bool,
) -> Vec<keepass::db::EntryId> {
    (0..count)
        .map(|index| {
            let id =
                add_login_entry(db, &format!("i{index}"), "https://i.example", "u", "p").unwrap();
            for round in 0..edits {
                // The edit snapshots the current version into history with this time.
                {
                    let mut entry = db.entry_mut(id).unwrap();
                    if stale {
                        entry.times.last_modification = Some(keepass::db::Times::epoch());
                    } else {
                        clock.stamp(&mut entry.times);
                    }
                }
                edit_notes(db, id, &format!("{round}-{note}"));
            }
            id
        })
        .collect()
}

/// 40 items with 9 edits of a 60 KiB note, which could not be reopened before,
/// now save within the vault history budget and keep an undo for every item.
#[test]
fn vault_history_budget_keeps_a_large_vault_openable() {
    let fixture = SaveFixture::new();
    let mut db = new_kdbx_database();
    let mut clock = EditClock::new();
    let note = "x".repeat(60 * 1024);
    let ids = add_edited_items(&mut db, &mut clock, 40, 9, &note, false);
    fixture.commit(&mut db, 0).unwrap();

    let stored = fixture.stored(1);
    let mut versions = 0;
    for &id in &ids {
        let kept = history_len(&stored.entry(id).unwrap());
        assert!(kept >= 1, "every item keeps an undo");
        assert!(old_notes(&stored, id, 0).starts_with("7-"));
        versions += kept;
    }
    // The 40 newest old versions count with the current items (J1478 finding 1),
    // so the 8 MiB hold 133 older 60 KiB versions besides them. The clock makes
    // the oldest-first order item by item, so the first items lose all their
    // older versions, including their small first version, and the last 19
    // items keep that small version: 40 + 133 + 19.
    assert_eq!(versions, 192, "kept {versions} versions");

    // A further ordinary edit saves too.
    edit_notes(&mut db, ids[0], &format!("again-{note}"));
    fixture.commit(&mut db, 1).unwrap();
    assert!(history_len(&fixture.stored(2).entry(ids[0]).unwrap()) >= 1);
}

/// Across items, the budget drops the versions with the oldest time first and
/// never an item's newest old version.
#[test]
fn vault_history_budget_drops_the_oldest_versions_across_items_first() {
    let fixture = SaveFixture::new();
    let mut db = new_kdbx_database();
    let mut clock = EditClock::new();
    let note = "x".repeat(60 * 1024);
    // Stale items come last, so insertion order cannot pass for age.
    let fresh = add_edited_items(&mut db, &mut clock, 20, 9, &note, false);
    let stale = add_edited_items(&mut db, &mut clock, 10, 9, &note, true);
    fixture.commit(&mut db, 0).unwrap();

    let stored = fixture.stored(1);
    for &id in &stale {
        assert_eq!(history_len(&stored.entry(id).unwrap()), 1);
    }
    let fresh_versions: usize = fresh
        .iter()
        .map(|&id| history_len(&stored.entry(id).unwrap()))
        .sum();
    assert!(fresh_versions > 80, "kept {fresh_versions} fresh versions");
}

/// The budget counts XML escaping, so notes that grow on disk do not slip past it.
#[test]
fn vault_history_budget_counts_xml_escaping() {
    let fixture = SaveFixture::new();
    let mut db = new_kdbx_database();
    let mut clock = EditClock::new();
    // Each '&' is five bytes in the saved XML.
    let ids = add_edited_items(&mut db, &mut clock, 12, 9, &"&".repeat(60 * 1024), false);
    fixture.commit(&mut db, 0).unwrap();
    let stored = fixture.stored(1);
    for &id in &ids {
        assert!(history_len(&stored.entry(id).unwrap()) >= 1);
    }
}

/// At 100 items with 100 small versions each, the budget keeps thousands of
/// versions: the XML estimate must not trim far more than the limit needs.
#[test]
fn vault_history_budget_keeps_thousands_of_small_versions() {
    let fixture = SaveFixture::new();
    let mut db = new_kdbx_database();
    let mut clock = EditClock::new();
    let ids = add_edited_items(&mut db, &mut clock, 100, 100, "note", false);
    fixture.commit(&mut db, 0).unwrap();
    let stored = fixture.stored(1);
    let kept: usize = ids
        .iter()
        .map(|&id| history_len(&stored.entry(id).unwrap()))
        .sum();
    assert!((5_000..=8_000).contains(&kept), "kept {kept} versions");
    assert_eq!(
        kept,
        ids.iter()
            .map(|&id| history_len(&db.entry(id).unwrap()))
            .sum::<usize>(),
        "a saved database matches the stored copy"
    );
}
