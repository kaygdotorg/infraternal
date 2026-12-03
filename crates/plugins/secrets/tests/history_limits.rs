//! What a save may and may not delete: the J1478 review cases for the per-item
//! and whole-vault history limits (#609).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_secrets::{
    auth::{TransferAction, TransferAuthority},
    envelope::{VaultId, VaultKey, verify_and_open_vault_envelope},
    kdbx::{
        ChangeKind, EditableField, HistoryPolicy, KdbxError, add_login_entry, apply_field_edit,
        commit_kdbx_update, configure_history_policy, history_len, new_kdbx_database,
        open_kdbx_bytes, seal_kdbx_update,
    },
    store::{SecretsNodeStore, WriteReceipt},
    test_support::open_kdbx_bytes_as_written,
};
use keepass::{
    Database,
    db::{EntryId, History, Times, Value},
};
use tempfile::TempDir;

/// Fixed current timestamp in Unix seconds.
const NOW: i64 = 1_800_000_000;

/// One storage node and vault that a test saves into.
struct Node {
    _dir: TempDir,
    authority: TransferAuthority,
    store: SecretsNodeStore,
    vault_id: VaultId,
    vault_key: VaultKey,
}

impl Node {
    /// Creates an enabled node with an unused vault.
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let authority = TransferAuthority::from_bytes([0x78u8; 32]);
        let store = SecretsNodeStore::new("node-limits", dir.path().join("v"), authority.clone());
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
    fn save(&self, db: &mut Database, expected: u64) -> Result<WriteReceipt, KdbxError> {
        let request_id = format!("req-{expected}");
        let grant = self
            .authority
            .issue(
                "node-limits",
                &self.vault_id,
                TransferAction::Write,
                Some(expected),
                "member",
                &request_id,
                NOW + 300,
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

    /// Reads and opens the node's copy at `generation`.
    fn stored(&self, generation: u64) -> Database {
        open_kdbx_bytes(&self.stored_bytes(generation), &self.vault_key)
            .expect("the stored vault opens")
    }

    /// Reads the node's copy at `generation` and returns the vault file in it.
    fn stored_bytes(&self, generation: u64) -> impl std::ops::Deref<Target = Vec<u8>> {
        let grant = self
            .authority
            .issue(
                "node-limits",
                &self.vault_id,
                TransferAction::Read,
                None,
                "member",
                "req-read",
                NOW + 300,
            )
            .unwrap();
        let envelope = self.store.get(&grant, &self.vault_id, NOW).unwrap();
        verify_and_open_vault_envelope(&envelope, &self.vault_id, generation, &self.vault_key)
            .unwrap()
    }
}

/// Applies one link edit.
fn edit(db: &mut Database, id: EntryId, field: EditableField, value: &str) {
    apply_field_edit(
        db,
        id,
        field,
        value,
        "link 1",
        "2026-11-30T02:00:00Z",
        ChangeKind::Link,
    )
    .unwrap();
}

/// Adds a login whose password is `original`.
fn login(db: &mut Database, title: &str) -> EntryId {
    add_login_entry(db, title, "https://x.example", "u", "original").unwrap()
}

/// Other people's items: 20 logins with 10 old versions each, one login whose
/// password a link changed twice, and one untouched item for the test to edit.
struct Bystanders {
    items: Vec<EntryId>,
    changed_twice: EntryId,
    spare: EntryId,
}

/// Fills `db` with [`Bystanders`].
fn bystanders(db: &mut Database) -> Bystanders {
    let items = (0..20)
        .map(|index| {
            let id = login(db, &format!("v{index}"));
            for round in 0..10 {
                edit(db, id, EditableField::Password, &format!("pw{round}"));
            }
            id
        })
        .collect();
    let changed_twice = login(db, "target");
    edit(db, changed_twice, EditableField::Password, "second");
    edit(db, changed_twice, EditableField::Password, "third");
    Bystanders {
        items,
        changed_twice,
        spare: login(db, "linked"),
    }
}

impl Bystanders {
    /// Asserts that `db` still holds every one of their old versions.
    fn assert_history_intact(&self, db: &Database) {
        let versions: usize = self
            .items
            .iter()
            .map(|&id| history_len(&db.entry(id).unwrap()))
            .sum();
        assert_eq!(versions, 200, "other items lost old versions");
        let entry = db.entry(self.changed_twice).unwrap();
        assert!(
            entry
                .history
                .as_ref()
                .unwrap()
                .get_entries()
                .iter()
                .any(|version| version.get("Password") == Some("original")),
            "another item's original password is gone"
        );
    }
}

/// Two edits of one item with a 9 MiB value cost other items no history.
#[test]
fn nine_mib_value_over_two_edits_costs_other_items_no_history() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let others = bystanders(&mut db);
    node.save(&mut db, 0).unwrap();
    // A size limit may refuse the large edit; others must keep their history either way.
    for value in ["x".repeat(9 * 1024 * 1024), "short".to_owned()] {
        let _ = apply_field_edit(
            &mut db,
            others.spare,
            EditableField::Notes,
            &value,
            "link 1",
            "2026-11-30T02:00:00Z",
            ChangeKind::Link,
        );
    }
    node.save(&mut db, 1).unwrap();
    others.assert_history_intact(&node.stored(2));
}

/// One 14.7 MB value costs other items no history, with or without a value limit.
#[test]
fn one_14_mb_value_costs_other_items_no_history() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let others = bystanders(&mut db);
    node.save(&mut db, 0).unwrap();
    // The edit may be refused; either way the next save must not cost others.
    let _ = apply_field_edit(
        &mut db,
        others.spare,
        EditableField::Notes,
        &"x".repeat(14_700_000),
        "link 1",
        "2026-11-30T02:00:00Z",
        ChangeKind::Link,
    );
    node.save(&mut db, 1).unwrap();
    others.assert_history_intact(&node.stored(2));
}

/// Shortening 150 notes of 60 KiB, an ordinary cleanup, costs other items no history.
#[test]
fn shortening_many_large_notes_costs_other_items_no_history() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let others = bystanders(&mut db);
    node.save(&mut db, 0).unwrap();
    // The newest old versions of these alone are about 9 MiB.
    for index in 0..150 {
        let id = login(&mut db, &format!("big{index}"));
        db.entry_mut(id)
            .unwrap()
            .set_unprotected("Notes", "y".repeat(60 * 1024));
        edit(&mut db, id, EditableField::Notes, "tidied");
    }
    node.save(&mut db, 1).unwrap();
    others.assert_history_intact(&node.stored(2));
}

/// Adds 40 items with 9 edits of a 60 KiB note: far more history than the vault limit.
fn add_heavy_history(db: &mut Database) {
    for index in 0..40 {
        let id = login(db, &format!("h{index}"));
        for round in 0..9 {
            edit(
                db,
                id,
                EditableField::Notes,
                &format!("{round}{}", "z".repeat(60 * 1024)),
            );
        }
    }
}

/// A file that lists versions oldest first keeps its newest old version under the vault limit.
#[test]
fn vault_limit_keeps_the_latest_version_of_an_oldest_first_history() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let imported = login(&mut db, "imported");
    {
        let mut entry = db.entry_mut(imported).unwrap();
        let mut old = entry.clone();
        old.set_unprotected("Notes", "from-1970");
        old.times.last_modification = Some(Times::epoch());
        let mut newer = entry.clone();
        newer.set_unprotected("Notes", "from-2025");
        newer.times.last_modification = Some(Times::epoch().replace_year(2025).unwrap());
        let mut history = History::default();
        // `add_entry` inserts at the front, so this lists the oldest first.
        history.add_entry(newer);
        history.add_entry(old);
        entry.history = Some(history);
    }
    add_heavy_history(&mut db);
    node.save(&mut db, 0).unwrap();
    let stored = node.stored(1);
    let entry = stored.entry(imported).unwrap();
    assert!(
        entry
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .any(|version| version.get("Notes") == Some("from-2025")),
        "the newest old version was dropped"
    );
}

/// Content outside the item fields counts toward the vault limit, so the trim
/// goes far enough and the save is accepted.
#[test]
fn vault_limit_counts_icons_group_notes_autotype_and_attachment_names() {
    for extra in ["icons", "group-notes", "autotype", "attachment-names"] {
        let node = Node::new();
        let mut db = new_kdbx_database();
        add_heavy_history(&mut db);
        for index in 0..60 {
            let id = login(&mut db, &format!("c{index}"));
            db.entry_mut(id)
                .unwrap()
                .set_unprotected("Notes", "c".repeat(60 * 1024));
        }
        match extra {
            "icons" => {
                for index in 0..60u8 {
                    let id = login(&mut db, &format!("icon{index}"));
                    let _ = db
                        .entry_mut(id)
                        .unwrap()
                        .set_icon_custom_new(vec![index; 50 * 1024]);
                }
            }
            "group-notes" => db.root_mut().notes = Some("g".repeat(4 * 1024 * 1024)),
            "autotype" => {
                let id = login(&mut db, "typed");
                db.entry_mut(id).unwrap().autotype = Some(keepass::db::AutoType {
                    default_sequence: Some("a".repeat(4 * 1024 * 1024)),
                    ..Default::default()
                });
            }
            _ => {
                let id = login(&mut db, "named");
                let mut entry = db.entry_mut(id).unwrap();
                for index in 0..64 {
                    let name = format!("{index}-{}", "n".repeat(64 * 1024));
                    let _ = entry.add_attachment(name, Value::unprotected(vec![1]));
                }
            }
        }
        node.save(&mut db, 0)
            .unwrap_or_else(|error| panic!("{extra}: {error}"));
    }
}

/// Limits a vault to one old version per item.
fn keep_one_version(db: &mut Database) {
    configure_history_policy(
        db,
        HistoryPolicy {
            max_versions: 1,
            max_bytes_per_entry: 512 * 1024,
        },
    );
}

/// An attachment used only by dropped versions leaves the vault with them,
/// whether the per-item limit or the vault limit dropped them.
#[test]
fn attachments_of_dropped_versions_leave_the_vault() {
    for limit in ["per-item", "vault"] {
        let node = Node::new();
        let mut db = new_kdbx_database();
        if limit == "per-item" {
            keep_one_version(&mut db);
        }
        // An old version of `id` is the only user of the file: it is taken from
        // a donor item, which then lets the file go.
        let donor = login(&mut db, "donor");
        let _ = db
            .entry_mut(donor)
            .unwrap()
            .add_attachment("old.bin", Value::unprotected(vec![7; 1024]));
        let mut with_file = (*db.entry(donor).unwrap()).clone();
        with_file.times.last_modification = Some(Times::epoch());
        let id = login(&mut db, "attached");
        {
            let mut entry = db.entry_mut(id).unwrap();
            let mut history = History::default();
            history.add_entry(with_file);
            entry.history = Some(history);
            entry.times.last_modification = Some(Times::epoch());
        }
        db.remove_unused_attachments();
        db.entry_mut(donor)
            .unwrap()
            .remove_attachment_by_name("old.bin");
        assert_eq!(db.num_attachments(), 1);
        edit(&mut db, id, EditableField::Notes, "without file");
        if limit == "vault" {
            add_heavy_history(&mut db);
        }
        node.save(&mut db, 0).unwrap();
        assert_eq!(history_len(&db.entry(id).unwrap()), 1, "{limit}");
        assert_eq!(db.num_attachments(), 0, "{limit}: caller's copy");
        assert_eq!(node.stored(1).num_attachments(), 0, "{limit}: stored copy");
    }
}

/// A refused save leaves every old version in memory, including those the
/// per-item limit would drop.
#[test]
fn refused_save_keeps_history_the_item_limit_would_drop() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    keep_one_version(&mut db);
    let id = login(&mut db, "kept");
    node.save(&mut db, 0).unwrap();
    edit(&mut db, id, EditableField::Notes, "one");
    edit(&mut db, id, EditableField::Notes, "two");
    for index in 0..300 {
        let big = login(&mut db, &format!("big{index}"));
        db.entry_mut(big)
            .unwrap()
            .set_unprotected("Notes", "x".repeat(60 * 1024));
    }
    assert!(matches!(
        node.save(&mut db, 1),
        Err(KdbxError::SaveWouldNotOpen)
    ));
    assert_eq!(history_len(&db.entry(id).unwrap()), 2);
}

/// A writer for a remote node seals through the same checks: an unopenable vault
/// is refused, and a sealed file changes nothing until it is adopted.
#[test]
fn sealing_for_a_remote_node_applies_the_same_checks() {
    let key = VaultKey::generate().expect("os random");
    let vault_id = VaultId::generate().expect("os random");
    let mut db = new_kdbx_database();
    keep_one_version(&mut db);
    let id = login(&mut db, "kept");
    edit(&mut db, id, EditableField::Notes, "one");
    edit(&mut db, id, EditableField::Notes, "two");

    drop(seal_kdbx_update(&mut db, &vault_id, 0, &key, "req-remote").unwrap());
    assert_eq!(history_len(&db.entry(id).unwrap()), 2);

    let sealed = seal_kdbx_update(&mut db, &vault_id, 0, &key, "req-remote").unwrap();
    let bytes = verify_and_open_vault_envelope(&sealed.envelope, &vault_id, 1, &key).unwrap();
    assert_eq!(
        history_len(&open_kdbx_bytes(&bytes, &key).unwrap().entry(id).unwrap()),
        1
    );
    sealed.adopt();
    assert_eq!(history_len(&db.entry(id).unwrap()), 1);

    let big = login(&mut db, "big");
    db.entry_mut(big)
        .unwrap()
        .set_unprotected("Notes", "x".repeat(17 * 1024 * 1024));
    assert!(matches!(
        seal_kdbx_update(&mut db, &vault_id, 1, &key, "req-remote-2"),
        Err(KdbxError::SaveWouldNotOpen)
    ));
}

/// A large value that was shortened again costs other items nothing, in that save
/// or any later one.
#[test]
fn a_shortened_large_value_has_no_lasting_cost() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let others = bystanders(&mut db);
    node.save(&mut db, 0).unwrap();
    let large = "x".repeat(14_700_000);
    let _ = apply_field_edit(
        &mut db,
        others.spare,
        EditableField::Notes,
        &large,
        "link 1",
        "2026-11-30T02:00:00Z",
        ChangeKind::Link,
    );
    node.save(&mut db, 1).unwrap();
    others.assert_history_intact(&node.stored(2));
    edit(&mut db, others.spare, EditableField::Notes, "short");
    node.save(&mut db, 2).unwrap();
    others.assert_history_intact(&node.stored(3));
    // A second edit makes the large version droppable: it goes, not the others.
    edit(&mut db, others.spare, EditableField::Notes, "short again");
    node.save(&mut db, 3).unwrap();
    others.assert_history_intact(&node.stored(4));
}

/// A sealed update says which items lose old versions, before anything changes.
#[test]
fn a_sealed_update_reports_the_versions_it_drops() {
    let key = VaultKey::generate().expect("os random");
    let mut db = new_kdbx_database();
    let many = login(&mut db, "many");
    for round in 0..300 {
        edit(&mut db, many, EditableField::Password, &format!("p{round}"));
    }
    let large = login(&mut db, "large");
    for round in 0..30 {
        let note = format!("{round}{}", "n".repeat(100 * 1024));
        edit(&mut db, large, EditableField::Notes, &note);
    }
    let few = login(&mut db, "few");
    edit(&mut db, few, EditableField::Notes, "once");

    let sealed = seal_kdbx_update(
        &mut db,
        &VaultId::generate().expect("os random"),
        0,
        &key,
        "req-count",
    )
    .unwrap();
    let dropped = sealed.dropped_versions().to_vec();
    drop(sealed);
    assert_eq!(
        history_len(&db.entry(many).unwrap()),
        300,
        "nothing changed"
    );
    assert_eq!(dropped.len(), 2, "{dropped:?}");
    assert!(dropped.contains(&(many, 200)), "{dropped:?}");
    assert!(dropped.contains(&(large, 25)), "{dropped:?}");

    let sealed = seal_kdbx_update(
        &mut db,
        &VaultId::generate().expect("os random"),
        0,
        &key,
        "req-count",
    )
    .unwrap();
    sealed.adopt();
    assert_eq!(history_len(&db.entry(many).unwrap()), 100);
    assert_eq!(history_len(&db.entry(large).unwrap()), 5);
    let again = seal_kdbx_update(
        &mut db,
        &VaultId::generate().expect("os random"),
        0,
        &key,
        "req-count",
    )
    .unwrap();
    assert_eq!(again.dropped_versions(), &[]);
}

/// Removing a file after an edit saves, and the old version keeps its own file.
#[test]
fn a_removed_file_stays_with_the_old_version_through_a_save() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let id = login(&mut db, "attached");
    let _ = db
        .entry_mut(id)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"AAAA".to_vec()));
    edit(&mut db, id, EditableField::Notes, "snap");
    db.entry_mut(id).unwrap().remove_attachment_by_name("a.bin");
    let other = login(&mut db, "other");
    let _ = db
        .entry_mut(other)
        .unwrap()
        .add_attachment("b.bin", Value::unprotected(b"BBBB-OTHER-ITEM".to_vec()));
    node.save(&mut db, 0).unwrap();
    let stored = node.stored(1);
    let entry = stored.entry(id).unwrap();
    let old = entry.historical(0).unwrap();
    assert_eq!(old.attachment_by_name("a.bin").unwrap().data.get(), b"AAAA");
}

/// Notes of only spaces or line breaks are saved as they are.
#[test]
fn blank_notes_survive_a_save() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let id = login(&mut db, "blank");
    edit(&mut db, id, EditableField::Notes, "  \n ");
    node.save(&mut db, 0).unwrap();
    assert_eq!(
        node.stored(1).entry(id).unwrap().get("Notes"),
        Some("  \n ")
    );
}

/// Sealing after a file was removed from an edited item neither panics nor fails.
#[test]
fn a_save_after_removing_a_file_succeeds() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let id = login(&mut db, "attached");
    let _ = db
        .entry_mut(id)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"AAAA".to_vec()));
    edit(&mut db, id, EditableField::Notes, "snap");
    db.entry_mut(id).unwrap().remove_attachment_by_name("a.bin");
    node.save(&mut db, 0).unwrap();
    assert_eq!(node.stored(1).num_attachments(), 1);
}

/// A save the node refuses as stale drops nothing, even when the vault needs trimming.
#[test]
fn a_stale_save_keeps_all_history() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    node.save(&mut db, 0).unwrap();
    keep_one_version(&mut db);
    let id = login(&mut db, "trimmed");
    edit(&mut db, id, EditableField::Notes, "one");
    edit(&mut db, id, EditableField::Notes, "two");
    assert!(node.save(&mut db, 0).is_err(), "generation 0 is stale");
    assert_eq!(history_len(&db.entry(id).unwrap()), 2);
}

/// The version at position 0 stays even when another version is later and the
/// item is over its limit.
#[test]
fn position_zero_stays_when_it_is_not_the_latest() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    keep_one_version(&mut db);
    let id = login(&mut db, "skewed");
    {
        let mut entry = db.entry_mut(id).unwrap();
        let mut first = entry.clone();
        first.set_unprotected("Notes", "position-0");
        first.times.last_modification = Some(Times::epoch());
        let mut second = entry.clone();
        second.set_unprotected("Notes", "later");
        second.times.last_modification = Some(Times::epoch().replace_year(2025).unwrap());
        let mut history = History::default();
        history.add_entry(second);
        history.add_entry(first);
        entry.history = Some(history);
    }
    node.save(&mut db, 0).unwrap();
    let stored = node.stored(1);
    let entry = stored.entry(id).unwrap();
    let kept: Vec<_> = entry
        .history
        .as_ref()
        .unwrap()
        .get_entries()
        .iter()
        .map(|version| version.get("Notes").unwrap_or_default())
        .collect();
    assert_eq!(kept, ["position-0", "later"]);
}

/// While the owner keeps the full-vault choice off, a vault whose current items
/// and protected versions do not fit is refused, and nothing is dropped.
#[test]
fn a_full_vault_is_refused() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    node.save(&mut db, 0).unwrap();
    // Versions saved earlier (no edit since): the choice, if on, would drop them.
    let ids: Vec<_> = (0..150)
        .map(|index| {
            let id = login(&mut db, &format!("full{index}"));
            let mut entry = db.entry_mut(id).unwrap();
            let mut version = entry.clone();
            version.set_unprotected("Notes", "n".repeat(60 * 1024));
            let mut history = History::default();
            history.add_entry(version);
            entry.history = Some(history);
            entry.set_unprotected("Notes", "m".repeat(60 * 1024));
            id
        })
        .collect();
    assert!(matches!(
        node.save(&mut db, 1),
        Err(KdbxError::SaveWouldNotOpen)
    ));
    assert!(
        ids.iter()
            .all(|&id| history_len(&db.entry(id).unwrap()) == 1)
    );
}

/// The unsaved-edit mark reaches neither the sealed file nor any old version in it.
#[test]
fn a_sealed_vault_carries_no_unsaved_edit_mark() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    let id = login(&mut db, "edited");
    edit(&mut db, id, EditableField::Notes, "one");
    edit(&mut db, id, EditableField::Notes, "two");
    node.save(&mut db, 0).unwrap();
    // Read as written: the product's open removes marks itself.
    let stored = open_kdbx_bytes_as_written(&node.stored_bytes(1), &node.vault_key).unwrap();
    for (label, vault) in [("stored", stored), ("caller", db)] {
        let entry = vault.entry(id).unwrap();
        let versions = entry.history.as_ref().unwrap().get_entries();
        for version in std::iter::once(&*entry).chain(versions) {
            assert!(
                !version.custom_data.contains_key("infraternal.unsaved"),
                "{label}: a mark survived the save"
            );
        }
    }
}

/// A version too large for the history limit on its own goes first, so it costs
/// no older version.
#[test]
fn a_version_too_large_for_the_history_limit_costs_no_older_version() {
    let node = Node::new();
    let mut db = new_kdbx_database();
    // Other items' versions are older than the large one.
    let items: Vec<_> = (0..20)
        .map(|index| {
            let id = login(&mut db, &format!("old{index}"));
            for round in 0..10 {
                db.entry_mut(id).unwrap().times.last_modification = Some(Times::epoch());
                edit(&mut db, id, EditableField::Password, &format!("pw{round}"));
            }
            id
        })
        .collect();
    let id = login(&mut db, "attached");
    let _ = db
        .entry_mut(id)
        .unwrap()
        .add_attachment("large.bin", Value::unprotected(vec![3; 9 * 1024 * 1024]));
    edit(&mut db, id, EditableField::Notes, "with file");
    db.entry_mut(id)
        .unwrap()
        .remove_attachment_by_name("large.bin");
    // Two more edits leave the version with the file unprotected.
    edit(&mut db, id, EditableField::Notes, "later");
    edit(&mut db, id, EditableField::Notes, "latest");
    node.save(&mut db, 0).unwrap();
    let stored = node.stored(1);
    let kept: usize = items
        .iter()
        .map(|&id| history_len(&stored.entry(id).unwrap()))
        .sum();
    assert_eq!(kept, 200);
}
