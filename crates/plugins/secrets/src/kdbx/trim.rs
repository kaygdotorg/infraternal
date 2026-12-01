//! Decides which old versions a save drops (#609).
//!
//! The plan is made on the caller's database without changing it: first the
//! per-item limits, then one budget for the old versions of the whole vault. Only
//! when something must go is a copy made and trimmed, so a refused save costs no
//! history.
//!
//! Two versions of an item are protected from both limits: the one at position 0
//! (the version the latest edit here replaced) and the one with the latest
//! modification time (a file written elsewhere may list the oldest first).
//! Protected versions count with the current items, not against the history
//! budget, so one item can never cost another item its older versions merely by
//! having a large one.

use super::{
    HistoryPolicy, MAX_OPEN_DECOMPRESSED_BYTES, VAULT_HISTORY_BUDGET_BYTES, history_policy,
    replace_history,
};
use keepass::{
    Database,
    db::{AttachmentId, CustomDataItem, CustomDataValue, Entry, EntryId, EntryRef},
};
use std::collections::{HashMap, HashSet};

/// Estimated XML size the budget keeps the whole vault under. The 2 MiB left
/// below the reader limit absorbs what the estimate does not know about.
const VAULT_XML_TARGET_BYTES: usize = MAX_OPEN_DECOMPRESSED_BYTES - 2 * 1024 * 1024;

/// Generous count of the XML an item version or group costs before its own text
/// (measured at 387 bytes for an empty entry).
const ENTRY_XML_OVERHEAD_BYTES: usize = 512;

/// Generous count of the XML around one field, custom-data item, file name,
/// icon, auto-type association or deleted-object record.
const FIELD_XML_OVERHEAD_BYTES: usize = 96;

/// What the plan knows about one old version of an item.
struct Version {
    /// When this version's content was written, in Unix seconds.
    modified: Option<i64>,
    /// Field and custom-data bytes, as the per-item byte limit counts them.
    content_bytes: usize,
    /// Estimated saved XML, plus the files only this version still needs.
    xml_bytes: usize,
    /// Files this version refers to.
    files: Vec<AttachmentId>,
    /// Whether the version survives the save.
    kept: bool,
}

/// One item that has history.
struct Item {
    id: EntryId,
    /// When the current version was written: the latest value marks the item
    /// whose position-0 version was replaced most recently.
    current_modified: Option<i64>,
    versions: Vec<Version>,
}

impl Item {
    /// Returns, for each version, whether it is protected: position 0, or the
    /// kept version with the latest modification time.
    fn protected(&self) -> Vec<bool> {
        let latest = self.latest();
        (0..self.versions.len())
            .map(|index| index == 0 || latest == Some(index))
            .collect()
    }

    /// Returns the position of the kept version with the latest time (the first on ties).
    fn latest(&self) -> Option<usize> {
        let mut latest: Option<(usize, Option<i64>)> = None;
        for (index, version) in self.versions.iter().enumerate() {
            if version.kept && latest.is_none_or(|(_, best)| version.modified > best) {
                latest = Some((index, version.modified));
            }
        }
        latest.map(|(index, _)| index)
    }

    /// Applies the per-item version and byte limits of `policy`.
    fn apply_item_limits(&mut self, policy: HistoryPolicy) {
        let protected = self.protected();
        // Newest first by time; ties keep their place in the file.
        let mut order: Vec<usize> = (0..self.versions.len())
            .filter(|&index| !protected[index])
            .collect();
        order.sort_by(|&left, &right| {
            self.versions[right]
                .modified
                .cmp(&self.versions[left].modified)
        });
        let protected_count = protected.iter().filter(|&&is| is).count();
        let room = policy.max_versions.saturating_sub(protected_count);
        for &index in order.iter().skip(room) {
            self.versions[index].kept = false;
        }
        let mut bytes: usize = self
            .versions
            .iter()
            .filter(|version| version.kept)
            .map(|version| version.content_bytes)
            .sum();
        for &index in order.iter().take(room).rev() {
            if bytes <= policy.max_bytes_per_entry {
                break;
            }
            self.versions[index].kept = false;
            bytes = bytes.saturating_sub(self.versions[index].content_bytes);
        }
    }
}

/// Returns a copy of `db` with the old versions a save must drop removed, and the
/// files only they used. Returns `None`, copying nothing, when nothing must go.
///
/// With `drop_newest_when_full`, protected versions are dropped too (oldest
/// first, never the one replaced most recently) if current items and protected
/// versions alone do not fit. Without it they stay, and the save's reopen check
/// refuses a vault that cannot be opened.
pub(super) fn trimmed_for_save(db: &Database, drop_newest_when_full: bool) -> Option<Database> {
    let policy = history_policy(db);
    let mut items = Vec::new();
    // Files used by something that cannot be dropped.
    let mut fixed_files = HashSet::new();
    let mut fixed_bytes = vault_bytes(db);
    for entry in db.iter_all_entries() {
        fixed_bytes = fixed_bytes.saturating_add(entry_bytes(&entry));
        fixed_files.extend(entry.attachments().map(|file| file.id()));
        let Some(history) = entry.history.as_ref() else {
            continue;
        };
        let versions = (0..history.get_entries().len())
            .filter_map(|index| entry.historical(index))
            .map(|version| Version {
                modified: modified_at(&version),
                content_bytes: content_bytes(&version),
                xml_bytes: entry_bytes(&version),
                files: version.attachments().map(|file| file.id()).collect(),
                kept: true,
            })
            .collect();
        let mut item = Item {
            id: entry.id(),
            current_modified: modified_at(&entry),
            versions,
        };
        item.apply_item_limits(policy);
        items.push(item);
    }
    apply_vault_budget(
        db,
        &mut items,
        fixed_bytes,
        fixed_files,
        drop_newest_when_full,
    );
    apply_removals(db, &items)
}

/// Drops old versions across items until they fit the history budget.
fn apply_vault_budget(
    db: &Database,
    items: &mut [Item],
    mut fixed_bytes: usize,
    mut fixed_files: HashSet<AttachmentId>,
    drop_newest_when_full: bool,
) {
    // (time, position from newest, item) of every version the budget may drop.
    let mut droppable = Vec::new();
    for (item_index, item) in items.iter().enumerate() {
        let protected = item.protected();
        for (index, version) in item.versions.iter().enumerate() {
            if !version.kept {
                continue;
            }
            if protected[index] {
                fixed_bytes = fixed_bytes.saturating_add(version.xml_bytes);
                fixed_files.extend(version.files.iter().copied());
            } else {
                droppable.push((version.modified, index, item_index));
            }
        }
    }
    // Oldest time first; among equal times, the version furthest from the newest.
    droppable.sort_by(|left, right| left.0.cmp(&right.0).then(right.1.cmp(&left.1)));

    let file_bytes: HashMap<AttachmentId, usize> = db
        .iter_all_attachments()
        .map(|file| (file.id(), file.data.get().len()))
        .collect();
    for file in &fixed_files {
        fixed_bytes = fixed_bytes.saturating_add(file_bytes.get(file).copied().unwrap_or(0));
    }
    // A file only old versions use is charged to the newest of them: it is freed
    // exactly when that one, dropped last, goes.
    let mut charged = fixed_files;
    for &(_, index, item_index) in droppable.iter().rev() {
        let version = &mut items[item_index].versions[index];
        for file in &version.files {
            if charged.insert(*file) {
                version.xml_bytes = version
                    .xml_bytes
                    .saturating_add(file_bytes.get(file).copied().unwrap_or(0));
            }
        }
    }

    let mut history_bytes: usize = droppable
        .iter()
        .map(|&(_, index, item_index)| items[item_index].versions[index].xml_bytes)
        .sum();
    let budget = VAULT_HISTORY_BUDGET_BYTES.min(VAULT_XML_TARGET_BYTES.saturating_sub(fixed_bytes));
    for (_, index, item_index) in droppable {
        if history_bytes <= budget {
            break;
        }
        let version = &mut items[item_index].versions[index];
        version.kept = false;
        history_bytes = history_bytes.saturating_sub(version.xml_bytes);
    }
    if drop_newest_when_full {
        drop_protected_until_it_fits(items, fixed_bytes.saturating_add(history_bytes));
    }
}

/// Drops protected versions, oldest first, until `total_bytes` fits the vault
/// target. Position 0 of the most recently edited items is never dropped.
fn drop_protected_until_it_fits(items: &mut [Item], mut total_bytes: usize) {
    let latest_edit = items.iter().map(|item| item.current_modified).max();
    let mut candidates = Vec::new();
    for (item_index, item) in items.iter().enumerate() {
        let protected = item.protected();
        for (index, version) in item.versions.iter().enumerate() {
            let just_replaced = index == 0 && Some(item.current_modified) == latest_edit;
            if version.kept && protected[index] && !just_replaced {
                candidates.push((version.modified, index, item_index));
            }
        }
    }
    candidates.sort_by(|left, right| left.0.cmp(&right.0).then(right.1.cmp(&left.1)));
    for (_, index, item_index) in candidates {
        if total_bytes <= VAULT_XML_TARGET_BYTES {
            break;
        }
        let version = &mut items[item_index].versions[index];
        version.kept = false;
        total_bytes = total_bytes.saturating_sub(version.xml_bytes);
    }
}

/// Copies `db` and removes every version the plan did not keep, then the files
/// no remaining version uses.
fn apply_removals(db: &Database, items: &[Item]) -> Option<Database> {
    let changed = |item: &&Item| item.versions.iter().any(|version| !version.kept);
    items.iter().find(changed)?;
    let mut trimmed = db.clone();
    for item in items.iter().filter(changed) {
        let Some(mut entry) = trimmed.entry_mut(item.id) else {
            continue;
        };
        let Some(history) = entry.history.as_ref() else {
            continue;
        };
        let kept = history
            .get_entries()
            .iter()
            .zip(&item.versions)
            .filter(|(_, plan)| plan.kept)
            .map(|(version, _)| version.clone())
            .collect();
        replace_history(&mut entry, kept);
    }
    // Also repairs the library's file references for the new history positions.
    trimmed.remove_unused_attachments();
    Some(trimmed)
}

/// Returns when `entry`'s content was last written, in Unix seconds.
fn modified_at(entry: &Entry) -> Option<i64> {
    entry
        .times
        .last_modification
        .map(|time| time.assume_utc().unix_timestamp())
}

/// Estimates the saved XML outside the items: metadata, custom icons, groups and
/// deleted-object records. File data is counted where it is used.
fn vault_bytes(db: &Database) -> usize {
    let meta = [
        db.meta.database_name.as_deref(),
        db.meta.database_description.as_deref(),
        db.meta.default_username.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(escaped_xml_len)
    .sum::<usize>()
    .saturating_add(custom_data_bytes(&db.meta.custom_data));
    let icons: usize = db
        .iter_all_custom_icons()
        .map(|icon| {
            FIELD_XML_OVERHEAD_BYTES
                + base64_len(icon.data.len())
                + icon.name.as_deref().map_or(0, escaped_xml_len)
        })
        .sum();
    let groups: usize = db
        .iter_all_groups()
        .map(|group| {
            let text: usize = [
                Some(group.name.as_str()),
                group.notes.as_deref(),
                group.default_autotype_sequence.as_deref(),
            ]
            .into_iter()
            .flatten()
            .chain(group.tags.iter().map(String::as_str))
            .map(|text| escaped_xml_len(text) + 1)
            .sum();
            ENTRY_XML_OVERHEAD_BYTES + text + custom_data_bytes(&group.custom_data)
        })
        .sum();
    meta.saturating_add(icons)
        .saturating_add(groups)
        .saturating_add(db.deleted_objects.len() * 2 * FIELD_XML_OVERHEAD_BYTES)
}

/// Estimates the saved XML of one version of an item, without its history.
///
/// It counts generously; the reopen check before a save is what guarantees the limit.
fn entry_bytes(entry: &EntryRef<'_>) -> usize {
    let fields: usize = entry
        .fields
        .iter()
        .map(|(key, value)| {
            let text = value.get();
            let stored = if value.is_protected() {
                base64_len(text.len())
            } else {
                escaped_xml_len(text)
            };
            FIELD_XML_OVERHEAD_BYTES + escaped_xml_len(key) + stored
        })
        .sum();
    let extras: usize = entry
        .tags
        .iter()
        .chain(entry.override_url.iter())
        .map(|text| escaped_xml_len(text) + 1)
        .sum();
    let autotype: usize = entry.autotype.as_ref().map_or(0, |autotype| {
        let associations: usize = autotype
            .associations
            .iter()
            .map(|rule| {
                FIELD_XML_OVERHEAD_BYTES
                    + escaped_xml_len(&rule.window)
                    + escaped_xml_len(&rule.sequence)
            })
            .sum();
        autotype
            .default_sequence
            .as_deref()
            .map_or(0, escaped_xml_len)
            + associations
    });
    let file_names: usize = entry
        .attachments_named()
        .map(|(name, _)| FIELD_XML_OVERHEAD_BYTES + escaped_xml_len(name))
        .sum();
    ENTRY_XML_OVERHEAD_BYTES
        .saturating_add(fields)
        .saturating_add(custom_data_bytes(&entry.custom_data))
        .saturating_add(extras)
        .saturating_add(autotype)
        .saturating_add(file_names)
}

/// Counts the field and custom-data bytes of one version, as the per-item byte limit does.
fn content_bytes(entry: &Entry) -> usize {
    let field_bytes: usize = entry
        .fields
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.get().len()))
        .sum();
    let custom_bytes: usize = entry
        .custom_data
        .iter()
        .map(|(k, item)| {
            let val_len = match item.value.as_ref() {
                Some(CustomDataValue::String(s)) => s.len(),
                Some(CustomDataValue::Binary(b)) => b.len(),
                None => 0,
            };
            k.len().saturating_add(val_len)
        })
        .sum();
    field_bytes.saturating_add(custom_bytes)
}

/// Estimates the saved XML of a set of custom-data items.
fn custom_data_bytes(items: &HashMap<String, CustomDataItem>) -> usize {
    items
        .iter()
        .map(|(key, item)| {
            let stored = match item.value.as_ref() {
                Some(CustomDataValue::String(text)) => escaped_xml_len(text),
                Some(CustomDataValue::Binary(bytes)) => base64_len(bytes.len()),
                None => 0,
            };
            FIELD_XML_OVERHEAD_BYTES + escaped_xml_len(key) + stored
        })
        .sum()
}

/// Returns the length of `text` as the library writes it into XML element content.
fn escaped_xml_len(text: &str) -> usize {
    text.bytes()
        .map(|byte| match byte {
            b'&' | b'\r' => 5,
            b'<' | b'>' => 4,
            _ => 1,
        })
        .sum()
}

/// Returns the length of `bytes` bytes encoded as padded base64.
const fn base64_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// Unit tests for the full-vault choice, which waits for the owner.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{
        ChangeKind, EditableField, add_login_entry, apply_field_edit, history_len,
        new_kdbx_database,
    };
    use keepass::db::Times;

    /// Builds a vault whose current notes and newest old versions alone exceed
    /// the target: item `i` was last edited `i` years after 1971.
    fn full_vault() -> (Database, Vec<EntryId>) {
        let mut db = new_kdbx_database();
        let ids = (0..140)
            .map(|index| {
                let id = add_login_entry(&mut db, &format!("n{index}"), "u", "u", "p");
                db.entry_mut(id)
                    .unwrap()
                    .set_unprotected("Notes", "n".repeat(60 * 1024));
                let year = 1971 + index;
                db.entry_mut(id).unwrap().times.last_modification =
                    Some(Times::epoch().replace_year(year).unwrap());
                apply_field_edit(
                    &mut db,
                    id,
                    EditableField::Notes,
                    &"m".repeat(60 * 1024),
                    "link 1",
                    "2026-11-30T02:00:00Z",
                    ChangeKind::Link,
                )
                .unwrap();
                // The last item was edited most recently.
                db.entry_mut(id).unwrap().times.last_modification =
                    Some(Times::epoch().replace_year(year).unwrap());
                id
            })
            .collect();
        (db, ids)
    }

    /// While the owner has not chosen otherwise, a full vault keeps every newest
    /// old version, so the plan drops nothing.
    #[test]
    fn a_full_vault_keeps_every_newest_old_version_by_default() {
        let (db, _) = full_vault();
        assert!(trimmed_for_save(&db, false).is_none());
    }

    /// With the choice switched on, the oldest newest-old versions go until the
    /// vault fits, and never the one replaced most recently.
    #[test]
    fn a_full_vault_can_drop_the_oldest_newest_versions_but_not_the_last_replaced() {
        let (mut db, ids) = full_vault();
        // Make the just-replaced version the oldest of all: it must still stay.
        let last = ids[ids.len() - 1];
        {
            let mut entry = db.entry_mut(last).unwrap();
            let mut version = entry.history.as_ref().unwrap().get_entries()[0].clone();
            version.times.last_modification = Some(Times::epoch());
            replace_history(&mut entry, vec![version]);
        }
        let trimmed = trimmed_for_save(&db, true).expect("something must go");
        let kept = |id: &EntryId| history_len(&trimmed.entry(*id).unwrap());
        assert_eq!(kept(&last), 1, "the version just replaced stays");
        assert_eq!(kept(&ids[0]), 0, "the oldest goes first");
        assert_eq!(kept(&ids[ids.len() - 2]), 1, "newer ones stay");
        let remaining: usize = ids.iter().map(kept).sum();
        assert!((90..140).contains(&remaining), "kept {remaining}");
    }
}
