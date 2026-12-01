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
//! budget. Any change that stops a nearly full vault from opening can remove other
//! items' old versions, because the budget then shrinks to what is left. A value
//! size limit makes this less likely and does not prevent it.

use super::{
    HistoryPolicy, MAX_OPEN_DECOMPRESSED_BYTES, UNSAVED_EDIT_KEY, VAULT_HISTORY_BUDGET_BYTES,
    history_policy, replace_history, unsaved_replacements,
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
    /// How many versions here were replaced since the last save: positions below
    /// this hold them.
    replaced: usize,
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

/// An old version the history budget may drop.
struct Candidate {
    modified: Option<i64>,
    /// Position in its item's history, 0 being the newest.
    index: usize,
    /// Position of its item in the plan.
    item: usize,
    /// Its estimated XML plus the files charged to it.
    cost: usize,
}

/// What one save would drop, planned on the caller's database without changing it.
pub(super) struct SavePlan<'db> {
    db: &'db Database,
    items: Vec<Item>,
    /// Estimated XML of everything outside item histories.
    current_bytes: usize,
    /// Files the current versions use.
    current_files: HashSet<AttachmentId>,
    file_bytes: HashMap<AttachmentId, usize>,
}

impl<'db> SavePlan<'db> {
    /// Plans a save of `db` with each item's own history limits applied.
    pub(super) fn new(db: &'db Database) -> Self {
        let policy = history_policy(db);
        let mut items = Vec::new();
        let mut current_files = HashSet::new();
        let mut current_bytes = vault_bytes(db);
        for entry in db.iter_all_entries() {
            current_bytes = current_bytes.saturating_add(entry_bytes(&entry));
            current_files.extend(entry.attachments().map(|file| file.id()));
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
                replaced: unsaved_replacements(&entry),
                versions,
            };
            item.apply_item_limits(policy);
            items.push(item);
        }
        let file_bytes = db
            .iter_all_attachments()
            .map(|file| (file.id(), file.data.get().len()))
            .collect();
        Self {
            db,
            items,
            current_bytes,
            current_files,
            file_bytes,
        }
    }

    /// Drops unprotected versions until they fit the history budget: first any
    /// that could not fit it alone, so one large version never costs older ones,
    /// then the oldest. Returns whether anything was dropped.
    ///
    /// The budget is [`VAULT_HISTORY_BUDGET_BYTES`]. With `leave_room`, for a file
    /// that did not open with that, it is also no more than what current items and
    /// kept-anyway versions leave under the vault target, which may be nothing.
    /// With `spare_replaced`, versions replaced since the last save are kept too.
    pub(super) fn drop_to_history_budget(
        &mut self,
        leave_room: bool,
        spare_replaced: bool,
    ) -> bool {
        let mut dropped = false;
        loop {
            let (droppable, fixed_bytes) = self.droppable_versions(spare_replaced);
            let budget = if leave_room {
                VAULT_HISTORY_BUDGET_BYTES.min(VAULT_XML_TARGET_BYTES.saturating_sub(fixed_bytes))
            } else {
                VAULT_HISTORY_BUDGET_BYTES
            };
            let oversized: Vec<_> = droppable
                .iter()
                .filter(|candidate| candidate.cost > budget)
                .collect();
            if !oversized.is_empty() {
                // Dropping them can move a shared file's cost to another version,
                // so the costs are worked out again.
                for candidate in oversized {
                    self.items[candidate.item].versions[candidate.index].kept = false;
                }
                dropped = true;
                continue;
            }
            let mut history_bytes: usize = droppable.iter().map(|candidate| candidate.cost).sum();
            for candidate in droppable {
                if history_bytes <= budget {
                    break;
                }
                self.items[candidate.item].versions[candidate.index].kept = false;
                history_bytes = history_bytes.saturating_sub(candidate.cost);
                dropped = true;
            }
            return dropped;
        }
    }

    /// Returns the kept versions the budget may drop, oldest first with their cost,
    /// and the bytes of everything else.
    fn droppable_versions(&self, spare_replaced: bool) -> (Vec<Candidate>, usize) {
        let mut fixed_bytes = self.current_bytes;
        let mut fixed_files = self.current_files.clone();
        let mut droppable = Vec::new();
        for (item_index, item) in self.items.iter().enumerate() {
            let protected = item.protected();
            for (index, version) in item.versions.iter().enumerate() {
                if !version.kept {
                    continue;
                }
                if protected[index] || (spare_replaced && index < item.replaced) {
                    fixed_bytes = fixed_bytes.saturating_add(version.xml_bytes);
                    fixed_files.extend(version.files.iter().copied());
                } else {
                    droppable.push(Candidate {
                        modified: version.modified,
                        index,
                        item: item_index,
                        cost: version.xml_bytes,
                    });
                }
            }
        }
        // Oldest time first; among equal times, the version furthest from the newest.
        droppable.sort_by(|left, right| {
            left.modified
                .cmp(&right.modified)
                .then(right.index.cmp(&left.index))
        });
        for file in &fixed_files {
            fixed_bytes = fixed_bytes.saturating_add(self.size_of(*file));
        }
        // A file only old versions use is charged to the newest of them: it is freed
        // exactly when that one, dropped last, goes.
        let mut charged = fixed_files;
        for candidate in droppable.iter_mut().rev() {
            for file in &self.items[candidate.item].versions[candidate.index].files {
                if charged.insert(*file) {
                    candidate.cost = candidate.cost.saturating_add(self.size_of(*file));
                }
            }
        }
        (droppable, fixed_bytes)
    }

    /// Drops protected versions, oldest first, until the estimate fits the vault
    /// target, counting the files each drop frees. A version replaced since the
    /// last save is never dropped. Returns whether anything more was dropped.
    ///
    /// Only for a vault that does not open without it.
    pub(super) fn drop_protected_to_target(&mut self) -> bool {
        // How many kept old versions use each file, and the total as it stands.
        let mut users: HashMap<AttachmentId, usize> = HashMap::new();
        let mut total_bytes = self.current_bytes;
        let mut candidates = Vec::new();
        for (item_index, item) in self.items.iter().enumerate() {
            let protected = item.protected();
            for (index, version) in item.versions.iter().enumerate() {
                if !version.kept {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(version.xml_bytes);
                for file in &version.files {
                    *users.entry(*file).or_default() += 1;
                }
                if protected[index] && index >= item.replaced {
                    candidates.push((version.modified, index, item_index));
                }
            }
        }
        let used: HashSet<AttachmentId> =
            users.keys().chain(&self.current_files).copied().collect();
        for file in used {
            total_bytes = total_bytes.saturating_add(self.size_of(file));
        }
        candidates.sort_by(|left, right| left.0.cmp(&right.0).then(right.1.cmp(&left.1)));
        let mut dropped = false;
        for (_, index, item_index) in candidates {
            if total_bytes <= VAULT_XML_TARGET_BYTES {
                break;
            }
            let version = &mut self.items[item_index].versions[index];
            version.kept = false;
            dropped = true;
            total_bytes = total_bytes.saturating_sub(version.xml_bytes);
            for file in &version.files {
                let Some(count) = users.get_mut(file) else {
                    continue;
                };
                *count -= 1;
                if *count == 0 && !self.current_files.contains(file) {
                    total_bytes =
                        total_bytes.saturating_sub(self.file_bytes.get(file).copied().unwrap_or(0));
                }
            }
        }
        dropped
    }

    /// Returns every item that loses old versions, with how many.
    pub(super) fn dropped(&self) -> Vec<(EntryId, usize)> {
        self.items
            .iter()
            .filter_map(|item| {
                let count = item.versions.iter().filter(|version| !version.kept).count();
                (count > 0).then_some((item.id, count))
            })
            .collect()
    }

    /// Returns a copy of the database as it should be written: without the versions
    /// the plan drops, the files only they used, and the unsaved-edit marks.
    /// Returns `None`, copying nothing, when the database can be written as it is.
    pub(super) fn sealed_copy(&self) -> Option<Database> {
        let changed = |item: &&Item| item.versions.iter().any(|version| !version.kept);
        let marked: Vec<EntryId> = self
            .db
            .iter_all_entries()
            .filter(|entry| entry.custom_data.contains_key(UNSAVED_EDIT_KEY))
            .map(|entry| entry.id())
            .collect();
        let drops = self.items.iter().any(|item| changed(&item));
        if !drops && marked.is_empty() {
            return None;
        }
        let mut copy = self.db.clone();
        for id in marked {
            if let Some(mut entry) = copy.entry_mut(id) {
                entry.custom_data.remove(UNSAVED_EDIT_KEY);
            }
        }
        for item in self.items.iter().filter(changed) {
            let Some(mut entry) = copy.entry_mut(item.id) else {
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
        if drops {
            // Also repairs the library's file references for the new history positions.
            copy.remove_unused_attachments();
        }
        Some(copy)
    }

    /// Returns the size of a file's data.
    fn size_of(&self, file: AttachmentId) -> usize {
        self.file_bytes.get(&file).copied().unwrap_or(0)
    }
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
