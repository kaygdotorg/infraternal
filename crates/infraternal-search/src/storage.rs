//! Store rows in bounded arenas without keeping a vocabulary or copying the entire input.
// SPDX-License-Identifier: AGPL-3.0-only

use crate::hint::{HINT_ROWS, Hint, TitleHints};
use crate::{
    COUNT_CHUNK, Error, MAX_CATALOGUE_BYTES, MAX_FIELD_BYTES, MAX_ROWS, Query, Row, index,
};
use std::collections::{HashMap, HashSet};

/// Limit geometric arena growth and cap one allocation that may be moved on append.
const BLOCK_ROWS: usize = 256;
/// Charge packed fields, row arrays, IDs, group keys and group tables against one boundary.
const BUILD_BUDGET: usize = 144 * 1024 * 1024;
/// Includes the control bytes, alignment and spare buckets of the hash collections.
const ID_BUDGET: usize = 16;
/// Includes the group key pointer and header, value and hash control bytes.
const GROUP_BUDGET: usize = 96;
/// High bit stores query-only visibility without a separate array.
const QUERY_ONLY: u32 = 1 << 31;
/// The largest possible real group ID is below the maximum catalogue row count.
const UNGROUPED: u32 = QUERY_ONLY - 1;

/// A stable ID, two field ends and flags. The previous row supplies this row's start.
#[derive(Clone, Copy)]
struct Record {
    id: u32,
    title_end: u32,
    end: u32,
    flags: u32,
}

/// One block owns contiguous UTF-8 and one fixed-size row array.
#[derive(Default)]
struct Block {
    arena: String,
    records: Vec<Record>,
    hints: Vec<Hint>,
}

/// One borrowed row used during a query pass.
pub(super) struct Entry<'a> {
    /// Matching fields in their normalized form.
    pub fields: index::Row<'a>,
    /// Caller-supplied ID.
    pub id: u32,
    /// Compact group number, when the row belongs to a group.
    pub group: Option<usize>,
    /// Whether this row is visible for an empty query.
    pub visible: bool,
}

/// Stage one replacement with an explicit bound on live buffers and input bytes.
#[derive(Default)]
pub struct Builder {
    blocks: Vec<Block>,
    ids: HashSet<u32>,
    groups: HashMap<Box<str>, u32>,
    rows: usize,
    bytes: usize,
    packed_bytes: usize,
    key_bytes: usize,
    visible: usize,
    title_hints: TitleHints,
}

impl Builder {
    /// Validate and pack a batch. The caller discards a builder after any error.
    ///
    /// # Errors
    /// Rejects duplicate IDs and any input or memory budget overflow.
    pub fn append(&mut self, rows: impl IntoIterator<Item = Row>) -> Result<(), Error> {
        for row in rows {
            self.push(&row)?;
        }
        Ok(())
    }

    /// Check the projected reservation before extending either arena or hash table.
    fn push(&mut self, row: &Row) -> Result<(), Error> {
        self.push_with_budget(row, BUILD_BUDGET)
    }

    /// Test the same admission calculation with a small budget in unit fixtures.
    fn push_with_budget(&mut self, row: &Row, budget: usize) -> Result<(), Error> {
        let title = row.title.as_deref().unwrap_or_default();
        let group = row.group.as_deref();
        for field in [title, &row.text, group.unwrap_or_default()] {
            self.bytes = self.bytes.saturating_add(field.len());
            if field.len() > MAX_FIELD_BYTES || self.bytes > MAX_CATALOGUE_BYTES {
                return Err(Error::CatalogueLimit);
            }
        }
        if self.rows == MAX_ROWS {
            return Err(Error::CatalogueLimit);
        }
        if self.ids.contains(&row.id) {
            return Err(Error::DuplicateId);
        }
        let name = index::normalize(title);
        let body = index::normalize(&row.text);
        let add = name.len() + body.len();
        let next_group = group.filter(|name| !self.groups.contains_key(*name));
        let block_start = self.rows.is_multiple_of(BLOCK_ROWS);
        let last_cap = self.blocks.last().map_or(0, |block| block.arena.capacity());
        let last_len = self.blocks.last().map_or(0, |block| block.arena.len());
        // Charge the reserved capacity with at least the current block's maximum transient move.
        let growth = if block_start {
            add
        } else if last_len + add > last_cap {
            (last_cap * 2).max(last_len + add) - last_cap
        } else {
            0
        };
        let key_growth = next_group.map_or(0, str::len);
        let groups = self.groups.len() + usize::from(next_group.is_some());
        let blocks = self.blocks.len() + usize::from(block_start);
        let reserved = self.packed_bytes
            + growth
            + last_cap
            + (self.rows + 1)
                .checked_next_power_of_two()
                .unwrap_or(MAX_ROWS * 2)
                * ID_BUDGET
            + groups.checked_next_power_of_two().unwrap_or(MAX_ROWS * 2) * GROUP_BUDGET
            + self.key_bytes
            + key_growth
            + (self.rows + 1) * 12
            + groups * size_of::<u32>()
            + blocks
                * (BLOCK_ROWS * size_of::<Record>()
                    + 2 * size_of::<Block>()
                    + (BLOCK_ROWS / HINT_ROWS) * size_of::<Hint>());
        if reserved > budget {
            return Err(Error::MemoryLimit);
        }

        self.ids.try_reserve(1).map_err(|_| Error::MemoryLimit)?;
        self.ids.insert(row.id);
        self.title_hints.add(&name);
        if block_start {
            self.blocks.push(Block {
                arena: String::new(),
                records: Vec::with_capacity(BLOCK_ROWS),
                hints: Vec::with_capacity(BLOCK_ROWS / HINT_ROWS),
            });
        }
        let Some(block) = self.blocks.last_mut() else {
            return Err(Error::MemoryLimit);
        };
        if self.rows.is_multiple_of(HINT_ROWS) {
            block.hints.push(Hint::default());
        }
        if let Some(hint) = block.hints.last_mut() {
            hint.add(&name);
            hint.add(&body);
        }
        let cap = block.arena.capacity();
        block
            .arena
            .try_reserve(add)
            .map_err(|_| Error::MemoryLimit)?;
        block.arena.push_str(&name);
        let title_end = u32::try_from(block.arena.len()).map_err(|_| Error::MemoryLimit)?;
        block.arena.push_str(&body);
        let end = u32::try_from(block.arena.len()).map_err(|_| Error::MemoryLimit)?;
        self.packed_bytes += block.arena.capacity() - cap;
        let group_id = match group {
            Some(key) => {
                let next = u32::try_from(self.groups.len()).map_err(|_| Error::MemoryLimit)?;
                if let Some(&known) = self.groups.get(key) {
                    known
                } else {
                    self.groups.try_reserve(1).map_err(|_| Error::MemoryLimit)?;
                    self.groups.insert(key.into(), next);
                    self.key_bytes += key.len();
                    next
                }
            }
            None => UNGROUPED,
        };
        let flags = group_id | if row.query_only { QUERY_ONLY } else { 0 };
        block.records.push(Record {
            id: row.id,
            title_end,
            end,
            flags,
        });
        self.rows += 1;
        self.visible += usize::from(!row.query_only);
        // End each block with its exact capacity so future blocks do not retain growth slack.
        if self.rows.is_multiple_of(BLOCK_ROWS) {
            let before = block.arena.capacity();
            block.arena.shrink_to_fit();
            self.packed_bytes -= before - block.arena.capacity();
        }
        Ok(())
    }

    /// Publish packed rows. The duplicate and group-key tables die with the builder.
    #[must_use]
    pub fn finish(self) -> Catalogue {
        let group_count = self.groups.len();
        let mut catalogue = Catalogue {
            blocks: self.blocks,
            rows: self.rows,
            group_count,
            visible: self.visible,
            title_order: Vec::new(),
            group_starts: Vec::new(),
            group_members: Vec::new(),
            title_hints: self.title_hints,
        };
        // The admission structures are gone before building the compact read-only directories.
        drop(self.ids);
        drop(self.groups);
        catalogue.index_titles();
        catalogue.index_groups();
        catalogue
    }
}

/// One immutable, compact catalogue with stable input order.
pub struct Catalogue {
    blocks: Vec<Block>,
    rows: usize,
    pub(super) group_count: usize,
    pub(super) visible: usize,
    title_order: Vec<u32>,
    group_starts: Vec<u32>,
    group_members: Vec<u32>,
    title_hints: TitleHints,
}

impl Catalogue {
    /// Build from rows in display order.
    ///
    /// # Errors
    /// Rejects invalid or oversized input.
    pub fn build(rows: Vec<Row>) -> Result<Self, Error> {
        let mut builder = Builder::default();
        builder.append(rows)?;
        Ok(builder.finish())
    }

    /// Number of entries scanned by a complete count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows
    }

    /// Whether the catalogue has any entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// View one row using only offsets from its own block.
    pub(super) fn entry(&self, at: usize) -> Entry<'_> {
        let block = &self.blocks[at / BLOCK_ROWS];
        let local = at % BLOCK_ROWS;
        let rec = block.records[local];
        let start = if local == 0 {
            0
        } else {
            block.records[local - 1].end as usize
        };
        let title = rec.title_end as usize;
        let group = rec.flags & UNGROUPED;
        Entry {
            fields: index::Row {
                name: &block.arena[start..title],
                body: &block.arena[title..rec.end as usize],
            },
            id: rec.id,
            group: (group != UNGROUPED).then_some(group as usize),
            visible: rec.flags & QUERY_ONLY == 0,
        }
    }

    /// Verify a block only when every query word could match something in it.
    pub(super) fn may_match(&self, at: usize, query: &Query) -> bool {
        self.blocks[at / BLOCK_ROWS].hints[(at % BLOCK_ROWS) / HINT_ROWS].may_match(query)
    }

    /// Return the immediately following block of rows with one signature.
    pub(super) fn next_hint(at: usize) -> usize {
        (at / HINT_ROWS + 1) * HINT_ROWS
    }

    /// Sort references to names, without copying any text into the title directory.
    fn index_titles(&mut self) {
        let mut order = Vec::with_capacity(self.rows);
        for pos in 0..u32::try_from(self.rows).unwrap_or_default() {
            let title = self.entry(pos as usize).fields.name;
            order.push(pos << 1);
            if title != index::article_alias(title) {
                order.push((pos << 1) | 1);
            }
        }
        order.sort_unstable_by(|&a, &b| self.title_key(a).cmp(self.title_key(b)).then(a.cmp(&b)));
        self.title_order = order;
    }

    /// A key contains its source row and an optional leading-article alias bit.
    fn title_key(&self, key: u32) -> &str {
        let name = self.entry((key >> 1) as usize).fields.name;
        if key & 1 == 0 {
            name
        } else {
            index::article_alias(name)
        }
    }

    /// Look up the exact and prefix title tiers without scanning matches.
    pub(super) fn title_tiers(&self, phrase: &str) -> (&[u32], bool) {
        let start = self
            .title_order
            .partition_point(|&key| self.title_key(key) < phrase);
        let tail = &self.title_order[start..];
        let end = tail.partition_point(|&key| self.title_key(key) == phrase);
        let prefix = tail
            .get(end)
            .is_some_and(|&key| self.title_key(key).starts_with(phrase));
        (&tail[..end], prefix)
    }

    /// Index group members by compact group ID and keep each group's source order.
    fn index_groups(&mut self) {
        if self.group_count == 0 {
            return;
        }
        let mut starts = vec![0u32; self.group_count + 1];
        for pos in 0..self.rows {
            if let Some(group) = self.entry(pos).group {
                starts[group + 1] += 1;
            }
        }
        for group in 0..self.group_count {
            starts[group + 1] += starts[group];
        }
        let mut cursor = starts.clone();
        let mut members = vec![0; starts[self.group_count] as usize];
        for pos in 0..u32::try_from(self.rows).unwrap_or_default() {
            if let Some(group) = self.entry(pos as usize).group {
                members[cursor[group] as usize] = pos;
                cursor[group] += 1;
            }
        }
        self.group_starts = starts;
        self.group_members = members;
    }

    /// Return all source positions for one group.
    pub(super) fn group(&self, group: usize) -> &[u32] {
        &self.group_members
            [self.group_starts[group] as usize..self.group_starts[group + 1] as usize]
    }

    /// The highest possible title rank that does not need a phrase prefix.
    pub(super) fn may_match_exact_title(&self, query: &Query) -> bool {
        self.title_hints.may_match(query)
    }

    /// Count a variable-sized worker slice and return its actual next source position.
    #[cfg(any(test, all(target_arch = "wasm32", feature = "wasm")))]
    pub(super) fn count_step(&self, query: &Query, offset: usize) -> (usize, usize) {
        let end = offset.saturating_add(COUNT_CHUNK).min(self.len());
        let mut matches = 0;
        let mut work = 0;
        let mut next = offset.min(end);
        while next < end {
            let row = self.entry(next);
            let cost = index::match_work(row.fields, query);
            if next > offset && work + cost > crate::window::STEP_BYTES {
                break;
            }
            work += cost;
            let matched = if query.words.is_empty() {
                row.visible
            } else {
                index::matches_row(row.fields, query)
            };
            matches += usize::from(matched);
            next += 1;
        }
        (matches, next)
    }

    /// Count a bounded slice of rows on demand. The caller chooses when to run another slice.
    #[must_use]
    pub fn count_chunk(&self, query: &Query, offset: usize, limit: usize) -> usize {
        let end = offset
            .saturating_add(limit.min(COUNT_CHUNK))
            .min(self.len());
        (offset..end)
            .filter(|&at| {
                let entry = self.entry(at);
                if query.words.is_empty() {
                    entry.visible
                } else {
                    index::matches_row(entry.fields, query)
                }
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    //! Capacity failure must leave the partial builder unpublished.

    use super::*;

    /// Raw input is small but its normalized buffers cannot fit the smaller packed budget.
    #[test]
    fn rejects_before_packing_a_row_over_budget() {
        let mut builder = Builder::default();
        let row = Row {
            id: 7,
            text: "a".repeat(1024),
            title: None,
            group: None,
            query_only: false,
        };
        assert_eq!(
            builder.push_with_budget(&row, 1024),
            Err(Error::MemoryLimit)
        );
        assert!(builder.finish().is_empty());
    }
}
