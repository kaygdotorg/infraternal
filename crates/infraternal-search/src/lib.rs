//! D425 catalogue indexing, matching and ranked windows shared by native clients and the web.
// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    collections::{HashMap, HashSet},
    fmt,
};

/// Packed text, field postings, and their internal rank passes.
mod index;
#[cfg(any(test, feature = "fuzz"))]
/// Reference replay shared by the stable tests and the nightly target.
mod replay;
#[cfg(feature = "fuzz")]
pub use replay::replay;
#[cfg(test)]
/// Catalogue matching, ranking and size-limit tests.
mod tests;
#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
/// Browser binding used by the dedicated search worker.
mod wasm;

/// Maximum number of entries in one independently owned catalogue.
pub const MAX_ROWS: usize = 1_000_000;
/// Largest result window the engine returns to a caller.
pub const MAX_WINDOW: usize = 256;
/// Largest count slice, so callers have a chance to serve newer input.
pub const COUNT_CHUNK: usize = 4096;
/// Maximum UTF-8 bytes a single catalogue field can contain.
const MAX_FIELD_BYTES: usize = 4096;
/// Bounds input, normalization and posting-list memory for one catalogue.
const MAX_CATALOGUE_BYTES: usize = 128 * 1024 * 1024;
/// Bound the work of term expansion for one keystroke.
const MAX_QUERY_BYTES: usize = 512;

/// A stable ID and the optional fields the existing palette ranks.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    /// Unique ID assigned by the caller. Input position still sets tie order.
    pub id: u32,
    /// Matching text including the row's label and keywords.
    pub text: String,
    /// One rankable title. It participates in the match when present.
    pub title: Option<String>,
    /// Equivalent ranks are shared by matching rows with the same group.
    pub group: Option<String>,
    /// Hide the row until the query contains a searchable word.
    #[serde(default)]
    pub query_only: bool,
}

/// Ranking rules vary by surface. Input order preserves a list's own sort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// Exact title, title prefix, unordered title words, typo, then body.
    Ranked,
    /// Filter using the same matching rules and keep input order.
    Source,
}

/// A page of stable row IDs and an exact indication of another page.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Window {
    /// Stable IDs emitted in the requested order.
    pub ids: Vec<u32>,
    /// The engine found at least one match beyond this window.
    pub more: bool,
}

/// Invalid or oversize input is rejected before changing a catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The catalogue exceeds the row, field or text budget.
    CatalogueLimit,
    /// Two rows use the same stable ID.
    DuplicateId,
    /// The query exceeds the keystroke budget.
    QueryLimit,
    /// The requested window is outside the supported bounds.
    WindowLimit,
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::CatalogueLimit => "search catalogue is too large",
            Self::DuplicateId => "search catalogue contains a duplicate row ID",
            Self::QueryLimit => "search query is too long",
            Self::WindowLimit => "search window is out of bounds",
        })
    }
}

impl std::error::Error for Error {}

/// One normalized input. Reuse it across result windows and count slices.
#[derive(Debug)]
pub struct Query {
    words: Vec<String>,
    phrase: String,
}

impl Query {
    /// Prepare a query with punctuation, case and repeated words folded as in the palette.
    ///
    /// # Errors
    /// Rejects an input above the query size budget.
    pub fn new(input: &str) -> Result<Self, Error> {
        if input.len() > MAX_QUERY_BYTES {
            return Err(Error::QueryLimit);
        }
        let normalized = index::normalize(input);
        let mut seen = HashSet::new();
        let words: Vec<_> = normalized
            .split_ascii_whitespace()
            .filter(|&word| seen.insert(word))
            .map(str::to_owned)
            .collect();
        let phrase = words.join(" ");
        Ok(Self { words, phrase })
    }
}

/// Prepare a replacement incrementally without touching the current catalogue.
#[derive(Default)]
pub struct Builder {
    rows: Vec<Row>,
    ids: HashSet<u32>,
    bytes: usize,
}

impl Builder {
    /// Validate and add a batch. Keep a failing builder private and discard it.
    ///
    /// # Errors
    /// Rejects excessive text or rows, and duplicate IDs.
    pub fn append(&mut self, rows: Vec<Row>) -> Result<(), Error> {
        if rows.len() > MAX_ROWS.saturating_sub(self.rows.len()) {
            return Err(Error::CatalogueLimit);
        }
        for row in rows {
            for field in [
                Some(row.text.as_str()),
                row.title.as_deref(),
                row.group.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                self.bytes = self.bytes.saturating_add(field.len());
                if field.len() > MAX_FIELD_BYTES || self.bytes > MAX_CATALOGUE_BYTES {
                    return Err(Error::CatalogueLimit);
                }
            }
            if !self.ids.insert(row.id) {
                return Err(Error::DuplicateId);
            }
            self.rows.push(row);
        }
        Ok(())
    }

    /// Consume the validated rows and publish one immutable catalogue.
    #[must_use]
    pub fn finish(self) -> Catalogue {
        Catalogue::from_rows(&self.rows)
    }
}

/// One immutable catalogue. A complete replacement may safely be built before publishing it.
pub struct Catalogue {
    index: index::Index,
    ids: Vec<u32>,
    visible: Vec<u32>,
    groups: Vec<u32>,
    group_count: usize,
    members: Vec<u32>,
}

impl Catalogue {
    /// Build from rows in display order.
    ///
    /// # Errors
    /// Rejects excessive text or rows, and duplicate IDs.
    pub fn build(rows: Vec<Row>) -> Result<Self, Error> {
        let mut builder = Builder::default();
        builder.append(rows)?;
        Ok(builder.finish())
    }

    /// Intern group keys separately from the packed search fields.
    fn from_rows(rows: &[Row]) -> Self {
        let mut names = HashMap::new();
        let mut counts = Vec::new();
        let mut groups: Vec<_> = rows
            .iter()
            .map(|row| {
                row.group.as_deref().map_or(u32::MAX, |name| {
                    let next = u32::try_from(names.len()).unwrap_or(u32::MAX);
                    let entry = *names.entry(name).or_insert_with(|| {
                        counts.push(0u32);
                        next
                    });
                    counts[entry as usize] += 1;
                    entry
                })
            })
            .collect();
        let members: Vec<_> = groups
            .iter_mut()
            .enumerate()
            .filter_map(|(at, group)| {
                if *group == u32::MAX || counts[*group as usize] < 2 {
                    *group = u32::MAX;
                    return None;
                }
                u32::try_from(at).ok()
            })
            .collect();
        if members.is_empty() {
            groups = Vec::new();
        }
        let index = index::build(
            rows.iter()
                .map(|row| (row.title.as_deref().unwrap_or_default(), row.text.as_str())),
        );
        let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
        let visible = rows
            .iter()
            .filter(|row| !row.query_only)
            .map(|row| row.id)
            .collect();
        Self {
            index,
            ids,
            visible,
            groups,
            group_count: names.len(),
            members,
        }
    }

    /// Number of entries scanned by a complete count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether the catalogue contains any entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Return a stable page. Counting all remaining matches is a separate operation.
    ///
    /// # Errors
    /// Rejects a zero or oversized window and an offset above the catalogue budget.
    pub fn window(
        &self,
        query: &Query,
        order: Order,
        offset: usize,
        limit: usize,
    ) -> Result<Window, Error> {
        if !(1..=MAX_WINDOW).contains(&limit) || offset > MAX_ROWS {
            return Err(Error::WindowLimit);
        }
        if query.words.is_empty() {
            return Ok(Window {
                ids: self
                    .visible
                    .iter()
                    .copied()
                    .skip(offset)
                    .take(limit)
                    .collect(),
                more: self.visible.len() > offset + limit,
            });
        }
        let take = self.len().min(offset + limit + 1);
        if take <= offset {
            return Ok(Window {
                ids: Vec::new(),
                more: false,
            });
        }
        let ranked = order == Order::Ranked;
        let found = if ranked && !self.members.is_empty() {
            self.grouped_prefix(query, take)
        } else {
            self.index.find(query, ranked, take, &[])
        };
        let more = found.len() > offset + limit;
        let ids = found
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|pos| self.ids[pos as usize])
            .collect();
        Ok(Window { ids, more })
    }

    /// Read a bounded set of matching rows per call, with no background work.
    #[must_use]
    pub fn count_chunk(&self, query: &Query, offset: usize, limit: usize) -> usize {
        let end = offset.saturating_add(limit.min(COUNT_CHUNK));
        if query.words.is_empty() {
            return end.min(self.visible.len()).saturating_sub(offset);
        }
        (offset..end.min(self.len()))
            .filter(|&at| {
                u32::try_from(at).is_ok_and(|id| index::matches_row(self.index.row(id), query))
            })
            .count()
    }

    /// A group takes the best rank of its matching titles. Unmatched siblings stay hidden.
    fn grouped_prefix(&self, query: &Query, take: usize) -> Vec<u32> {
        let mut ranks = vec![4; self.group_count];
        let found: Vec<_> = self
            .members
            .iter()
            .filter_map(|&id| {
                let group = self.groups[id as usize] as usize;
                let rank = index::rank(self.index.row(id), query)?;
                ranks[group] = ranks[group].min(rank);
                Some((id, group))
            })
            .collect();
        let mut buckets: [Vec<u32>; 5] = std::array::from_fn(|_| Vec::new());
        for (id, group) in found {
            let bucket = &mut buckets[ranks[group]];
            if bucket.len() < take {
                bucket.push(id);
            }
        }
        // Singletons can still use their posting lists, even in a catalogue
        // that has a handful of groups. Merge both orders by stable position.
        if self.members.len() != self.len() {
            for id in self.index.find(query, true, take, &self.groups) {
                if let Some(rank) = index::rank(self.index.row(id), query) {
                    buckets[rank].push(id);
                }
            }
            for bucket in &mut buckets {
                bucket.sort_unstable();
            }
        }
        buckets.into_iter().flatten().take(take).collect()
    }
}
