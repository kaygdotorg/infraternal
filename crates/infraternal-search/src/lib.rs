//! D425 catalogue indexing, matching and ranked windows shared by native clients and the web.
// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::HashSet, fmt};

/// Normalized text matching and palette ranks.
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
pub const COUNT_CHUNK: usize = 128;
/// Maximum UTF-8 bytes a single catalogue field can contain.
const MAX_FIELD_BYTES: usize = 4096;
/// Bounds the incoming text for one catalogue.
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
    /// A replacement would exceed the packed index and staging budget.
    MemoryLimit,
    /// Two rows use the same stable ID.
    DuplicateId,
    /// The query exceeds the keystroke budget.
    QueryLimit,
    /// The requested window is outside the supported bounds.
    WindowLimit,
}

impl fmt::Display for Error {
    /// Explain why the input was refused.
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::CatalogueLimit => "search catalogue is too large",
            Self::MemoryLimit => "search catalogue exceeds its memory budget",
            Self::DuplicateId => "search catalogue contains a duplicate row ID",
            Self::QueryLimit => "search query is too long",
            Self::WindowLimit => "search window is out of bounds",
        })
    }
}

impl std::error::Error for Error {}

/// One normalized input. Reuse it across result windows and count slices.
#[derive(Clone, Debug)]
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

/// Small windows that can finish from the top title ranks.
mod first;

/// Fast, conservative block signatures for sparse queries.
mod hint;

/// Bounded packed rows and catalogue construction.
mod storage;
pub use storage::{Builder, Catalogue};

/// Resumable ranked and source-order windows.
mod window;
pub use window::{WINDOW_CHUNK, WindowScan};
