//! Native search handle for the Mac and iPhone client queues (D425).
// SPDX-License-Identifier: AGPL-3.0-only

use infraternal_search::{Builder, Catalogue, Order, Query};
use std::sync::{Mutex, MutexGuard};

/// A row in a client-owned catalogue. Swift retains display labels and actions.
#[derive(uniffi::Record)]
pub struct NativeSearchRow {
    /// Caller-assigned unique ID.
    pub id: u32,
    /// Label, aliases and keywords to match.
    pub text: String,
    /// Optional title used for ranking and matching.
    pub title: Option<String>,
    /// Optional shared rank key.
    pub group: Option<String>,
    /// Omit the row for empty queries.
    pub query_only: bool,
}

/// The opaque handle reports invalid input or failure to access its state.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NativeSearchError {
    /// The catalogue or query was rejected.
    #[error("{message}")]
    Input {
        /// User-facing reason from the shared engine.
        message: String,
    },
    /// The native handle could not acquire its state.
    #[error("search index could not be read")]
    Unavailable,
}

impl From<infraternal_search::Error> for NativeSearchError {
    fn from(error: infraternal_search::Error) -> Self {
        Self::Input {
            message: error.to_string(),
        }
    }
}

/// A bounded page and the generation that a later count must use.
#[derive(uniffi::Record)]
pub struct NativeSearchWindow {
    /// Stable row IDs in requested order.
    pub ids: Vec<u32>,
    /// Another page is available.
    pub more: bool,
    /// Identifies the current count.
    pub generation: u64,
    /// Total number of input rows, including those the query excludes.
    pub input_size: u32,
}

/// The catalogue and parsed query stay paired for every count slice.
struct State {
    catalogue: Catalogue,
    query: Option<Query>,
    generation: u64,
}

/// Own a catalogue per filter surface. Call this from the client's serial search queue.
#[derive(uniffi::Object)]
pub struct NativeSearchIndex {
    state: Mutex<State>,
}

impl NativeSearchIndex {
    /// The handle can move between queue threads. All mutable state is inside the lock.
    fn state(&self) -> Result<MutexGuard<'_, State>, NativeSearchError> {
        self.state
            .lock()
            .map_err(|_| NativeSearchError::Unavailable)
    }
}

#[uniffi::export]
impl NativeSearchIndex {
    /// Open an empty catalogue without scheduling any work.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Self {
        let state = State {
            catalogue: Builder::default().finish(),
            query: None,
            generation: 0,
        };
        Self {
            state: Mutex::new(state),
        }
    }

    /// Build and publish one replacement. A failed build preserves the old catalogue.
    ///
    /// # Errors
    /// Returns an input or native handle error.
    pub fn replace(&self, input: Vec<NativeSearchRow>) -> Result<(), NativeSearchError> {
        let next = Catalogue::build(
            input
                .into_iter()
                .map(|row| infraternal_search::Row {
                    id: row.id,
                    text: row.text,
                    title: row.title,
                    group: row.group,
                    query_only: row.query_only,
                })
                .collect(),
        )?;
        let mut state = self.state()?;
        state.catalogue = next;
        state.query = None;
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }

    /// Replace the active query and return its first or subsequent window.
    ///
    /// # Errors
    /// Returns an invalid query, window or native handle error.
    #[allow(clippy::needless_pass_by_value)] // UniFFI passes Swift strings by value.
    pub fn window(
        &self,
        text: String,
        ranked: bool,
        offset: u32,
        limit: u32,
    ) -> Result<NativeSearchWindow, NativeSearchError> {
        let query = Query::new(&text)?;
        let order = if ranked { Order::Ranked } else { Order::Source };
        let mut state = self.state()?;
        let window = state
            .catalogue
            .window(&query, order, offset as usize, limit as usize)?;
        state.generation = state.generation.wrapping_add(1);
        state.query = Some(query);
        Ok(NativeSearchWindow {
            ids: window.ids,
            more: window.more,
            generation: state.generation,
            input_size: u32::try_from(state.catalogue.len()).unwrap_or_default(),
        })
    }

    /// Count one bounded range. A superseded generation returns no count.
    ///
    /// # Errors
    /// Returns a native handle error.
    pub fn count_chunk(
        &self,
        generation: u64,
        offset: u32,
    ) -> Result<Option<u32>, NativeSearchError> {
        let state = self.state()?;
        if state.generation != generation {
            return Ok(None);
        }
        Ok(state.query.as_ref().map(|query| {
            let value = state.catalogue.count_chunk(
                query,
                offset as usize,
                infraternal_search::COUNT_CHUNK,
            );
            u32::try_from(value).unwrap_or_default()
        }))
    }

    /// Invalidate the current query without discarding its catalogue.
    ///
    /// # Errors
    /// Returns a native handle error.
    pub fn cancel(&self) -> Result<(), NativeSearchError> {
        let mut state = self.state()?;
        state.query = None;
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }
}

impl Default for NativeSearchIndex {
    fn default() -> Self {
        Self::new()
    }
}
