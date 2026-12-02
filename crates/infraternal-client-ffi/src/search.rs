//! Native search handle for the Mac and iPhone client queues (D425).
// SPDX-License-Identifier: AGPL-3.0-only

use infraternal_search::{Builder, Catalogue, Order, Query, Window, WindowScan};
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
    /// A replacement is already being built for this handle.
    #[error("search catalogue replacement is already in progress")]
    Busy,
}

impl From<infraternal_search::Error> for NativeSearchError {
    /// Preserve the shared input error description across the native boundary.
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
    /// Advance by this many rows between count calls.
    pub count_stride: u32,
}

/// The caller can reschedule a pending scan and stop a retired scan.
#[derive(uniffi::Enum)]
pub enum NativeSearchStep {
    /// The same generation has more input to examine.
    Pending,
    /// That generation has been cancelled, replaced or already delivered.
    Retired,
    /// The requested page is complete.
    Ready {
        /// Complete window and its count generation.
        window: NativeSearchWindow,
    },
}

/// The catalogue and parsed query stay paired for every count slice.
struct State {
    catalogue: Catalogue,
    query: Option<Query>,
    scan: Option<WindowScan>,
    generation: u64,
}

/// Own a catalogue per filter surface. Call this from the client's serial search queue.
#[derive(uniffi::Object)]
pub struct NativeSearchIndex {
    state: Mutex<State>,
    build: Mutex<()>,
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
            scan: None,
            generation: 0,
        };
        Self {
            state: Mutex::new(state),
            build: Mutex::new(()),
        }
    }

    /// Build and publish one replacement. A failed build preserves the old catalogue.
    ///
    /// # Errors
    /// Returns an input or native handle error. Refuses a concurrent replacement.
    pub fn replace(&self, input: Vec<NativeSearchRow>) -> Result<(), NativeSearchError> {
        let _build = self.build.try_lock().map_err(|_| NativeSearchError::Busy)?;
        let mut next = Builder::default();
        next.append(input.into_iter().map(|row| infraternal_search::Row {
            id: row.id,
            text: row.text,
            title: row.title,
            group: row.group,
            query_only: row.query_only,
        }))?;
        let mut state = self.state()?;
        state.catalogue = next.finish();
        state.query = None;
        state.scan = None;
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }

    /// Replace the active query and return its first or subsequent window.
    ///
    /// # Errors
    /// Returns an invalid query, window or native handle error.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes Swift strings by value"
    )]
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
        state.scan = None;
        Ok(state.native_window(window))
    }

    /// Begin a cancellable query on the native search queue.
    ///
    /// # Errors
    /// Returns an input or native handle error.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes Swift strings by value"
    )]
    pub fn begin_window(
        &self,
        text: String,
        ranked: bool,
        offset: u32,
        limit: u32,
    ) -> Result<u64, NativeSearchError> {
        let query = Query::new(&text)?;
        let mut state = self.state()?;
        let order = if ranked { Order::Ranked } else { Order::Source };
        state.scan = Some(WindowScan::new(
            &state.catalogue,
            query.clone(),
            order,
            offset as usize,
            limit as usize,
        )?);
        state.query = Some(query);
        state.generation = state.generation.wrapping_add(1);
        Ok(state.generation)
    }

    /// Advance one step. A retired generation needs no more work.
    ///
    /// # Errors
    /// Returns a native handle error.
    pub fn step_window(&self, generation: u64) -> Result<NativeSearchStep, NativeSearchError> {
        let mut guard = self.state()?;
        let state = &mut *guard;
        if state.generation != generation {
            return Ok(NativeSearchStep::Retired);
        }
        let Some(scan) = &mut state.scan else {
            return Ok(NativeSearchStep::Retired);
        };
        let Some(window) = scan.step(&state.catalogue) else {
            return Ok(NativeSearchStep::Pending);
        };
        state.scan = None;
        Ok(NativeSearchStep::Ready {
            window: state.native_window(window),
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
        state.scan = None;
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }
}

impl State {
    /// Attach count information for the snapshot that produced this page.
    fn native_window(&self, window: Window) -> NativeSearchWindow {
        NativeSearchWindow {
            ids: window.ids,
            more: window.more,
            generation: self.generation,
            input_size: u32::try_from(self.catalogue.len()).unwrap_or_default(),
            count_stride: u32::try_from(infraternal_search::COUNT_CHUNK).unwrap_or_default(),
        }
    }
}

impl Default for NativeSearchIndex {
    /// Open an empty native index.
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "known fixture and generation replies")]
mod tests {
    //! Native replacement and cancellation boundaries.

    use super::*;

    /// A rejected snapshot preserves results and a newer query retires the old generation.
    #[test]
    fn rejected_replacement_and_stale_generation() {
        let handle = NativeSearchIndex::new();
        let row = || NativeSearchRow {
            id: 7,
            text: "mesh".into(),
            title: None,
            group: None,
            query_only: false,
        };
        handle.replace(vec![row()]).unwrap();
        let old = handle.begin_window("mesh".into(), true, 0, 24).unwrap();
        assert!(matches!(
            handle.step_window(old).unwrap(),
            NativeSearchStep::Pending
        ));
        assert!(matches!(
            handle.step_window(old).unwrap(),
            NativeSearchStep::Ready { .. }
        ));
        assert!(handle.replace(vec![row(), row()]).is_err());
        assert_eq!(handle.count_chunk(old, 0).unwrap(), Some(1));
        let page = handle.window("mesh".into(), true, 0, 24).unwrap();
        assert_eq!(page.ids, [7]);
        assert!(matches!(
            handle.step_window(old).unwrap(),
            NativeSearchStep::Retired
        ));
        assert!(handle.count_chunk(old, 0).unwrap().is_none());
        handle.cancel().unwrap();
        assert!(handle.count_chunk(page.generation, 0).unwrap().is_none());
    }
}
