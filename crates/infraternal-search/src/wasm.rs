//! Bind the Rust catalogue to one browser worker through the approved WebAssembly binding.
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{Builder, Catalogue, Order, Query};
use wasm_bindgen::prelude::wasm_bindgen;

/// JSON from one detached worker batch is bounded before parsing it.
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// One published catalogue, with a staged replacement and the last submitted query.
#[wasm_bindgen]
pub struct BrowserCatalogue {
    active: Catalogue,
    staged: Option<Builder>,
    query: Option<Query>,
}

#[wasm_bindgen]
impl BrowserCatalogue {
    /// Open an empty catalogue on the worker's thread.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            active: Builder::default().finish(),
            staged: None,
            query: None,
        }
    }

    /// Start a new replacement. The published catalogue remains available until commit.
    pub fn begin_replace(&mut self) {
        self.staged = Some(Builder::default());
    }

    /// Parse and validate one replacement batch. A rejected batch drops the staging area.
    ///
    /// # Errors
    /// Rejects malformed or oversized data and invalid catalogue rows.
    pub fn append(&mut self, json: &str) -> Result<(), String> {
        let mut staged = self
            .staged
            .take()
            .ok_or("search replacement has not started")?;
        if json.len() > MAX_BATCH_BYTES {
            return Err("search batch is too large".into());
        }
        let batch = serde_json::from_str(json).map_err(|_| "invalid search batch")?;
        staged.append(batch).map_err(|error| error.to_string())?;
        self.staged = Some(staged);
        Ok(())
    }

    /// Drop any incomplete replacement.
    pub fn abort_replace(&mut self) {
        self.staged = None;
    }

    /// Atomically replace the ready catalogue.
    ///
    /// # Errors
    /// Rejects a commit with no valid staging area.
    pub fn commit(&mut self) -> Result<usize, String> {
        let staged = self
            .staged
            .take()
            .ok_or("search replacement has not started")?;
        self.active = staged.finish();
        self.query = None;
        Ok(self.active.len())
    }

    /// Return one bounded ranked or source-order page in a plain JSON envelope.
    ///
    /// # Errors
    /// Rejects invalid input or page bounds.
    pub fn window(
        &mut self,
        text: &str,
        ranked: bool,
        offset: usize,
        limit: usize,
    ) -> Result<String, String> {
        self.query = None;
        let query = Query::new(text).map_err(|error| error.to_string())?;
        let order = if ranked { Order::Ranked } else { Order::Source };
        let window = self
            .active
            .window(&query, order, offset, limit)
            .map_err(|error| error.to_string())?;
        self.query = Some(query);
        serde_json::to_string(&window).map_err(|error| error.to_string())
    }

    /// Advance the last query's count by a bounded slice with no scheduler in Rust.
    ///
    /// # Errors
    /// A window must have started a query on this catalogue.
    pub fn count(&self, offset: usize, limit: usize) -> Result<usize, String> {
        let query = self.query.as_ref().ok_or("search has not started")?;
        Ok(self.active.count_chunk(query, offset, limit))
    }
}

impl Default for BrowserCatalogue {
    fn default() -> Self {
        Self::new()
    }
}
