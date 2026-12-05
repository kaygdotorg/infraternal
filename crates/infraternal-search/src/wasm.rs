//! Bind the Rust catalogue to one browser worker through the approved WebAssembly binding.
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{Builder, Catalogue, Order, Query, Window, WindowScan};
use wasm_bindgen::prelude::wasm_bindgen;

/// JSON from one detached worker batch is bounded before parsing it.
const MAX_BATCH_BYTES: usize = 256 * 1024;

/// The worker can reuse a total only if the scan examined every row.
#[derive(serde::Serialize)]
struct BrowserWindow {
    #[serde(flatten)]
    result: Window,
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<usize>,
}

/// A count command yields its actual cursor so the adapter can resume without skipped rows.
#[derive(serde::Serialize)]
struct BrowserCount {
    matches: usize,
    next: usize,
}

/// One published catalogue, with a staged replacement and the last submitted query.
#[wasm_bindgen]
pub struct BrowserCatalogue {
    active: Catalogue,
    staged: Option<Builder>,
    query: Option<Query>,
    scan: Option<WindowScan>,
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
            scan: None,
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
        let batch: Vec<crate::Row> =
            serde_json::from_str(json).map_err(|_| "invalid search batch")?;
        staged.append(batch).map_err(|error| error.to_string())?;
        self.staged = Some(staged);
        Ok(())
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
        self.scan = None;
        Ok(self.active.len())
    }

    /// Begin a new window, discarding the previous query and its partial results.
    ///
    /// # Errors
    /// Rejects invalid input or page bounds.
    pub fn begin_window(
        &mut self,
        text: &str,
        ranked: bool,
        offset: usize,
        limit: usize,
    ) -> Result<(), String> {
        self.scan = None;
        self.query = None;
        let query = Query::new(text).map_err(|error| error.to_string())?;
        let order = if ranked { Order::Ranked } else { Order::Source };
        let scan = WindowScan::new(&self.active, query.clone(), order, offset, limit)
            .map_err(|error| error.to_string())?;
        self.query = Some(query);
        self.scan = Some(scan);
        Ok(())
    }

    /// Run one short step. None means the caller can schedule a newer query before continuing.
    ///
    /// # Errors
    /// Rejects a step without an active window.
    pub fn window_step(&mut self) -> Result<Option<String>, String> {
        let scan = self.scan.as_mut().ok_or("search window has not started")?;
        let Some(result) = scan.step(&self.active) else {
            return Ok(None);
        };
        let total = scan.total();
        self.scan = None;
        serde_json::to_string(&BrowserWindow { result, total })
            .map(Some)
            .map_err(|error| error.to_string())
    }

    /// Advance the last query's count by a bounded slice with no scheduler in Rust.
    ///
    /// # Errors
    /// A window must have started a query on this catalogue.
    pub fn count_step(&self, offset: usize) -> Result<String, String> {
        let query = self.query.as_ref().ok_or("search has not started")?;
        let (matches, next) = self.active.count_step(query, offset);
        serde_json::to_string(&BrowserCount { matches, next }).map_err(|error| error.to_string())
    }
}

impl Default for BrowserCatalogue {
    /// Open an empty catalogue.
    fn default() -> Self {
        Self::new()
    }
}
