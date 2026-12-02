//! Advance a ranked or source-order window in short, cancellable steps.
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{
    Catalogue, Error, MAX_ROWS, MAX_WINDOW, Order, Query, Window, first, hint::HINT_ROWS, index,
};

/// Bound the number of rows examined by a visible window step.
pub const WINDOW_CHUNK: usize = 256;
/// Bound text examined in a step, even with long titles and descriptions.
pub(super) const STEP_BYTES: usize = 16 * 1024;
/// Signature checks let one bounded slice reject many blocks without decoding rows.
const SKIP_ROWS: usize = HINT_ROWS * 1024;
/// Five existing palette ranks, followed by a marker for no match.
const MISSED: u8 = 5;

/// Each pass advances in source order and can stop between blocks of rows.
#[derive(PartialEq, Eq)]
enum Phase {
    Source,
    Small,
    Rank,
    Promote,
    Collect,
}

/// Query state, with one byte per input and per group for ranked windows.
pub struct WindowScan {
    query: Query,
    phase: Phase,
    cursor: usize,
    ranks: Vec<u8>,
    group_ranks: Vec<u8>,
    counts: [usize; MISSED as usize],
    skip: [usize; MISSED as usize],
    remaining: [usize; MISSED as usize],
    results: [Vec<u32>; MISSED as usize],
    offset: usize,
    limit: usize,
    matched: usize,
    more: bool,
    total: Option<usize>,
    best_possible: u8,
    tried_title: bool,
}

impl WindowScan {
    /// Start a window against the given catalogue.
    ///
    /// # Errors
    /// Rejects bounds outside the public window limits.
    pub fn new(
        catalogue: &Catalogue,
        query: Query,
        order: Order,
        offset: usize,
        limit: usize,
    ) -> Result<Self, Error> {
        if !(1..=MAX_WINDOW).contains(&limit) || offset > MAX_ROWS {
            return Err(Error::WindowLimit);
        }
        let ranked = order == Order::Ranked && !query.words.is_empty();
        let total = query.words.is_empty().then_some(catalogue.visible);
        let small = ranked && offset + limit <= MAX_WINDOW;
        Ok(Self {
            query,
            phase: if small {
                Phase::Small
            } else if ranked {
                Phase::Rank
            } else {
                Phase::Source
            },
            cursor: 0,
            ranks: Vec::new(),
            group_ranks: if ranked {
                vec![MISSED; catalogue.group_count]
            } else {
                Vec::new()
            },
            counts: [0; MISSED as usize],
            skip: [0; MISSED as usize],
            remaining: [0; MISSED as usize],
            results: std::array::from_fn(|_| Vec::new()),
            offset,
            limit,
            matched: 0,
            more: false,
            total,
            best_possible: 0,
            tried_title: false,
        })
    }

    /// Read one bounded slice, then yield to the caller. Give this scan the same catalogue on every call.
    #[must_use]
    pub fn step(&mut self, catalogue: &Catalogue) -> Option<Window> {
        if self.phase == Phase::Small && !self.tried_title {
            self.tried_title = true;
            if let Some(window) =
                first::title_window(catalogue, &self.query, self.offset, self.limit)
            {
                return Some(window);
            }
            let (exact, prefix) = catalogue.title_tiers(&self.query.phrase);
            self.best_possible = if !exact.is_empty() {
                0
            } else if prefix {
                1
            } else if catalogue.may_match_exact_title(&self.query) {
                2
            } else {
                3
            };
            // Keep the speculative title probe separate from the next matching slice.
            return None;
        }
        let end = self.cursor.saturating_add(SKIP_ROWS).min(catalogue.len());
        let mut work = 0;
        let mut examined = 0;
        while self.cursor < end && examined < WINDOW_CHUNK {
            let at = self.cursor;
            if at.is_multiple_of(HINT_ROWS)
                && matches!(self.phase, Phase::Source | Phase::Small)
                && !catalogue.may_match(at, &self.query)
            {
                self.cursor = Catalogue::next_hint(at).min(catalogue.len());
                continue;
            }
            examined += 1;
            let entry = catalogue.entry(at);
            work += index::match_work(entry.fields, &self.query);
            self.cursor += 1;
            match self.phase {
                Phase::Source => {
                    let hit = if self.query.words.is_empty() {
                        entry.visible
                    } else {
                        index::matches_row(entry.fields, &self.query)
                    };
                    if hit {
                        self.matched += 1;
                        if self.matched > self.offset + self.limit {
                            self.more = true;
                            return Some(self.take_window());
                        }
                        if self.matched > self.offset {
                            self.results[0].push(entry.id);
                        }
                    }
                }
                Phase::Small => {
                    if let Some(rank) = index::rank(entry.fields, &self.query) {
                        let rank = u8::try_from(rank).unwrap_or(MISSED);
                        let Some(rank) = self.small_rank(catalogue, entry.group, rank, &mut work)
                        else {
                            self.begin_general_scan();
                            return None;
                        };
                        self.matched += 1;
                        let bucket = &mut self.results[usize::from(rank)];
                        if bucket.len() <= self.offset + self.limit {
                            bucket.push(entry.id);
                        }
                        if rank == self.best_possible && bucket.len() > self.offset + self.limit {
                            return Some(self.finish_small());
                        }
                    }
                }
                Phase::Rank => {
                    let rank = index::rank(entry.fields, &self.query)
                        .and_then(|rank| u8::try_from(rank).ok())
                        .unwrap_or(MISSED);
                    self.ranks.push(rank);
                    if rank != MISSED {
                        self.matched += 1;
                        if let Some(group) = entry.group {
                            self.group_ranks[group] = self.group_ranks[group].min(rank);
                        }
                        if self.group_ranks.is_empty() {
                            self.counts[usize::from(rank)] += 1;
                        }
                        // A complete rank-zero prefix in source order cannot be displaced.
                        if self.group_ranks.is_empty() && rank == 0 && self.offset < MAX_WINDOW {
                            let number = self.counts[0];
                            if number > self.offset + self.limit {
                                self.more = true;
                                return Some(self.take_window());
                            }
                            if number > self.offset {
                                self.results[0].push(entry.id);
                            }
                        }
                    }
                }
                Phase::Promote => {
                    let rank = &mut self.ranks[at];
                    if *rank != MISSED {
                        *rank = entry.group.map_or(*rank, |group| self.group_ranks[group]);
                        self.counts[usize::from(*rank)] += 1;
                    }
                }
                Phase::Collect => {
                    let rank = usize::from(self.ranks[at]);
                    if rank < self.counts.len() {
                        if self.skip[rank] != 0 {
                            self.skip[rank] -= 1;
                        } else if self.remaining[rank] != 0 {
                            self.remaining[rank] -= 1;
                            self.results[rank].push(entry.id);
                            if self.remaining.iter().all(|&number| number == 0) {
                                return Some(self.take_window());
                            }
                        }
                    }
                }
            }
            if work >= STEP_BYTES
                && matches!(self.phase, Phase::Source | Phase::Small | Phase::Rank)
            {
                break;
            }
        }

        if self.cursor < catalogue.len() {
            return None;
        }
        match self.phase {
            Phase::Source => {
                self.total = Some(self.matched);
                Some(self.take_window())
            }
            Phase::Collect => Some(self.take_window()),
            Phase::Small => {
                self.total = Some(self.matched);
                Some(self.finish_small())
            }
            Phase::Rank if !self.group_ranks.is_empty() => {
                self.total = Some(self.matched);
                self.phase = Phase::Promote;
                self.cursor = 0;
                None
            }
            Phase::Rank | Phase::Promote => {
                self.total = Some(self.matched);
                self.more = self.matched > self.offset + self.limit;
                self.prepare_collection();
                if self.remaining.iter().all(|&count| count == 0) {
                    Some(self.take_window())
                } else {
                    None
                }
            }
        }
    }

    /// A complete matching pass already has the exact count.
    #[must_use]
    pub fn total(&self) -> Option<usize> {
        self.total
    }

    /// Turn the requested offset into per-rank skip counts. No result array grows with the offset.
    fn prepare_collection(&mut self) {
        self.results[0].clear();
        let mut skip = self.offset;
        let mut take = self.limit;
        for rank in 0..self.counts.len() {
            self.skip[rank] = skip.min(self.counts[rank]);
            skip -= self.skip[rank];
            self.remaining[rank] = (self.counts[rank] - self.skip[rank]).min(take);
            take -= self.remaining[rank];
        }
        self.phase = Phase::Collect;
        self.cursor = 0;
    }

    /// Check a small group's best rank once during a first-page pass.
    fn small_rank(
        &mut self,
        catalogue: &Catalogue,
        group: Option<usize>,
        mut rank: u8,
        work: &mut usize,
    ) -> Option<u8> {
        let Some(group) = group else {
            return Some(rank);
        };
        // This row proves the group's best rank without visiting its siblings.
        if rank == self.best_possible {
            self.group_ranks[group] = rank;
            return Some(rank);
        }
        if self.group_ranks[group] != MISSED {
            return Some(self.group_ranks[group]);
        }
        let members = catalogue.group(group);
        if members.len() > first::FAST_GROUP {
            return None;
        }
        let mut group_work = 0;
        for &member in members {
            if rank == self.best_possible {
                break;
            }
            let row = catalogue.entry(member as usize).fields;
            group_work += index::match_work(row, &self.query);
            if group_work > STEP_BYTES {
                return None;
            }
            let candidate = index::rank(row, &self.query)
                .and_then(|value| u8::try_from(value).ok())
                .unwrap_or(MISSED);
            rank = rank.min(candidate);
        }
        *work += group_work;
        self.group_ranks[group] = rank;
        Some(rank)
    }

    /// Large groups and long text can use the general bounded pass.
    fn begin_general_scan(&mut self) {
        self.phase = Phase::Rank;
        self.cursor = 0;
        self.matched = 0;
        self.group_ranks.fill(MISSED);
        self.counts.fill(0);
        for bucket in &mut self.results {
            bucket.clear();
        }
    }

    /// Merge only the small retained prefixes of each rank.
    fn finish_small(&mut self) -> Window {
        let ids = self
            .results
            .iter_mut()
            .flat_map(std::mem::take)
            .skip(self.offset)
            .take(self.limit)
            .collect();
        Window {
            ids,
            more: self.matched > self.offset + self.limit,
        }
    }

    /// Move only the bounded result IDs into the caller's reply.
    fn take_window(&mut self) -> Window {
        Window {
            ids: self.results.iter_mut().flat_map(std::mem::take).collect(),
            more: self.more,
        }
    }
}

impl Catalogue {
    /// Run a window to completion for synchronous callers. UI queues should call `WindowScan::step`.
    ///
    /// # Errors
    /// Rejects invalid offset and limit.
    pub fn window(
        &self,
        query: &Query,
        order: Order,
        offset: usize,
        limit: usize,
    ) -> Result<Window, Error> {
        let mut scan = WindowScan::new(self, query.clone(), order, offset, limit)?;
        loop {
            if let Some(result) = scan.step(self) {
                return Ok(result);
            }
        }
    }
}
