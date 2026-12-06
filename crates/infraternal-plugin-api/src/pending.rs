//! Bounds connections from peers that have not proven who they are [D214], #221, #580.
//!
//! Every listener of the infraternal agent holds one [`PendingBound`]. It takes
//! a [`PendingSlot`] when it accepts a connection, closes the connection at once
//! when none is free, and drops the slot as soon as the peer authenticates.
//! The bound protects descriptors and handshake memory against a peer with no
//! credential. It is not a limit on sessions.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};

/// Held slots in total, and for each source address.
type Counts = (usize, HashMap<IpAddr, usize>);

/// Counts of unauthenticated connections, in total and per source.
#[derive(Clone, Debug)]
pub struct PendingBound {
    counts: Arc<Mutex<Counts>>,
    per_source: usize,
    total: usize,
}

/// One held unauthenticated slot; dropping it gives the slot back.
#[derive(Debug)]
pub struct PendingSlot {
    counts: Arc<Mutex<Counts>>,
    source: IpAddr,
}

impl PendingBound {
    /// A bound of `total` unauthenticated connections, `per_source` of them from
    /// any one address.
    #[must_use]
    pub fn new(per_source: usize, total: usize) -> Self {
        Self {
            counts: Arc::default(),
            per_source,
            total,
        }
    }

    /// Take a slot for a new connection from `source`, or `None` over a bound.
    #[must_use]
    pub fn admit(&self, source: IpAddr) -> Option<PendingSlot> {
        let mut counts = self.counts.lock().ok()?;
        let (total, by_source) = &mut *counts;
        let held = by_source.get(&source).copied().unwrap_or(0);
        if *total >= self.total || held >= self.per_source {
            return None;
        }
        by_source.insert(source, held + 1);
        *total += 1;
        Some(PendingSlot {
            counts: Arc::clone(&self.counts),
            source,
        })
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.counts.lock() {
            let (total, by_source) = &mut *counts;
            *total = total.saturating_sub(1);
            if let Some(count) = by_source.get_mut(&self.source) {
                *count -= 1;
                if *count == 0 {
                    by_source.remove(&self.source);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The bound holds per source and in total, and gives slots back.
    use super::PendingBound;
    use std::net::IpAddr;

    /// Slots are bounded per source and in total and returned.
    #[test]
    fn slots_are_bounded_per_source_and_in_total_and_returned() {
        let bound = PendingBound::new(2, 3);
        let a: IpAddr = [10, 254, 0, 7].into();
        let b: IpAddr = [10, 254, 0, 8].into();
        let first = bound.admit(a);
        let second = bound.admit(a);
        assert!(first.is_some() && second.is_some());
        assert!(bound.admit(a).is_none(), "the source bound holds");
        let third = bound.admit(b);
        assert!(third.is_some());
        assert!(bound.admit(b).is_none(), "the total bound holds");
        drop(first);
        assert!(bound.admit(b).is_some(), "a dropped slot is free again");
    }
}
