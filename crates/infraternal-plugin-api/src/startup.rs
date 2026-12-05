//! When each step of this process's start first happened, for the status output (#580).
//!
//! The program calls [`begin`] first thing in `main`. Each step then calls [`mark`] where
//! it happens. Only the first time counts, and a step costs one clock reading and one
//! atomic write, so a mark may sit on a path that runs again later. [`report`] gives each
//! step reached in milliseconds since `begin`: a slow start shows where its time went,
//! on the machine where it was slow.

use serde_json::{Map, Value, json};
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// One step of the start. The order here is the order of the report, which is roughly
/// the order in which the steps happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The mesh node starts to restore itself from its saved state.
    MeshRestore,
    /// The first dial of the server link begins.
    ServerDial,
    /// A tunnel interface is asked for (from the helper, in user mode).
    TunnelAsked,
    /// The tunnel interface is open.
    TunnelOpen,
    /// The packet engine runs, with its UDP port bound.
    EngineStarted,
    /// The saved set of relayed peers has been read.
    RelaySetRead,
    /// The helper that reports sleep, wake and path changes has been started.
    PowerHelper,
    /// The mesh node's restore is done.
    MeshRestored,
    /// The first name lookup was asked.
    LookupAsked,
    /// The first name lookup was answered.
    LookupAnswered,
    /// The relay paths are being started.
    RelayStart,
    /// The first datagram to a relay is about to leave.
    RelayConnect,
    /// The first mesh peer answered a handshake.
    FirstPeer,
}

/// Every step with its name in the report.
const STEPS: [(Step, &str); 13] = [
    (Step::MeshRestore, "mesh_restore"),
    (Step::ServerDial, "server_dial"),
    (Step::TunnelAsked, "tunnel_asked"),
    (Step::TunnelOpen, "tunnel_open"),
    (Step::EngineStarted, "engine_started"),
    (Step::RelaySetRead, "relay_set_read"),
    (Step::PowerHelper, "power_helper"),
    (Step::MeshRestored, "mesh_restored"),
    (Step::LookupAsked, "lookup_asked"),
    (Step::LookupAnswered, "lookup_answered"),
    (Step::RelayStart, "relay_start"),
    (Step::RelayConnect, "relay_connect"),
    (Step::FirstPeer, "first_peer"),
];

/// The times of one start.
struct Timeline {
    /// The start, on both clocks: the wall clock lets another process place it.
    base: OnceLock<(Instant, u64)>,
    /// Per step, microseconds since the start plus one; zero until it is reached.
    marks: [AtomicU64; STEPS.len()],
}

impl Timeline {
    /// A timeline that has not begun.
    const fn new() -> Self {
        Self {
            base: OnceLock::new(),
            marks: [const { AtomicU64::new(0) }; STEPS.len()],
        }
    }

    /// The process starts now, unless it already did.
    fn begin(&self) {
        self.base.get_or_init(|| {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let millis = u64::try_from(wall.as_millis()).unwrap_or(u64::MAX);
            (Instant::now(), millis)
        });
    }

    /// `step` happens now; only its first time is kept. Nothing before [`Self::begin`].
    fn mark(&self, step: Step) {
        let Some((began, _)) = self.base.get() else {
            return;
        };
        let at = u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX - 1);
        // A step already reached stays as it is.
        let _ = self.marks[step as usize].compare_exchange(
            0,
            at.saturating_add(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    /// The start in Unix milliseconds and each step reached, in milliseconds since it.
    fn report(&self) -> Option<Value> {
        let (_, began) = self.base.get()?;
        let mut steps = Map::new();
        for (step, name) in STEPS {
            let at = self.marks[step as usize].load(Ordering::Relaxed);
            if at > 0 {
                // Tenths of a millisecond are as much as the report needs.
                let tenths = u32::try_from((at - 1) / 100).unwrap_or(u32::MAX);
                steps.insert(name.to_owned(), json!(f64::from(tenths) / 10.0));
            }
        }
        Some(json!({"began_unix_ms": began, "steps_ms": steps}))
    }
}

/// This process's start.
static PROCESS: Timeline = Timeline::new();

/// Call first thing in `main`.
pub fn begin() {
    PROCESS.begin();
}

/// `step` happens now. Cheap enough for any path; only the first time counts.
pub fn mark(step: Step) {
    PROCESS.mark(step);
}

/// The start's timeline, or `None` in a process that never called [`begin`].
#[must_use]
pub fn report() -> Option<Value> {
    PROCESS.report()
}

#[cfg(test)]
mod tests {
    //! A timeline of its own, so tests do not share the process's.
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Every step has its place in the table, under a name of its own.
    #[test]
    fn the_table_lists_each_step_at_its_own_index() {
        for (index, (step, name)) in STEPS.iter().enumerate() {
            assert_eq!(*step as usize, index, "{name}");
            assert_eq!(STEPS.iter().filter(|(_, other)| other == name).count(), 1);
        }
    }

    /// Only the first time of a step is kept, and nothing before the start.
    #[test]
    fn a_step_keeps_its_first_time() {
        let timeline = Timeline::new();
        timeline.mark(Step::LookupAsked);
        assert_eq!(timeline.report(), None);
        timeline.begin();
        timeline.mark(Step::TunnelOpen);
        let first = timeline.report().unwrap();
        // sleep: so that a second time would differ.
        std::thread::sleep(std::time::Duration::from_millis(2));
        timeline.mark(Step::TunnelOpen);
        timeline.begin();
        assert_eq!(timeline.report().unwrap(), first);
        let steps = first["steps_ms"].as_object().unwrap();
        assert_eq!(steps.keys().collect::<Vec<_>>(), ["tunnel_open"]);
        assert!(first["began_unix_ms"].as_u64().unwrap() > 0);
    }
}
