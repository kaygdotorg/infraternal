//! When someone last typed or attached a terminal, for the update quiet window (#211 S4, D251).
//!
//! D251 applies a staged update only "in a quiet window (the server is idle for a few
//! minutes: no typing, no attach in progress)". Activity is recorded with [`note`], and
//! the updater asks [`idle_for`] how long it has been since then.
//!
//! The server terminal relay used to call [`note`] on every typed frame and attach. It is
//! gone (#893, D422 as amended, D491). The owner chose (2026-12-12, #893: "Devices report")
//! that devices send a content-free `terminal.activity` flag instead, at most one per ten
//! seconds while someone types or attaches (contracts/wire.md); the link's actor calls
//! [`note`] for each one.
//!
//! **Frozen during a switch (J1085).** From the moment the server starts the D295
//! database copy until it execs the new release, the requests that write terminal rows
//! are refused ([`frozen`]): session permits, browser mesh leases and terminal ends.
//! Otherwise a row written after the copy would be rewound by an undo.
//!
//! **Cost.** [`note`] reads the coarse monotonic clock (a vDSO read with no system call,
//! a few nanoseconds) and does one relaxed atomic store. Nothing waits on it and nothing
//! is allocated.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(any(feature = "release", test))]
use std::time::Duration;

/// Set while an update switch is between its database copy and its exec.
static FROZEN: AtomicBool = AtomicBool::new(false);

/// Refuse (or admit again) the terminal-row writes for an update switch.
#[cfg(any(feature = "release", test))]
pub(crate) fn freeze(frozen: bool) {
    FROZEN.store(frozen, Ordering::Relaxed);
}

/// Whether terminal-row writes must be refused now (see the module docs).
#[must_use]
pub(crate) fn frozen() -> bool {
    FROZEN.load(Ordering::Relaxed)
}

/// The coarse monotonic second of the last terminal input or attach; 0 means none yet.
static LAST: AtomicU64 = AtomicU64::new(0);

/// The coarse monotonic clock in whole seconds (never 0, so 0 can mean "never").
fn seconds() -> u64 {
    #[cfg(target_os = "linux")]
    let clock = nix::time::ClockId::CLOCK_MONOTONIC_COARSE;
    #[cfg(not(target_os = "linux"))]
    let clock = nix::time::ClockId::CLOCK_MONOTONIC;
    nix::time::clock_gettime(clock)
        .ok()
        .and_then(|now| u64::try_from(now.tv_sec()).ok())
        .unwrap_or(0)
        .max(1)
}

/// Record terminal activity now: a device says someone typed or attached.
pub(crate) fn note() {
    LAST.store(seconds(), Ordering::Relaxed);
}

/// Forget all activity, as if nothing was noted since the clock started, so a test can see
/// a later [`note`] move [`idle_for`] back to zero.
#[cfg(test)]
pub(crate) fn forget_for_test() {
    LAST.store(0, Ordering::Relaxed);
}

/// How long the server has been quiet: the time since the last [`note`], or since the
/// process started its clock when nothing was noted yet.
#[cfg(any(feature = "release", test))]
#[must_use]
pub(crate) fn idle_for() -> Duration {
    let last = LAST.load(Ordering::Relaxed);
    Duration::from_secs(seconds().saturating_sub(last))
}

/// Unit checks for the quiet-window clock.
#[cfg(test)]
mod tests {
    use super::*;

    /// A note resets the idle time to (about) zero; without new notes it only grows.
    #[test]
    fn a_note_resets_the_idle_time() {
        note();
        assert!(idle_for() <= Duration::from_secs(1));
        let first = idle_for();
        assert!(idle_for() >= first);
    }

    /// The switch freeze is on only between `freeze(true)` and `freeze(false)`.
    #[test]
    fn the_switch_freeze_turns_on_and_off() {
        assert!(!frozen());
        freeze(true);
        assert!(frozen());
        freeze(false);
        assert!(!frozen());
    }
}
