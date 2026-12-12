//! Marks that someone typed or attached a terminal on this device, so the
//! control loop can tell the server, without saying what, that the device is in
//! use (#893, D251, D422 as amended, D491; owner answer 2026-12-12, "Devices
//! report"; contracts/wire.md, `terminal.activity`).
//!
//! The server uses the flag only for its update quiet window: an automatic
//! update waits until nobody has typed or attached for the owner's quiet
//! minutes (one at least). The relay calls [`mark`] on non-empty input and when
//! an attachment starts. At most once per [`FLAG_INTERVAL_SECONDS`] a mark wakes
//! the control loop through [`due`], and the loop sends one flag. Nothing runs
//! while nobody types: there is no timer (D81).
//!
//! **Cost per keystroke.** One coarse monotonic clock read (a vDSO read, no
//! system call on Linux) and one relaxed atomic load. Only the first mark after
//! an interval also does a compare-and-swap and a wake.
//!
//! **What the server learns.** Per device, when each burst of typing or an
//! attach began: the first mark after a gap of [`FLAG_INTERVAL_SECONDS`] or more
//! is sent at once. A longer gap between flags tells it that nobody typed. No
//! session, account, key count or content (contracts/wire.md,
//! `terminal.activity`).
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Notify;

/// The shortest gap between two flags. Far below the one-minute minimum quiet
/// window, so an update never starts while someone types, and few enough flags
/// (at most six a minute) that they cost nothing on the link.
pub(crate) const FLAG_INTERVAL_SECONDS: u64 = 10;

/// When a flag last became due, and the wake for the control loop.
struct Activity {
    /// Coarse monotonic second of the last due flag; 0 means never.
    last: AtomicU64,
    /// Woken once per due flag; a wake with no waiter is kept for the next one.
    due: Notify,
}

impl Activity {
    /// No flag due yet.
    const fn new() -> Self {
        Self {
            last: AtomicU64::new(0),
            due: Notify::const_new(),
        }
    }

    /// Mark activity at `now` (a nonzero monotonic second). True when this mark
    /// made a flag due; marks inside the interval only cost the load.
    fn mark_at(&self, now: u64) -> bool {
        let last = self.last.load(Ordering::Relaxed);
        if last != 0 && now < last.saturating_add(FLAG_INTERVAL_SECONDS) {
            return false;
        }
        // Several relays may mark at once; only the one that moves the stamp wakes.
        if self
            .last
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        self.due.notify_one();
        true
    }
}

/// The device's one activity stamp, shared by every relay in this process.
#[cfg(not(test))]
static ACTIVITY: Activity = Activity::new();

/// The activity stamp for this process.
#[cfg(not(test))]
fn activity() -> &'static Activity {
    &ACTIVITY
}

// Test binaries run many daemons side by side, one per test thread. A shared
// stamp would let one test's typing wake another test's control loop and put an
// unexpected flag in the frames it checks, so each test thread gets its own.
#[cfg(test)]
thread_local! {
    static ACTIVITY: &'static Activity = Box::leak(Box::new(Activity::new()));
}

/// The activity stamp for this test thread (see above).
#[cfg(test)]
fn activity() -> &'static Activity {
    ACTIVITY.with(|activity| *activity)
}

/// The coarse monotonic clock in whole seconds, never 0 (0 means "never").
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

/// Someone typed into, or attached, a terminal on this device now.
pub(crate) fn mark() {
    activity().mark_at(seconds());
}

/// Resolves when a flag became due; the control loop then sends one
/// `terminal.activity` Event. Cancel-safe: a wake that finds no waiter is kept.
pub(crate) async fn due() {
    activity().due.notified().await;
}

#[cfg(test)]
mod tests {
    //! At most one flag per interval, the first mark always counts, and a wake
    //! that arrives before anyone waits is kept.
    use super::*;

    /// Marks inside the interval are free; the first one after it is due again.
    #[test]
    fn one_flag_per_interval() {
        let activity = Activity::new();
        assert!(activity.mark_at(100));
        assert!(!activity.mark_at(100));
        assert!(!activity.mark_at(100 + FLAG_INTERVAL_SECONDS - 1));
        assert!(activity.mark_at(100 + FLAG_INTERVAL_SECONDS));
        // A minute of continuous typing, one mark per second: six flags at most.
        let flags = (0..60)
            .filter(|second| activity.mark_at(1_000 + second))
            .count();
        assert_eq!(flags, 6);
    }

    /// A flag that became due while the control loop was busy still wakes it.
    #[tokio::test]
    async fn a_due_flag_wakes_a_later_waiter() {
        let activity = Activity::new();
        assert!(activity.mark_at(5));
        tokio::time::timeout(std::time::Duration::from_secs(1), activity.due.notified())
            .await
            .unwrap();
    }
}
