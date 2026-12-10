//! Timestamps on the lines the infraternal agent writes to its own log file (#843).
//!
//! On a Mac, launchd sends the infraternal agent's standard error to
//! `~/Library/Logs/infraternal/agent.log`, and nothing there adds a time. Under systemd the
//! same lines go to journald, which stamps each one itself. So a line carries its own time
//! only where nothing else will: [`init`] looks once, at the start of `main`, at what standard
//! error is. A regular file (launchd's `StandardErrorPath`, or any `2> file` service) turns
//! stamping on. A socket (journald), a terminal, a pipe or `/dev/null` leaves it off, so
//! journald and OSLog lines are never stamped twice and a person at a terminal reads the same
//! words as before.
//!
//! Log sites write with [`log_line!`](crate::log_line!), which takes the same arguments as
//! `eprintln!`. Each line then starts with the UTC time in RFC 3339 with milliseconds, for
//! example `2026-12-10T08:45:12.345Z `, the form a server journal (`journalctl -o
//! short-iso-precise`) and a phone diagnostics zip can be lined up against. Output meant for a
//! person running a command keeps `eprintln!`, so `infraternal up 2> file` is not stamped.
//!
//! Cost: one wall-clock read and about 25 bytes of integer formatting per line, under a
//! microsecond, against log lines that are at most a few per second and already rate-limited
//! where they could flood.

use std::{
    fmt::{self, Write as _},
    io::Write as _,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Whether [`log_line!`](crate::log_line!) puts a time in front of each line. Set once by
/// [`init`]; read on every line, so it is a plain relaxed atomic rather than a lock.
static STAMP: AtomicBool = AtomicBool::new(false);

/// Decide, once per process and before any thread logs, whether log lines carry their own
/// time: yes when standard error is a regular file, no otherwise. Call it first thing in
/// `main`. Calling it again (after a same-process re-exec, say) decides afresh.
///
/// When stamping is on, a panic also writes one stamped line before the usual panic text, so a
/// crash in the log file has a time as well.
pub fn init() {
    let stamp = stderr_is_file();
    STAMP.store(stamp, Ordering::Relaxed);
    if stamp {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            write_stamped(format_args!(
                "panic in thread {}",
                std::thread::current().name().unwrap_or("unnamed")
            ));
            previous(info);
        }));
    }
}

/// Whether log lines in this process start with a time; see [`init`].
pub fn stamped() -> bool {
    STAMP.load(Ordering::Relaxed)
}

/// Whether this process's standard error is a regular file. A descriptor that cannot be
/// examined counts as "not a file", which leaves lines as they were.
#[cfg(unix)]
fn stderr_is_file() -> bool {
    use std::os::fd::AsFd as _;
    is_regular_file(std::io::stderr().as_fd())
}

/// Whether `fd` names a regular file, as opposed to a socket, pipe, terminal or device.
/// Examines a duplicate, so `fd` itself is neither moved nor closed.
#[cfg(unix)]
fn is_regular_file(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    fd.try_clone_to_owned()
        .map(std::fs::File::from)
        .and_then(|file| file.metadata())
        .is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Non-Unix builds have no log file of their own to stamp.
#[cfg(not(unix))]
fn stderr_is_file() -> bool {
    false
}

/// Write one log line to standard error behind the current time. Use it through
/// [`log_line!`](crate::log_line!), which calls it only when [`stamped`]. A failed write is
/// dropped: a long-running service must not stop because its log file went away, where
/// `eprintln!` would panic.
pub fn write_stamped(args: fmt::Arguments<'_>) {
    let line = render(Rfc3339Millis::now(), args);
    // One `write_all` of the whole line, so lines from threads and from child processes that
    // share the file (opened for appending by launchd) do not interleave mid-line.
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

/// The bytes of one stamped log line: `stamp`, a space and the message, ending in a newline.
/// A message that holds newlines gets the stamp in front of each of its lines.
fn render(stamp: Rfc3339Millis, args: fmt::Arguments<'_>) -> String {
    let mut message = String::with_capacity(128);
    let _ = message.write_fmt(args);
    let mut line = String::with_capacity(message.len() + 26);
    for part in message.split('\n') {
        let _ = writeln!(line, "{stamp} {part}");
    }
    line
}

/// Write one log line like `eprintln!`, behind a UTC RFC 3339 time when standard error is
/// the process's own log file (see [`log_line::init`](crate::log_line::init)).
///
/// Unstamped, it is exactly `eprintln!`: the same bytes on a terminal or in journald, and
/// still captured by the test harness.
///
/// ```
/// infraternal_plugin_api::log_line!("Infraternal Mesh relay {} carries again", 0);
/// ```
#[macro_export]
macro_rules! log_line {
    ($($arg:tt)*) => {
        if $crate::log_line::stamped() {
            $crate::log_line::write_stamped(::std::format_args!($($arg)*))
        } else {
            ::std::eprintln!($($arg)*)
        }
    };
}

/// A wall-clock time shown as UTC RFC 3339 with milliseconds and a `Z`, for example
/// `2026-12-10T08:45:12.345Z`. Holds the time since the Unix epoch; times before the epoch
/// show as the epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rfc3339Millis(pub Duration);

impl Rfc3339Millis {
    /// The current wall-clock time. A clock set before 1970 reads as the epoch rather than
    /// failing, since a log line must still be written.
    #[must_use]
    pub fn now() -> Self {
        Self(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        )
    }

    /// The time `millis` milliseconds after the Unix epoch, as other parts of the system
    /// report it (the power events helper, for one).
    #[must_use]
    pub fn from_unix_millis(millis: u64) -> Self {
        Self(Duration::from_millis(millis))
    }
}

impl fmt::Display for Rfc3339Millis {
    /// Formats with integer arithmetic only: no allocation, no time-zone database.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.0.as_secs();
        let millis = self.0.subsec_millis();
        let (year, month, day) = civil_from_days(seconds / 86_400);
        let second_of_day = seconds % 86_400;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
            second_of_day / 3_600,
            second_of_day % 3_600 / 60,
            second_of_day % 60,
        )
    }
}

/// The proleptic Gregorian date `days` after 1970-01-01, as (year, month 1-12, day 1-31).
///
/// The usual era arithmetic: count from 0000-03-01 so the leap day is the last day of a
/// 400-year era's year, split into eras of 146,097 days, then into years of the era and days
/// of the year, and map the March-based month back to January-based.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    (year, month, day)
}

/// Checks of the time format, the stamped line shape and the log-file test.
#[cfg(test)]
#[path = "log_line_tests.rs"]
mod tests;
