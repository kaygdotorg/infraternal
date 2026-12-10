//! A short, bounded record of what the tunnel's Rust workers did, for the iPhone's
//! "Share diagnostics" (#726).
//!
//! The extension has no log sink for Rust, and a stalled join or a peer stuck at "No
//! path" is decided in here: whether the control stream authenticated, whether a
//! policy arrived, which relay the server offered and whether it came up. Each worker
//! adds one line at those points and Swift reads the lines when someone shares
//! diagnostics.
//!
//! Lines hold step names, counts, close codes, relay names and peer host ids only,
//! never keys, tokens or certificate bytes. Swift redacts them again before export.
//! The record keeps the newest [`CAPACITY`] lines, so it costs a few hundred kilobytes
//! at most and never grows.

use std::{
    collections::VecDeque,
    fmt,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

/// How many lines are kept. Older ones are dropped first.
const CAPACITY: usize = 2000;

/// The newest lines, oldest first.
static LINES: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// Appends one line, stamped with the wall-clock time in milliseconds since the Unix
/// epoch so it sorts against the Swift journals. Never fails or blocks for long.
pub(crate) fn note(message: fmt::Arguments<'_>) {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis());
    let line = format!("{millis} {message}");
    let mut lines = LINES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if lines.len() == CAPACITY {
        lines.pop_front();
    }
    lines.push_back(line);
}

/// Adds a formatted line to the diagnostic record: `diag!("relay {name} up")`.
macro_rules! diag {
    ($($arg:tt)*) => {
        $crate::diagnostic_log::note(format_args!($($arg)*))
    };
}
pub(crate) use diag;

/// The recorded lines, oldest first, for the extension's diagnostics bundle.
#[uniffi::export]
#[must_use]
pub fn tunnel_diagnostic_lines() -> Vec<String> {
    LINES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    //! The record keeps a bounded, stamped tail of lines.

    use super::*;

    /// The record keeps the newest lines and stamps each one.
    #[test]
    fn keeps_the_newest_lines() {
        for index in 0..CAPACITY + 5 {
            diag!("line {index}");
        }
        let lines = tunnel_diagnostic_lines();
        assert_eq!(lines.len(), CAPACITY);
        assert!(
            lines
                .last()
                .is_some_and(|line| line.ends_with(&format!(" line {}", CAPACITY + 4)))
        );
        assert!(lines.iter().all(|line| !line.ends_with(" line 0")));
        assert!(
            lines[0]
                .split(' ')
                .next()
                .is_some_and(|stamp| stamp.parse::<u128>().is_ok())
        );
    }
}
