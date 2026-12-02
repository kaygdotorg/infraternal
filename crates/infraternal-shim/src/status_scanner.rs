//! Collects OSC 7501 on live PTY output [#209]. Repaint and replay never enter this scanner.
#![forbid(unsafe_code)]

use crate::program_status::{self, MAX_SEQUENCE, Records, Report};

/// Tracks an incomplete string across two PTY reads.
#[derive(Default, PartialEq, Eq)]
enum Scan {
    /// Ordinary output. Skip it in runs.
    #[default]
    Ground,
    /// A pending ESC could start a control string or a reset.
    Escape,
    /// Capture a possible report or shell prompt.
    Osc,
    /// Dispatch only if the next byte completes the string terminator.
    OscEscape,
    /// Consume an unreadable string, including OSC-like bytes inside it.
    Opaque,
}

/// One bounded record store per live PTY. An ordinary output run allocates nothing.
#[derive(Default)]
pub(crate) struct StatusScanner {
    /// Current position in the byte stream.
    scan: Scan,
    /// An unfinished OSC, excluding the introducer and terminator.
    bytes: Vec<u8>,
    /// Consume to termination when the prefix or length rules out a report.
    discarded: bool,
    /// Retained status across viewers and across infraternal agent restarts.
    pub(crate) records: Records,
}

impl StatusScanner {
    /// Retained status memory, including the OSC capture buffer.
    #[cfg(all(feature = "process-per-user", target_os = "linux"))]
    pub(crate) fn allocated_bytes(&self) -> usize {
        self.bytes.capacity() + self.records.allocated_bytes()
    }

    /// Scan one live chunk. Each complete query asks the caller to queue a fixed reply.
    pub(crate) fn process(&mut self, mut bytes: &[u8], mut query: impl FnMut()) {
        while !bytes.is_empty() {
            if self.scan == Scan::Ground {
                let Some(offset) = memchr::memchr(0x1b, bytes) else {
                    return;
                };
                bytes = &bytes[offset..];
            }
            if self.advance(bytes[0]) {
                query();
            }
            bytes = &bytes[1..];
        }
    }

    /// Consume a byte and return true only for a complete, bounded query.
    fn advance(&mut self, byte: u8) -> bool {
        if matches!(byte, 0x18 | 0x1a) {
            self.scan = Scan::Ground;
            self.bytes.clear();
            return false;
        }
        match self.scan {
            Scan::Ground => self.scan = Scan::Escape,
            Scan::Escape => self.escape(byte),
            // Just as in the terminal, ESC ends an opaque string and is
            // itself the start of a new escape, even if its next byte is not ST.
            Scan::Opaque if byte == 0x1b => self.scan = Scan::Escape,
            Scan::Opaque => {}
            Scan::Osc => match byte {
                7 => return self.complete(3),
                0x1b => self.scan = Scan::OscEscape,
                _ if !self.discarded => self.capture(byte),
                _ => {}
            },
            Scan::OscEscape if byte == b'\\' => return self.complete(4),
            Scan::OscEscape => {
                self.bytes.clear();
                if byte == 7 {
                    self.scan = Scan::Ground;
                } else {
                    self.escape(byte);
                }
            }
        }
        false
    }

    /// Handle a byte immediately following ESC.
    fn escape(&mut self, byte: u8) {
        match byte {
            b']' => {
                self.bytes.clear();
                self.discarded = false;
                self.scan = Scan::Osc;
            }
            b'P' | b'X' | b'^' | b'_' => self.scan = Scan::Opaque,
            b'c' => self.reset(),
            // C0 events do not end a pending ESC in the terminal engine.
            0x00..=0x1f | 0x7f => self.scan = Scan::Escape,
            _ => self.scan = Scan::Ground,
        }
    }

    /// Cap storage before pushing, and skip bodies of unrelated OSC commands.
    fn capture(&mut self, byte: u8) {
        if self.bytes.len() >= MAX_SEQUENCE - 3 {
            self.discarded = true;
            return;
        }
        if self.bytes.len() == self.bytes.capacity() {
            let capacity = (self.bytes.capacity() * 2).clamp(8, MAX_SEQUENCE);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.push(byte);
        if self.bytes.len() <= 5
            && !b"7501;".starts_with(&self.bytes)
            && !b"133;A".starts_with(&self.bytes)
        {
            self.discarded = true;
        }
    }

    /// Dispatch a complete OSC. Framing size includes BEL or the two-byte ST.
    fn complete(&mut self, framing: usize) -> bool {
        self.scan = Scan::Ground;
        let reply = if self.discarded {
            false
        } else if let Some(body) = self.bytes.strip_prefix(b"7501;") {
            match program_status::parse(body, self.bytes.len() + framing) {
                Some(Report::Query) => true,
                Some(report) => {
                    self.records.apply(report);
                    false
                }
                None => false,
            }
        } else {
            if self.bytes == b"133;A" || self.bytes.starts_with(b"133;A;") {
                self.records.prompt_or_exit();
            }
            false
        };
        self.bytes.clear();
        reply
    }

    /// RIS clears both incomplete metadata and retained records.
    fn reset(&mut self) {
        self.scan = Scan::Ground;
        self.bytes.clear();
        self.records.reset();
    }
}

#[cfg(test)]
mod tests {
    //! Compare every fragmentation boundary and check opaque and bounded input.
    use super::*;

    /// Every byte split has the same effects as a whole PTY chunk.
    #[test]
    fn status_scanner_retains_only_complete_reports() {
        let input = b"plain\x1b]7501;state=working\x07\x1bPq]7501;?\x07\x1b\\\x1b]7501;state=done:id=a\x1b\\\x1b]7501;?\x07\x1b]133;A\x07";
        for split in 0..=input.len() {
            let mut scanner = StatusScanner::default();
            let mut replies = 0;
            scanner.process(&input[..split], || replies += 1);
            scanner.process(&input[split..], || replies += 1);
            assert_eq!(replies, 1, "split {split}");
            assert_eq!(scanner.records.records().len(), 1);
            assert_eq!(scanner.records.records()[0].id, "a");
        }
    }

    /// ESC interrupts opaque control strings with the same boundary as the terminal.
    #[test]
    fn j1692_interrupted_control_string_starts_a_new_report() {
        for prefix in [
            b"\x1bPq".as_slice(),
            b"\x1b_",
            b"\x1b^",
            b"\x1bX",
            b"\x1b]0;title",
        ] {
            let suffix = b"\x1b]7501;state=done\x07";
            for split in 0..=suffix.len() {
                let mut scanner = StatusScanner::default();
                scanner.process(prefix, || panic!("unexpected query"));
                scanner.process(&suffix[..split], || panic!("unexpected query"));
                scanner.process(&suffix[split..], || panic!("unexpected query"));
                assert_eq!(
                    scanner.records.records().len(),
                    1,
                    "{prefix:?}, split {split}"
                );
            }
        }
    }

    /// Cancellation and oversized input cannot publish a valid-looking prefix.
    #[test]
    fn status_scanner_rejects_partial_and_oversized_reports() {
        let mut scanner = StatusScanner::default();
        let no_query = || panic!("unexpected query");
        scanner.process(b"\x1b]7501;state=done\x18", no_query);
        scanner.process(b"\x1b]7501;state=done:extra=", no_query);
        scanner.process(&[b'x'; MAX_SEQUENCE], no_query);
        scanner.process(b"\x07", no_query);
        assert_eq!(scanner.records.records(), []);
        scanner.process(b"\x1b]7501;state=done\x07\x1b[!p", no_query);
        assert_eq!(scanner.records.records().len(), 1);
        scanner.process(b"\x1bPq\x1bc", no_query);
        assert_eq!(scanner.records.records(), []);
    }
}
