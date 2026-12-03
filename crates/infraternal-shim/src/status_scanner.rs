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
            // Take the bytes that cannot change the state as one run. A flood
            // of reports otherwise pays a state step for every payload byte.
            let run = match self.scan {
                Scan::Ground => memchr::memchr(0x1b, bytes),
                Scan::Opaque => memchr::memchr3(0x18, 0x1a, 0x1b, bytes),
                Scan::Osc => osc_end(bytes),
                Scan::Escape | Scan::OscEscape => Some(0),
            }
            .unwrap_or(bytes.len());
            if self.scan == Scan::Osc {
                self.capture(&bytes[..run]);
            }
            bytes = &bytes[run..];
            if bytes.is_empty() {
                return;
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
                // `process` captured every other byte as part of a run.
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

    /// Append payload bytes. Cap storage before copying, and skip the bodies of
    /// unrelated OSC commands before they cost an allocation.
    fn capture(&mut self, run: &[u8]) {
        if self.discarded || run.is_empty() {
            return;
        }
        let held = self.bytes.len();
        if held < 5 {
            let mut prefix = [0; 5];
            let take = run.len().min(5 - held);
            prefix[..held].copy_from_slice(&self.bytes);
            prefix[held..held + take].copy_from_slice(&run[..take]);
            let prefix = &prefix[..held + take];
            if !b"7501;".starts_with(prefix) && !b"133;A".starts_with(prefix) {
                self.discarded = true;
                return;
            }
        }
        if run.len() > MAX_SEQUENCE - 3 - held {
            self.discarded = true;
            return;
        }
        let needed = held + run.len();
        if needed > self.bytes.capacity() {
            let capacity = needed.next_power_of_two().clamp(8, MAX_SEQUENCE);
            self.bytes.reserve_exact(capacity - held);
        }
        self.bytes.extend_from_slice(run);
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

/// Offset of the first byte that can end or cancel an OSC: BEL, ESC, CAN or SUB.
fn osc_end(bytes: &[u8]) -> Option<usize> {
    let end = memchr::memchr2(7, 0x1b, bytes);
    memchr::memchr2(0x18, 0x1a, &bytes[..end.unwrap_or(bytes.len())]).or(end)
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

    /// Runs and single bytes agree on cancellation, prefixes and the size limit.
    #[test]
    fn j1698_run_capture_matches_single_bytes() {
        let fill = |extra: usize| {
            let body = b"7501;state=done:extra=";
            let mut report = b"\x1b]".to_vec();
            report.extend_from_slice(body);
            report.resize(2 + MAX_SEQUENCE - 3 + extra, b'x');
            report.push(7);
            report
        };
        let mut input = b"\x1b]7501;state=done:id=a\x18\x1b]7501;state=done:id=b\x1a".to_vec();
        input.extend_from_slice(b"\x1b]75\x1b]7501;state=done:id=c\x07\x1b]7502;state=done\x07");
        input.extend_from_slice(b"\x1bPq\x18\x1b]7501;state=done:id=d\x1b\\\x1bPq\x1a");
        input.extend_from_slice(&fill(0));
        input.extend_from_slice(&fill(1));
        input.extend_from_slice(b"\x1b]7501;state=working:id=e\x07\x1b]133;A;x\x07\x1b]7501;?\x07");
        let scan = |size: usize| {
            let mut scanner = StatusScanner::default();
            let mut replies = 0;
            for chunk in input.chunks(size) {
                scanner.process(chunk, || replies += 1);
            }
            let ids: Vec<_> = scanner
                .records
                .records()
                .iter()
                .map(|r| r.id.clone())
                .collect();
            (replies, ids, scanner.scan == Scan::Ground)
        };
        let expected = (1, vec!["c".into(), "d".into(), String::new()], true);
        for size in [1, 2, 3, 5, 7, 64, 4093, 4096, input.len()] {
            assert_eq!(scan(size), expected, "chunks of {size}");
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

    /// `StatusScanner` agrees with `terminal_limits::Limits` and `carry::Carry`
    /// on ground recovery, opaque-string isolation, ESC interrupts, CAN/SUB
    /// cancellation, C0-in-ESC handling, RIS resets, and over-limit OSC recovery.
    #[test]
    fn j1710_status_scanner_matches_limits_and_carry_boundaries() {
        use crate::carry::Carry;
        #[cfg(feature = "process-per-user")]
        use crate::terminal_limits::{Action, Limits, STRING_BYTES};

        #[cfg(feature = "process-per-user")]
        assert_eq!(STRING_BYTES, MAX_SEQUENCE);

        let over_limit = {
            let mut v = b"\x1b]7501;state=done:id=big:extra=".to_vec();
            v.resize(MAX_SEQUENCE + 64, b'x');
            v.extend_from_slice(b"\x1b\\\x1b]7501;state=done:id=after\x07");
            v
        };

        let cases: &[(&str, &[u8], usize, &[&str])] = &[
            (
                "dcs-opaque-then-st",
                b"\x1bP1$q\x1b]7501;state=done:id=after_dcs\x07",
                0,
                &["after_dcs"],
            ),
            (
                "apc-pm-sos-opaque-embedded-ignored",
                b"\x1b_]7501;state=done:id=bad1\x07\x1b\\\x1b^]7501;?\x07\x1b\\\x1bX]7501;state=done:id=bad2\x07\x1b\\",
                0,
                &[],
            ),
            (
                "c0-inside-esc-before-osc",
                b"\x1b\x00\x07]7501;state=done:id=c0\x07",
                0,
                &["c0"],
            ),
            (
                "can-and-sub-cancel-osc-and-opaque",
                b"\x1b]7501;state=done:id=can\x18\x1b]7501;state=done:id=sub\x1a\x1bPq\x18\x1b]7501;state=done:id=ok\x07",
                0,
                &["ok"],
            ),
            (
                "ris-clears-prior-records",
                b"\x1b]7501;state=done:id=old\x07\x1bc\x1b]7501;state=done:id=new\x07",
                0,
                &["new"],
            ),
            (
                "osc-esc-non-st-restarts",
                b"\x1b]7501;state=done:id=cut\x1b]7501;state=done:id=kept\x1b\\",
                0,
                &["kept"],
            ),
            ("over-limit-osc-recovers", &over_limit, 0, &["after"]),
        ];

        for &(name, stream, expected_queries, expected_ids) in cases {
            for chunk_size in [1, 3, stream.len()] {
                let mut scanner = StatusScanner::default();
                #[cfg(feature = "process-per-user")]
                let mut limits = Limits::default();
                let mut carry = Carry::default();
                let mut queries = 0;

                for chunk in stream.chunks(chunk_size) {
                    scanner.process(chunk, || queries += 1);
                    for &byte in chunk {
                        #[cfg(feature = "process-per-user")]
                        match limits.byte(byte) {
                            Action::Keep => {
                                carry.advance(byte);
                            }
                            Action::Restart => {
                                carry.advance(0x1b);
                                carry.advance(byte);
                            }
                            Action::Start(introducer) => {
                                carry.advance(0x1b);
                                carry.advance(introducer);
                            }
                            Action::Drop => {}
                        }
                        #[cfg(not(feature = "process-per-user"))]
                        {
                            carry.advance(byte);
                        }
                    }
                }

                assert_eq!(queries, expected_queries, "{name} chunk={chunk_size}");
                let ids: Vec<&str> = scanner
                    .records
                    .records()
                    .iter()
                    .map(|r| r.id.as_str())
                    .collect();
                assert_eq!(ids, expected_ids, "{name} chunk={chunk_size}");
                assert!(
                    carry.at_ground(),
                    "{name} chunk={chunk_size}: Carry not at ground"
                );
                #[cfg(feature = "process-per-user")]
                assert!(
                    limits.carry_suffix().is_empty(),
                    "{name} chunk={chunk_size}: Limits has pending carry suffix"
                );
                assert!(
                    scanner.scan == Scan::Ground,
                    "{name} chunk={chunk_size}: StatusScanner not at ground"
                );
            }
        }
    }
}
