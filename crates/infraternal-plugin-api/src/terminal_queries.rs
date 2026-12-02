//! Arbitrates renderer replies by observed output positions without parsing terminal grammar [307].
//! Output ranges retain original deadlines across fan-out and replay; bounded claims prevent duplicates.
//!
//! Two places decide which reply reaches a shell, and both use this one table:
//! the coordinator, for the viewers whose bytes pass through it, and a node's
//! infraternal agent, for the viewers that reach it directly (contracts/node-service.md §4).
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

/// How long a terminal query stays answerable.
const WINDOW: Duration = Duration::from_secs(1);
/// Most query positions tracked per session.
pub const POSITIONS: usize = 64;
/// Most sessions tracked at once.
const SESSIONS: usize = 4096;

/// Independent review tests of the reply arbiter.
#[cfg(test)]
#[path = "terminal_queries_review_tests.rs"]
mod review_tests;

/// The query positions of every session one arbiter watches, with the replies it has let through.
#[derive(Default)]
pub struct Registry {
    sessions: HashMap<[u8; 16], Session>,
}
/// What is retained for one session: no terminal text, only positions and times.
#[derive(Default)]
struct Session {
    host: Option<[u8; 16]>,
    next: u64,
    output: VecDeque<Output>,
    claimed: VecDeque<Claim>,
}
/// A run of output bytes and when it was first seen.
struct Output {
    start: u64,
    end: u64,
    started: Instant,
}
/// A query position that already has its reply, until the reply window ends.
struct Claim {
    seq: u64,
    expires: Instant,
}
impl Registry {
    /// Session UUIDs are never reused. Ordered final events release their retained state.
    pub fn retire(&mut self, session: [u8; 16]) {
        self.sessions.remove(&session);
    }
    /// The last direct viewer of `session` left: forget its output, but keep each
    /// reply claim until its own deadline, so a viewer that attaches next cannot
    /// answer a query that was already answered. A session with no live claim is
    /// dropped.
    pub fn release(&mut self, session: [u8; 16], now: Instant) {
        if let Some(state) = self.sessions.get_mut(&session) {
            state.output.clear();
            state.claimed.retain(|claim| now < claim.expires);
            if state.claimed.is_empty() {
                self.sessions.remove(&session);
            }
        }
    }
    /// Each authoritative host census releases ended sessions even when no
    /// viewer was attached to receive their ordered terminal.exited notice.
    pub fn reconcile(&mut self, host: Option<[u8; 16]>, live: &[[u8; 16]]) {
        self.sessions
            .retain(|id, state| state.host != host || live.contains(id));
    }
    /// Record output without a host, as the sample checks and tests do.
    #[cfg(any(test, feature = "parser-checks"))]
    fn output(&mut self, session: [u8; 16], seq: u64, bytes: &[u8], now: Instant) {
        self.observe(session, None, seq, bytes, now);
    }
    /// Record that `bytes` of `session` were first seen at output position `seq`.
    /// Replayed or fanned-out bytes keep their first time.
    pub fn observe(
        &mut self,
        session: [u8; 16],
        host: Option<[u8; 16]>,
        seq: u64,
        bytes: &[u8],
        now: Instant,
    ) {
        let Some(end) = seq.checked_add(bytes.len() as u64) else {
            return;
        };
        if !self.sessions.contains_key(&session) && self.sessions.len() == SESSIONS {
            return;
        }
        let state = self.sessions.entry(session).or_insert_with(|| Session {
            host,
            ..Session::default()
        });
        let start = seq.max(state.next);
        if start >= end {
            return;
        }
        // Replay/fan-out cannot renew timestamps. Each newly observed byte
        // belongs to exactly one range, irrespective of its terminal meaning.
        state
            .output
            .retain(|span| now.duration_since(span.started) < WINDOW);
        if let Some(last) = state
            .output
            .back_mut()
            .filter(|span| span.end == start && span.started == now)
        {
            last.end = end;
        } else {
            if state.output.len() == POSITIONS {
                state.output.pop_front();
            }
            state.output.push_back(Output {
                start,
                end,
                started: now,
            });
        }
        state.next = end;
    }
    /// Let the first reply for the query at `seq` through, if it is a position seen
    /// less than one window ago; returns the time after which the reply is stale.
    pub fn claim(
        &mut self,
        session: [u8; 16],
        seq: u64,
        bytes: &[u8],
        now: Instant,
    ) -> Option<Instant> {
        self.sessions.get_mut(&session).and_then(|state| {
            if bytes.is_empty() || bytes.len() > 1024 {
                return None;
            }
            let span = state
                .output
                .iter()
                .find(|span| span.start <= seq && seq < span.end)?;
            if now.duration_since(span.started) >= WINDOW {
                return None;
            }
            let expires = span.started + WINDOW;
            state.claimed.retain(|claim| now < claim.expires);
            // Never evict a live claim: it would let another viewer repeat an
            // accepted reply. A full table refuses new replies until expiry.
            if state.claimed.len() == POSITIONS
                || state.claimed.iter().any(|claim| claim.seq == seq)
            {
                return None;
            }
            state.claimed.push_back(Claim { seq, expires });
            Some(expires)
        })
    }
    /// Note a reply that another arbiter already admitted, such as the
    /// coordinator's, and say whether it is the first one for this position.
    /// A session this table does not watch has no other viewer to repeat it.
    pub fn claim_admitted(&mut self, session: [u8; 16], seq: u64, now: Instant) -> bool {
        if !self.sessions.contains_key(&session) {
            // No viewer here watches the session yet; the reply is still noted, so
            // a direct viewer that starts within its window cannot repeat it. When
            // the table is full of live state the reply passes unrecorded (it was
            // already admitted by the other arbiter).
            if self.sessions.len() == SESSIONS {
                self.sessions.retain(|_, state| {
                    !state.output.is_empty()
                        || state.claimed.iter().any(|claim| now < claim.expires)
                });
            }
            if self.sessions.len() < SESSIONS {
                let mut state = Session::default();
                state.claimed.push_back(Claim {
                    seq,
                    expires: now + WINDOW,
                });
                self.sessions.insert(session, state);
            }
            return true;
        }
        let Some(state) = self.sessions.get_mut(&session) else {
            return true;
        };
        state.claimed.retain(|claim| now < claim.expires);
        if state.claimed.iter().any(|claim| claim.seq == seq) {
            return false;
        }
        if state.claimed.len() < POSITIONS {
            state.claimed.push_back(Claim {
                seq,
                expires: now + WINDOW,
            });
        }
        true
    }
    /// Whether a reply to the query at `seq` is let through.
    #[cfg(test)]
    fn accept(&mut self, session: [u8; 16], seq: u64, bytes: &[u8], now: Instant) -> bool {
        self.claim(session, seq, bytes, now).is_some()
    }
}
#[cfg(test)]
mod tests {
    //! Exercises fan-out, reconnect, late fragments, reply bounds and bounded retained state.
    use super::*;
    /// Review renderer supported query forms are admitted.
    #[test]
    fn review_renderer_supported_query_forms_are_admitted() {
        for (request, response) in [
            (b"\x1bZ".as_slice(), b"\x1b[?62;22c".as_slice()),
            (b"\x1b[06n", b"\x1b[1;1R"),
            (b"\x1b[\x006n", b"\x1b[1;1R"),
        ] {
            let mut state = Registry::default();
            let now = Instant::now();
            state.output([1; 16], 0, request, now);
            // The shipping VT engine answers these equivalent control forms;
            // admission must agree with its grammar before deduplicating replies.
            assert!(state.accept([1; 16], 0, response, now));
        }
    }
    /// Only one reply across viewers and replay.
    #[test]
    fn only_one_reply_across_viewers_and_replay() {
        let mut state = Registry::default();
        let now = Instant::now();
        state.output([1; 16], 0, b"\x1b[6", now);
        state.output([1; 16], 0, b"\x1b[6", now);
        state.output([1; 16], 3, b"n", now);
        assert!(state.accept([1; 16], 0, b"\x1b[1;1R", now));
        assert!(!state.accept([1; 16], 0, b"\x1b[1;1R", now));
        state.output([1; 16], 0, b"\x1b[6n", now);
        assert!(!state.accept([1; 16], 0, b"\x1b[1;1R", now));
    }
    /// Deadline includes incomplete query.
    #[test]
    fn deadline_includes_incomplete_query() {
        let mut state = Registry::default();
        let now = Instant::now();
        state.output([1; 16], 0, b"\x1b[6", now);
        state.output([1; 16], 3, b"n", now + WINDOW);
        assert!(!state.accept([1; 16], 0, b"\x1b[1;1R", now + WINDOW));
    }
    /// Marked flood never allocates queries.
    #[test]
    fn marked_flood_never_allocates_queries() {
        let mut state = Registry::default();
        let now = Instant::now();
        for seq in 0..100_000 {
            assert!(!state.accept([1; 16], seq, b"\x1b[1;1R", now));
        }
        assert!(state.sessions.is_empty());
        for seq in 0..1000 {
            state.output(
                [1; 16],
                seq * 4,
                b"\x1b[6n",
                now + Duration::from_nanos(seq),
            );
        }
        assert_eq!(state.sessions[&[1; 16]].output.len(), POSITIONS);
    }
    /// Gaps and replay never authorize unobserved or expired positions.
    #[test]
    fn gaps_and_replay_never_authorize_unobserved_or_expired_positions() {
        let now = Instant::now();
        let mut state = Registry::default();
        state.output([1; 16], 0, b"ab", now);
        state.output([1; 16], 4, b"cd", now);
        assert!(!state.accept([1; 16], 2, b"renderer reply", now));
        assert!(!state.accept([1; 16], 3, b"renderer reply", now));
        state.output([1; 16], 0, b"ab", now + WINDOW);
        assert!(!state.accept([1; 16], 0, b"renderer reply", now + WINDOW));
        state.output([1; 16], 6, b"ef", now + WINDOW);
        assert!(state.accept([1; 16], 6, b"renderer reply", now + WINDOW));
        state.output([2; 16], u64::MAX, b"overflow", now);
        assert!(!state.accept([2; 16], u64::MAX, b"renderer reply", now));
    }
    /// Every observed output position can identify a renderer answer.
    #[test]
    fn every_observed_output_position_can_identify_a_renderer_answer() {
        let now = Instant::now();
        for request in [
            b"\x1bZ".as_slice(),
            b"\x1b[31m",
            b"\x1b(B",
            b"\x1b]0;title\x07",
            b"\x1bPanything\x1b\\",
            b"\x1b_ignored\x1b\\",
        ] {
            let mut state = Registry::default();
            state.output([1; 16], 0, request, now);
            assert!(state.accept([1; 16], 0, b"renderer answer", now));
        }
        let request = [b"\x1b[".as_slice(), &vec![0; 100_000], b"6n"].concat();
        let mut state = Registry::default();
        state.output([1; 16], 0, &request, now);
        assert!(state.accept([1; 16], 0, b"renderer answer", now));
        // No terminal text is retained, including text that contains no controls.
        state.output([2; 16], 0, b"ordinary output", now);
        assert!(state.accept([2; 16], 4, b"renderer answer", now));
    }
    /// Style controls cannot evict queries and live claims never reopen.
    #[test]
    fn style_controls_cannot_evict_queries_and_live_claims_never_reopen() {
        let now = Instant::now();
        let mut state = Registry::default();
        let output = [b"\x1b[6n".as_slice(), &b"\x1b[31m".repeat(100)].concat();
        state.output([1; 16], 0, &output, now);
        assert!(state.accept([1; 16], 0, b"renderer reply", now));
        for seq in 1..POSITIONS as u64 {
            assert!(state.accept([1; 16], seq, b"renderer reply", now));
        }
        assert!(!state.accept([1; 16], POSITIONS as u64, b"renderer reply", now));
        assert!(!state.accept([1; 16], 0, b"renderer reply", now));
        assert_eq!(state.sessions[&[1; 16]].claimed.len(), POSITIONS);
        state.output([1; 16], output.len() as u64, b"next output", now + WINDOW);
        assert!(state.accept(
            [1; 16],
            output.len() as u64,
            b"renderer reply",
            now + WINDOW
        ));
    }
    /// Renderer owns reply contents but size and identity are bounded.
    #[test]
    fn renderer_owns_reply_contents_but_size_and_identity_are_bounded() {
        let now = Instant::now();
        let mut state = Registry::default();
        state.output([1; 16], 0, b"\x1b[6n", now);
        assert!(!state.accept([1; 16], 4, b"future renderer answer", now));
        assert!(!state.accept([1; 16], 0, b"", now));
        assert!(!state.accept([1; 16], 0, &[0; 1025], now));
        assert!(state.accept([1; 16], 0, b"future renderer answer", now));
        assert!(!state.accept([1; 16], 0, b"future renderer answer", now));
    }
}

#[cfg(test)]
mod lifecycle_tests {
    //! Finished shells must not exhaust the bounded table over the server lifetime.
    use super::*;
    /// Ended sessions release query slots.
    #[test]
    fn ended_sessions_release_query_slots() {
        let mut state = Registry::default();
        let now = Instant::now();
        state.output([255; 16], 0, b"\x1b[6n", now);
        for id in 0..5000_u64 {
            let mut session = [0; 16];
            session[..8].copy_from_slice(&id.to_le_bytes());
            state.output(session, 0, b"\x1b[6n", now);
            state.retire(session);
        }
        assert_eq!(state.sessions.len(), 1);
        assert!(state.accept([255; 16], 0, b"\x1b[1;1R", now));
        state.output([1; 16], 0, b"\x1b[6n", now);
        assert!(state.accept([1; 16], 0, b"\x1b[1;1R", now));
    }
}

#[cfg(test)]
mod two_arbiter_tests {
    //! A reply admitted elsewhere and a reply admitted here never both pass.
    use super::*;
    /// Either order lets exactly one reply through.
    #[test]
    fn either_order_lets_exactly_one_reply_through() {
        let now = Instant::now();
        let mut state = Registry::default();
        // Nothing watched here: the other arbiter's decision stands, and is noted.
        assert!(state.claim_admitted([1; 16], 0, now));
        state.observe([1; 16], None, 0, b"\x1b[6n\x1b[6n", now);
        assert!(
            !state.claim_admitted([1; 16], 0, now),
            "a second one is a repeat"
        );
        assert!(state.claim([1; 16], 0, b"\x1b[1;1R", now).is_none());
        assert!(state.claim([1; 16], 4, b"\x1b[1;1R", now).is_some());
        assert!(!state.claim_admitted([1; 16], 4, now));
    }
}

#[cfg(test)]
mod overflow_tests {
    //! Oversized OSC titles retain their BEL terminator while their content is discarded.
    use super::*;
    /// Oversized osc does not hide the next query.
    #[test]
    fn oversized_osc_does_not_hide_the_next_query() {
        let mut state = Registry::default();
        let now = Instant::now();
        let mut output = b"\x1b]0;".to_vec();
        output.extend_from_slice(&[b'a'; 260]);
        output.push(7);
        let seq = output.len() as u64;
        output.extend_from_slice(b"\x1b[6n");
        state.output([1; 16], 0, &output, now);
        assert!(state.accept([1; 16], seq, b"\x1b[1;1R", now));
    }
}

/// Development-only sample-corpus entrypoint: same-time chunk boundaries must
/// preserve output coverage without retaining terminal bytes.
#[cfg(any(test, feature = "parser-checks"))]
#[doc(hidden)]
pub fn verify_terminal_query_sample(data: &[u8]) {
    let now = Instant::now();
    let session = [1; 16];
    let mut whole = Registry::default();
    whole.output(session, 0, data, now);
    let mut split = Registry::default();
    for (index, byte) in data.iter().enumerate() {
        split.output(session, index as u64, &[*byte], now);
    }
    let spans = |registry: &Registry| {
        registry
            .sessions
            .get(&session)
            .map(|state| {
                state
                    .output
                    .iter()
                    .map(|span| (span.start, span.end))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    assert_eq!(spans(&whole), spans(&split));
    for registry in [&whole, &split] {
        if let Some(state) = registry.sessions.get(&session) {
            assert!(state.output.len() <= POSITIONS);
            assert!(state.claimed.len() <= POSITIONS);
        }
    }
}
#[cfg(test)]
mod corpus_tests {
    //! Deterministic unexpected input checks supplement the continuously extensible sample harness.
    use super::*;
    /// Output chunking preserves bounded query state.
    #[test]
    fn output_chunking_preserves_bounded_query_state() {
        for query in [
            b"\x1b[6n".as_slice(),
            b"\x1b]4;1;?;2;rgb:f/0/0\x07",
            b"\x1bP$qm\x1b\\",
        ] {
            verify_terminal_query_sample(query);
        }
        let mut random = 17_u64;
        for length in 0..512 {
            let bytes: Vec<_> = (0..length)
                .map(|_| {
                    random = random
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    random.to_le_bytes()[7]
                })
                .collect();
            verify_terminal_query_sample(&bytes);
        }
    }
}

#[cfg(test)]
mod census_tests {
    //! Detached ended sessions release records; another host's live watermarks remain.
    use super::*;
    /// Census cleanup is host scoped and preserves detached live queries.
    #[test]
    fn census_cleanup_is_host_scoped_and_preserves_detached_live_queries() {
        let mut state = Registry::default();
        let now = Instant::now();
        let host = Some([2; 16]);
        state.observe([1; 16], None, 0, b"\x1b[6n", now);
        state.observe([2; 16], host, 0, b"\x1b[6n", now);
        state.reconcile(None, &[]);
        assert!(!state.accept([1; 16], 0, b"\x1b[1;1R", now));
        assert!(state.accept([2; 16], 0, b"\x1b[1;1R", now));
        state.observe([2; 16], host, 0, b"\x1b[6n", now);
        assert!(!state.accept([2; 16], 0, b"\x1b[1;1R", now));
        state.reconcile(host, &[]);
        assert!(state.sessions.is_empty());
    }
}
