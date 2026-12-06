//! Single owner of a peer pair's direct-path state (#580, Slice D).
//!
//! This module implements the state table in `docs/design/pair-path-state.md`.
//! All direct-path transitions — candidate adoption, entering and leaving the
//! direct path, handshake-proof epochs, expiring exponential back-off, address
//! updates, and network-change resets — live here so no other module can leave
//! a pair's direct state inconsistent.

use crate::direct_probe;
use infraternal_mesh::path_choice::Samples;
use std::{collections::HashMap, net::SocketAddr, time::Duration};

/// How long a direct-move handshake proof waits before declaring failure (#580, J1487-1).
///
/// Depends on the engine's `WireGuard` `REKEY_TIMEOUT` (5 s) plus up to 333 ms random
/// jitter (`REKEY_TIMEOUT_JITTER_MAX_MS`). The first initiation leaves at `t = 0` and
/// the engine's retry leaves at `t <= 5.333 s`. Waiting 12 s covers two full handshake
/// attempts with more than 1.3 s of round-trip margin, so a single lost packet does not
/// fail the proof.
pub const DIRECT_PROOF_WAIT: Duration = Duration::from_secs(12);

/// Initial back-off after a direct address answers probes but fails a handshake proof
/// (J1487-1). Doubles on consecutive failures up to [`DIRECT_BACKOFF_MAX`].
pub const DIRECT_BACKOFF_INITIAL: Duration = Duration::from_secs(30);

/// Maximum back-off for a direct address that repeatedly fails handshake proofs
/// (10 minutes, J1487-1). Back-offs always expire even without a network-change event.
pub const DIRECT_BACKOFF_MAX: Duration = Duration::from_secs(600);

/// How long the currently tracked direct address may go without a probe answer before
/// another answering candidate replaces it while the pair is relayed.
pub const DIRECT_SILENT: Duration = Duration::from_secs(5);

/// Engine `REKEY_TIMEOUT` plus maximum random jitter (5 s + 333 ms), named here so
/// tests can verify [`DIRECT_PROOF_WAIT`] covers two full attempts.
#[cfg(test)]
const ENGINE_ATTEMPT_UPPER_BOUND: Duration = Duration::from_millis(5_333);

/// Identifies one in-flight direct-move handshake proof.
///
/// Captured when a direct move begins and passed back to [`PairDirectState::finish_proof`].
/// If the pair's epoch has advanced (due to a network change, a return to relay, an
/// address update that left the endpoint, or a newer direct move), the token is stale
/// and its result is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofToken {
    /// Pair direct-path epoch when this proof started.
    pub epoch: u64,
    /// The direct address being proved.
    pub address: SocketAddr,
}

/// Outcome of applying a completed handshake proof to [`PairDirectState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofOutcome {
    /// The proof was older than a network change, return to relay, or newer move.
    Stale,
    /// The handshake completed; any prior back-off for this address is cleared.
    Proven,
    /// The handshake did not complete; the address is backed off and, if it was
    /// carrying the pair, the pair left the direct path and must return to a relay.
    Rejected {
        /// `true` when the pair was on this direct address and must now settle onto a relay.
        left_direct: bool,
    },
    /// The engine ended the proof before it finished (for example because a walk or snapshot
    /// moved the peer). The pair leaves direct if still on this address without backing it
    /// off (#580, J1716).
    Superseded {
        /// `true` when the pair was on this direct address and must now settle onto a relay.
        left_direct: bool,
    },
}

/// Per-address exponential back-off entry for addresses that answered probes but failed
/// a handshake proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BackoffEntry {
    /// Consecutive proof failures since the last success or network change.
    failures: u32,
    /// Monotonic timestamp (on the relay-path clock) when probing may resume.
    until: Duration,
}

/// Compute the back-off duration for the `failures`-th consecutive proof failure:
/// 30 s, 60 s, 120 s, 240 s, 480 s, capped at 600 s (10 min).
#[must_use]
pub fn backoff_duration(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(5);
    let secs = DIRECT_BACKOFF_INITIAL
        .as_secs()
        .saturating_mul(1_u64 << shift);
    Duration::from_secs(secs).min(DIRECT_BACKOFF_MAX)
}

/// Single state owner for one peer pair's direct path.
///
/// Holds the tracked direct endpoint, other candidate addresses, probe RTT samples,
/// whether direct currently carries the pair, the proof epoch, and expiring per-address
/// back-offs.
pub struct PairDirectState {
    /// The direct address currently being measured or carrying the pair.
    endpoint: SocketAddr,
    /// Other direct candidate addresses for this peer, probed while relayed.
    others: Vec<SocketAddr>,
    /// Round trips of probes to `endpoint`, including lost probes once `answered` is true.
    samples: Samples,
    /// Whether `endpoint` has ever answered a probe (prevents judging silent/older peers slow).
    answered: bool,
    /// Monotonic time when `endpoint` last answered a non-lost probe.
    heard: Option<Duration>,
    /// Whether the direct path currently carries the pair.
    on: bool,
    /// Whether the move that set `on` still waits for its proof. Only a proven path may outlive
    /// a network change ([`Self::network_changed`]).
    provisional: bool,
    /// Monotonic generation counter invalidated on every path or network change.
    epoch: u64,
    /// Expiring back-offs keyed by canonical address (`direct_probe::canonical`).
    backoff: HashMap<SocketAddr, BackoffEntry>,
}

impl PairDirectState {
    /// Create direct-path state for a peer whose primary direct address is `endpoint`.
    /// `on` is `true` when the pair starts on the direct path (not relayed).
    #[must_use]
    pub fn new(endpoint: SocketAddr, on: bool) -> Self {
        Self::at_epoch(endpoint, on, 0)
    }

    /// Restore the peer's epoch when its direct addresses become available again.
    #[must_use]
    pub(crate) fn at_epoch(endpoint: SocketAddr, on: bool, epoch: u64) -> Self {
        Self {
            endpoint,
            others: Vec::new(),
            samples: Samples::default(),
            answered: false,
            heard: None,
            on,
            provisional: false,
            epoch,
            backoff: HashMap::new(),
        }
    }

    /// Keep this epoch if the peer temporarily has no direct addresses.
    #[must_use]
    pub(crate) const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Set the peer's other direct candidate addresses (excluding `self.endpoint`).
    pub fn set_candidates(&mut self, others: Vec<SocketAddr>) {
        self.others = others
            .into_iter()
            .filter(|address| *address != self.endpoint)
            .collect();
    }

    /// The currently tracked direct endpoint.
    #[must_use]
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    /// All configured direct addresses (`endpoint` followed by `others`).
    #[must_use]
    pub fn all_addresses(&self) -> Vec<SocketAddr> {
        std::iter::once(self.endpoint)
            .chain(self.others.iter().copied())
            .collect()
    }

    /// Whether the direct path currently carries the pair.
    #[must_use]
    pub fn on_direct(&self) -> bool {
        self.on
    }

    /// Whether the direct path carries the pair and its engine proof has completed.
    #[must_use]
    pub fn confirmed_direct(&self) -> bool {
        self.on && !self.provisional
    }

    /// Whether `endpoint` has answered at least one probe.
    #[must_use]
    pub fn answered(&self) -> bool {
        self.answered
    }

    /// Borrow the probe RTT samples for `endpoint`.
    #[must_use]
    pub fn samples(&self) -> &Samples {
        &self.samples
    }

    /// Whether `address` is currently in back-off at monotonic time `now`.
    #[must_use]
    pub fn is_backed_off(&self, address: SocketAddr, now: Duration) -> bool {
        let key = direct_probe::canonical(address);
        self.backoff
            .get(&key)
            .is_some_and(|entry| now < entry.until)
    }

    /// Whether the path selector may consider `Path::Direct` at `now`: the endpoint must
    /// have answered probes and must not currently be backed off.
    #[must_use]
    pub fn can_choose(&self, now: Duration) -> bool {
        self.answered && !self.is_backed_off(self.endpoint, now)
    }

    /// Return the addresses one probe round should ping at `now`: only `endpoint` while
    /// on direct, or every non-backed-off direct address while relayed.
    #[must_use]
    pub fn probe_targets(&self, now: Duration) -> Vec<SocketAddr> {
        let others = if self.on { &[][..] } else { &self.others[..] };
        std::iter::once(self.endpoint)
            .chain(others.iter().copied())
            .filter(|address| !self.is_backed_off(*address, now))
            .collect()
    }

    /// Decide whether a finished probe from canonical address `from` belongs to this
    /// pair's direct path at `now`, adopting another candidate when `endpoint` has been
    /// silent for at least [`DIRECT_SILENT`] or is currently backed off.
    pub fn heard_from(&mut self, now: Duration, from: SocketAddr, lost: bool) -> bool {
        if self.is_backed_off(from, now) {
            return false;
        }
        if direct_probe::canonical(self.endpoint) == from {
            if !lost {
                self.heard = Some(now);
            }
            return true;
        }
        if self.on || lost {
            return false;
        }
        let Some(index) = self
            .others
            .iter()
            .position(|address| direct_probe::canonical(*address) == from)
        else {
            return false;
        };
        let silent = self.is_backed_off(self.endpoint, now)
            || self
                .heard
                .is_none_or(|heard| now.saturating_sub(heard) >= DIRECT_SILENT);
        if !silent {
            return false;
        }
        let old = std::mem::replace(&mut self.endpoint, self.others[index]);
        self.others[index] = old;
        self.samples = Samples::default();
        self.answered = false;
        self.heard = Some(now);
        true
    }

    /// Record one direct probe result at `now`. A loss counts only after `endpoint` has
    /// answered at least once, so a silent or older peer is never judged slow.
    pub fn record_sample(&mut self, now: Duration, rtt: Duration, lost: bool) {
        if lost && !self.answered {
            return;
        }
        self.answered |= !lost;
        self.samples.record(now, rtt);
    }

    /// Transition onto the direct path (`on = true`) and advance the proof epoch. The move is
    /// provisional until [`Self::finish_proof`] succeeds, or the pair leaves direct.
    pub fn enter_direct(&mut self) -> ProofToken {
        self.on = true;
        self.provisional = true;
        self.epoch = self.epoch.wrapping_add(1);
        ProofToken {
            epoch: self.epoch,
            address: self.endpoint,
        }
    }

    /// Return a [`ProofToken`] for the current direct endpoint and epoch, if the pair is
    /// currently on the direct path.
    #[must_use]
    pub fn current_proof_token(&self) -> Option<ProofToken> {
        self.on.then_some(ProofToken {
            epoch: self.epoch,
            address: self.endpoint,
        })
    }

    /// Leave the direct path (`on = false`), clear samples, and advance the proof epoch so
    /// any in-flight proof is ignored. Returns `true` if the pair was on direct.
    pub fn leave_direct(&mut self) -> bool {
        if !self.on {
            return false;
        }
        self.on = false;
        self.provisional = false;
        self.samples = Samples::default();
        self.epoch = self.epoch.wrapping_add(1);
        true
    }

    /// Apply the result of a completed handshake proof at `now`.
    ///
    /// A proof whose `epoch` no longer matches `self.epoch` is ignored
    /// ([`ProofOutcome::Stale`]). A successful proof clears any back-off for its address.
    /// A failed proof records an expiring exponential back-off (30 s doubling to 10 min)
    /// and leaves the direct path if that address is carrying the pair.
    pub fn finish_proof(
        &mut self,
        token: ProofToken,
        succeeded: bool,
        now: Duration,
    ) -> ProofOutcome {
        if token.epoch != self.epoch {
            return ProofOutcome::Stale;
        }
        let key = direct_probe::canonical(token.address);
        if succeeded {
            self.provisional = false;
            self.backoff.remove(&key);
            return ProofOutcome::Proven;
        }
        let failures = self
            .backoff
            .get(&key)
            .map_or(1, |entry| entry.failures.saturating_add(1));
        let wait = backoff_duration(failures);
        self.backoff.insert(
            key,
            BackoffEntry {
                failures,
                until: now.saturating_add(wait),
            },
        );
        if direct_probe::canonical(self.endpoint) != key {
            return ProofOutcome::Rejected { left_direct: false };
        }
        self.samples = Samples::default();
        self.answered = false;
        self.heard = None;
        let left_direct = self.leave_direct();
        ProofOutcome::Rejected { left_direct }
    }

    /// Handle a proof that the engine dropped before it finished (for example because a
    /// candidate walk or snapshot apply moved the peer; #580, J1716).
    ///
    /// A stale epoch is ignored. Otherwise, if `token.address` is still the current direct
    /// endpoint, the pair leaves direct and clears stale probe state without adding a
    /// back-off for the address.
    pub fn supersede_proof(&mut self, token: ProofToken) -> ProofOutcome {
        if token.epoch != self.epoch {
            return ProofOutcome::Stale;
        }
        if direct_probe::canonical(self.endpoint) != direct_probe::canonical(token.address) {
            return ProofOutcome::Superseded { left_direct: false };
        }
        self.samples = Samples::default();
        self.answered = false;
        self.heard = None;
        let left_direct = self.leave_direct();
        ProofOutcome::Superseded { left_direct }
    }

    /// Handle a network change: advance the proof epoch so in-flight proofs from the old
    /// network are ignored, and clear all address back-offs so every direct address is
    /// tried immediately on the new network.
    ///
    /// A provisional move ends here: its proof can no longer reject it, so it would hold the
    /// pair on an address that may be silent. Returns `true` if the pair left direct; the caller
    /// then settles it onto a relay, and the path rule starts a new move with a new proof once
    /// the address answers probes on the new network.
    #[must_use]
    pub fn network_changed(&mut self) -> bool {
        self.epoch = self.epoch.wrapping_add(1);
        self.backoff.clear();
        if self.provisional && self.leave_direct() {
            // Clear stale probe state from the old network so a candidate answering on the
            // new network is adopted at once without waiting `DIRECT_SILENT` (#580, J1707 P2).
            self.answered = false;
            self.heard = None;
            return true;
        }
        false
    }

    /// Replace the peer's direct addresses with `addresses` (configured endpoint first).
    ///
    /// A pair on direct stays there if its current `endpoint` is still listed. Otherwise
    /// it leaves direct (returning `true` if it was on direct) and probes the new list
    /// from its first address. Back-offs for removed addresses are pruned.
    pub fn readdress(&mut self, addresses: &[SocketAddr]) -> bool {
        let Some((first, _)) = addresses.split_first() else {
            return false;
        };
        let canonical_new: Vec<SocketAddr> = addresses
            .iter()
            .map(|address| direct_probe::canonical(*address))
            .collect();
        self.backoff
            .retain(|address, _| canonical_new.contains(address));
        let keep = self.on && addresses.contains(&self.endpoint);
        let next_endpoint = if keep { self.endpoint } else { *first };
        let mut left_direct = false;
        if next_endpoint != self.endpoint {
            left_direct = self.leave_direct();
            self.endpoint = next_endpoint;
            self.samples = Samples::default();
            self.answered = false;
            self.heard = None;
        }
        self.others = addresses
            .iter()
            .copied()
            .filter(|address| *address != self.endpoint)
            .collect();
        left_direct
    }
}

/// Unit tests for [`PairDirectState`], back-off expiry, and stale-proof rejection.
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Build a loopback socket address on `port`.
    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    /// P1b: `DIRECT_PROOF_WAIT` covers two full engine handshake attempts (each up to
    /// 5 s `REKEY_TIMEOUT` + 333 ms max jitter) with margin for the second round trip.
    #[test]
    fn direct_proof_wait_covers_two_engine_attempts() {
        assert!(
            DIRECT_PROOF_WAIT > ENGINE_ATTEMPT_UPPER_BOUND * 2,
            "DIRECT_PROOF_WAIT ({DIRECT_PROOF_WAIT:?}) must exceed two engine attempts ({:?})",
            ENGINE_ATTEMPT_UPPER_BOUND * 2
        );
    }

    /// P1a: failed proofs back off exponentially (30 s doubling to 10 min) and expire
    /// automatically without needing any network-change event; a later proof success resets
    /// the back-off to 30 s.
    #[test]
    fn backoff_doubles_to_ten_minutes_expires_and_resets_on_success() {
        let expected_secs = [30, 60, 120, 240, 480, 600, 600];
        for (index, &secs) in expected_secs.iter().enumerate() {
            let failures = u32::try_from(index + 1).unwrap_or(u32::MAX);
            assert_eq!(backoff_duration(failures), Duration::from_secs(secs));
        }

        let primary = addr(5001);
        let mut state = PairDirectState::new(primary, false);
        let mut now = Duration::from_secs(10);

        for &secs in &expected_secs[..3] {
            assert!(state.probe_targets(now).contains(&primary));
            let token = state.enter_direct();
            let outcome = state.finish_proof(token, false, now);
            assert_eq!(outcome, ProofOutcome::Rejected { left_direct: true });
            assert!(!state.on_direct());
            assert!(state.is_backed_off(primary, now));
            assert!(!state.probe_targets(now).contains(&primary));
            // Still backed off 1 ms before expiry.
            let just_before =
                now + Duration::from_secs(secs).saturating_sub(Duration::from_millis(1));
            assert!(state.is_backed_off(primary, just_before));
            assert!(!state.probe_targets(just_before).contains(&primary));
            // Automatically eligible at expiry, with no network-change event.
            now += Duration::from_secs(secs);
            assert!(!state.is_backed_off(primary, now));
            assert!(state.probe_targets(now).contains(&primary));
        }

        // A successful proof resets consecutive failures back to 0 (next failure is 30 s).
        let token = state.enter_direct();
        assert_eq!(state.finish_proof(token, true, now), ProofOutcome::Proven);
        assert!(state.on_direct());
        let token = state.enter_direct();
        assert_eq!(
            state.finish_proof(token, false, now),
            ProofOutcome::Rejected { left_direct: true }
        );
        assert!(state.is_backed_off(primary, now + Duration::from_secs(29)));
        assert!(!state.is_backed_off(primary, now + Duration::from_secs(30)));
    }

    /// P1c: a proof that started before a network change is ignored and cannot back off
    /// the address on the new network. The unproven move itself ends with the change.
    #[test]
    fn stale_proof_after_network_change_is_ignored() {
        let primary = addr(5002);
        let mut state = PairDirectState::new(primary, false);
        let token = state.enter_direct();
        assert!(state.network_changed(), "an unproven move ends");
        assert!(
            !state.network_changed(),
            "a second change has nothing to end"
        );
        let now = Duration::from_secs(20);
        assert_eq!(state.finish_proof(token, false, now), ProofOutcome::Stale);
        assert_eq!(state.finish_proof(token, true, now), ProofOutcome::Stale);
        assert!(!state.is_backed_off(primary, now));
        assert!(!state.on_direct());
        // A proven path, and one that was never a move, stay.
        let token = state.enter_direct();
        assert_eq!(state.finish_proof(token, true, now), ProofOutcome::Proven);
        assert!(!state.network_changed());
        assert!(state.on_direct());
        let mut saved = PairDirectState::new(primary, true);
        assert!(!saved.network_changed());
        assert!(saved.on_direct());
    }

    /// P1c: a proof that started before a return to relay is ignored even if the pair
    /// later moves back to direct on the same address.
    #[test]
    fn stale_proof_after_return_to_relay_is_ignored() {
        let primary = addr(5003);
        let mut state = PairDirectState::new(primary, false);
        let old_token = state.enter_direct();
        assert!(state.leave_direct());
        let new_token = state.enter_direct();
        assert_ne!(old_token.epoch, new_token.epoch);
        let now = Duration::from_secs(30);
        assert_eq!(
            state.finish_proof(old_token, false, now),
            ProofOutcome::Stale
        );
        assert!(state.on_direct());
        assert!(!state.is_backed_off(primary, now));
    }

    /// P1d: when a direct move fails its proof, the primary address backs off and another
    /// answering candidate is adopted immediately.
    #[test]
    fn failed_primary_allows_candidate_adoption_immediately() {
        let primary = addr(5004);
        let candidate = addr(5005);
        let mut state = PairDirectState::new(primary, false);
        state.set_candidates(vec![candidate]);
        let now = Duration::from_secs(5);
        assert!(state.heard_from(now, direct_probe::canonical(primary), false));
        let token = state.enter_direct();
        assert_eq!(
            state.finish_proof(token, false, now),
            ProofOutcome::Rejected { left_direct: true }
        );
        assert_eq!(state.probe_targets(now), vec![candidate]);
        assert!(state.heard_from(now, direct_probe::canonical(candidate), false));
        assert_eq!(state.endpoint(), candidate);
    }

    /// `network_changed` clears active back-offs so addresses are probed immediately on
    /// the new network.
    #[test]
    fn network_change_clears_backoff() {
        let primary = addr(5006);
        let mut state = PairDirectState::new(primary, false);
        let now = Duration::from_secs(10);
        let token = state.enter_direct();
        let _ = state.finish_proof(token, false, now);
        assert!(state.is_backed_off(primary, now));
        assert!(!state.network_changed());
        assert!(!state.is_backed_off(primary, now));
        assert_eq!(state.probe_targets(now), vec![primary]);
    }

    /// `readdress` keeps an active direct endpoint if it is still listed, and leaves
    /// direct (bumping the proof epoch) if the active endpoint disappears.
    #[test]
    fn readdress_keeps_listed_direct_or_leaves_removed_direct() {
        let a = addr(5010);
        let b = addr(5011);
        let c = addr(5012);
        let mut state = PairDirectState::new(a, true);
        let token = state.enter_direct();
        // `a` is still listed: stay on direct, epoch intact.
        assert!(!state.readdress(&[b, a]));
        assert!(state.on_direct());
        assert_eq!(state.endpoint(), a);
        assert_eq!(state.current_proof_token(), Some(token));

        // `a` is removed: leave direct, epoch advances, old proof becomes stale.
        assert!(state.readdress(&[b, c]));
        assert!(!state.on_direct());
        assert_eq!(state.endpoint(), b);
        assert_eq!(
            state.finish_proof(token, false, Duration::from_secs(10)),
            ProofOutcome::Stale
        );
    }

    /// Ending a provisional direct move on `network_changed` clears stale `heard` and
    /// `answered` state so a candidate answering on the new network is adopted at once
    /// without waiting `DIRECT_SILENT` (#580, J1707 P2).
    #[test]
    fn network_change_ending_provisional_move_clears_heard_and_answered() {
        let primary = addr(5020);
        let candidate = addr(5021);
        let mut state = PairDirectState::new(primary, false);
        state.set_candidates(vec![candidate]);
        let t0 = Duration::from_secs(5);
        assert!(state.heard_from(t0, direct_probe::canonical(primary), false));
        state.record_sample(t0, Duration::from_millis(10), false);
        let _token = state.enter_direct();

        assert!(state.network_changed());
        assert!(!state.on_direct());
        // Within DIRECT_SILENT of t0, an answering candidate must be adopted immediately.
        let t1 = t0 + Duration::from_secs(1);
        assert!(
            state.heard_from(t1, direct_probe::canonical(candidate), false),
            "stale heard timestamp delayed candidate adoption on the new network"
        );
        assert_eq!(state.endpoint(), candidate);
    }

    /// A proof superseded by the engine leaves direct without backing off the address
    /// (#580, J1716).
    #[test]
    fn superseded_proof_leaves_direct_without_backoff() {
        let primary = addr(5022);
        let mut state = PairDirectState::new(primary, false);
        let now = Duration::from_secs(10);
        let token = state.enter_direct();
        assert_eq!(
            state.supersede_proof(token),
            ProofOutcome::Superseded { left_direct: true }
        );
        assert!(!state.on_direct());
        assert!(!state.is_backed_off(primary, now));
        assert_eq!(state.probe_targets(now), vec![primary]);
        // A stale token is ignored.
        assert_eq!(state.supersede_proof(token), ProofOutcome::Stale);
    }
}
