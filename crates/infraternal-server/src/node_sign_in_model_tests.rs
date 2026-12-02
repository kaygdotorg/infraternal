//! An exhaustive model of one (sign-in, terminal, node) triple, checked against the
//! invariants of docs/design/node-authorization-state-machine.md (#580, round 4).
//!
//! Every order of the events (rule commits, the two steps of issuing a permission,
//! presenting a permit, the engine's snapshot and apply, send, node apply,
//! acknowledgement or its loss, sign-out, a server crash and a node crash) is
//! explored breadth first with a bound on how often each can happen. In each
//! reachable state the invariants hold; and from each reachable state, running
//! every pending step to completion reaches a quiescent state where the
//! connections left are exactly those the rules and the session allow.
//!
//! The model is the specification the implementation follows: a change to the
//! protocol changes this file first.
use std::collections::{BTreeSet, HashSet, VecDeque};

/// The generation that stands for a whole sign-in.
const MAX: u8 = 255;

/// The whole state of the triple, server, node and client.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct M {
    /// Whether the rules allow the account now.
    allowed: bool,
    /// The committed rule revision.
    rev: u8,
    /// The revision the engine has applied.
    done_rev: u8,
    /// The highest generation issued.
    issued: u8,
    /// The recorded permission: (generation, revision it was recorded under).
    row: Option<(u8, u8)>,
    /// The cut still to deliver, through this generation; 0 is none.
    ends: u8,
    /// Whether the sign-in's session exists.
    alive: bool,
    /// An issue step that read the revision and found the rules allowing.
    issuing: Option<u8>,
    /// An engine snapshot: (revision, row generation, allowed, alive).
    snap: Option<(u8, Option<u8>, bool, bool)>,
    /// A cut on its way to the node.
    inflight: Option<u8>,
    /// An acknowledgement on its way back.
    acking: Option<u8>,
    /// The node's durable denial, through this generation.
    denied: u8,
    /// The node's open connections, by generation.
    conns: BTreeSet<u8>,
    /// Permits signed and not yet presented.
    permits: BTreeSet<u8>,
    /// Counters that bound the exploration.
    toggles: u8,
    issues: u8,
    server_crashes: u8,
    node_crashes: u8,
}

impl M {
    /// The start: rules allow, the session lives, nothing issued.
    fn new() -> Self {
        Self {
            allowed: true,
            rev: 1,
            done_rev: 1,
            issued: 0,
            row: None,
            ends: 0,
            alive: true,
            issuing: None,
            snap: None,
            inflight: None,
            acking: None,
            denied: 0,
            conns: BTreeSet::new(),
            permits: BTreeSet::new(),
            toggles: 0,
            issues: 0,
            server_crashes: 0,
            node_crashes: 0,
        }
    }

    /// The steps the system itself takes (everything but the world's choices:
    /// rule commits, new issue reads, sign-out, crashes, lost acknowledgements).
    fn system_steps(&self) -> Vec<Self> {
        let mut next = Vec::new();
        // Issue, commit: only if the revision is unchanged and the session lives.
        if let Some(read) = self.issuing {
            let mut s = self.clone();
            s.issuing = None;
            if s.rev == read && s.alive {
                s.issued += 1;
                s.row = Some((s.issued, read));
                s.permits.insert(s.issued);
                s.issues += 1;
            }
            next.push(s);
        }
        // Engine, snapshot: when a revision is unapplied or a sign-in ended with a row left.
        if self.snap.is_none() && (self.done_rev < self.rev || (!self.alive && self.row.is_some()))
        {
            let mut s = self.clone();
            s.snap = Some((s.rev, s.row.map(|row| row.0), s.allowed, s.alive));
            next.push(s);
        }
        // Engine, apply: one transaction.
        if let Some((rev, row_gen, allowed, alive)) = self.snap {
            let mut s = self.clone();
            s.snap = None;
            if !alive {
                if s.row.is_some() {
                    s.ends = MAX;
                    s.row = None;
                }
            } else if let Some(g) = row_gen
                && !allowed
            {
                s.ends = s.ends.max(g);
                // Compare and delete: a newer permission survives.
                if s.row.map(|row| row.0) == Some(g) {
                    s.row = None;
                }
            }
            s.done_rev = s.done_rev.max(rev);
            next.push(s);
        }
        // Send.
        if self.inflight.is_none() && self.ends != 0 {
            let mut s = self.clone();
            s.inflight = Some(s.ends);
            next.push(s);
        }
        // Node apply: durable first, then close, then acknowledge.
        if let Some(through) = self.inflight {
            let mut s = self.clone();
            s.inflight = None;
            s.denied = s.denied.max(through);
            let denied = s.denied;
            s.conns.retain(|g| *g > denied);
            s.acking = Some(through);
            next.push(s);
        }
        // Acknowledgement arrives: the server forgets only what it sent.
        if let Some(through) = self.acking {
            let mut s = self.clone();
            s.acking = None;
            if s.ends == through {
                s.ends = 0;
            }
            next.push(s);
        }
        // A client presents a permit; the node checks and registers atomically.
        for permit in &self.permits {
            let mut s = self.clone();
            s.permits.remove(permit);
            if *permit > s.denied {
                s.conns.insert(*permit);
            }
            next.push(s);
        }
        next
    }

    /// Every step, including the world's choices.
    fn steps(&self) -> Vec<Self> {
        let mut next = self.system_steps();
        // A rule commit flips the rules and bumps the revision atomically.
        if self.toggles < 2 {
            let mut s = self.clone();
            s.allowed = !s.allowed;
            s.rev += 1;
            s.toggles += 1;
            next.push(s);
        }
        // Issue, read.
        if self.issuing.is_none() && self.issues < 3 && self.alive && self.allowed {
            let mut s = self.clone();
            s.issuing = Some(s.rev);
            next.push(s);
        }
        // Sign-out.
        if self.alive {
            let mut s = self.clone();
            s.alive = false;
            next.push(s);
        }
        // A lost acknowledgement: the server will resend.
        if self.acking.is_some() {
            let mut s = self.clone();
            s.acking = None;
            next.push(s);
        }
        // The server crashes: what is not durable is lost.
        if self.server_crashes < 1 {
            let mut s = self.clone();
            s.server_crashes += 1;
            s.issuing = None;
            s.snap = None;
            s.acking = None;
            next.push(s);
        }
        // The node crashes: connections close; the denial is durable.
        if self.node_crashes < 1 {
            let mut s = self.clone();
            s.node_crashes += 1;
            s.conns.clear();
            s.inflight = None;
            next.push(s);
        }
        next
    }

    /// The invariants that hold in every reachable state.
    fn check(&self) {
        assert!(
            self.conns.iter().all(|g| *g > self.denied),
            "I1: a connection is open at or below the denial: {self:?}"
        );
        let covered = |through: u8| through == MAX || through <= self.issued;
        assert!(
            covered(self.denied)
                && covered(self.ends)
                && self.inflight.is_none_or(covered)
                && self.acking.is_none_or(covered),
            "I2: a cut reaches a generation never issued: {self:?}"
        );
        if self.row.is_some() && !self.allowed {
            assert!(
                self.done_rev < self.rev || self.snap.is_some(),
                "I3: a disallowed row with no pass owed: {self:?}"
            );
        }
    }

    /// Run every step the system owes to completion (no new choices by the world,
    /// acknowledgements arrive) and check where it comes to rest.
    fn quiesce(&self) {
        let mut state = self.clone();
        for _ in 0..64 {
            // The last step first: an acknowledgement before a resend.
            let Some(next) = state.system_steps().pop() else {
                break;
            };
            state = next;
        }
        assert!(
            state.system_steps().is_empty(),
            "no rest reached: {state:?}"
        );
        assert!(
            state.conns.iter().all(|_| state.alive && state.allowed),
            "Q1: a connection survives that the rules or the session forbid: {state:?}"
        );
        assert!(
            state.ends == 0 && state.done_rev == state.rev,
            "Q2: a cut or a revision is still owed: {state:?}"
        );
        if state.alive && state.allowed && state.denied != MAX {
            assert!(
                state.denied <= state.issued,
                "Q3: a restored rule could not issue a new generation: {state:?}"
            );
        }
    }
}

/// Every reachable state satisfies the invariants and comes to rest correctly.
#[test]
fn every_order_of_issue_cut_end_crash_and_restore_keeps_the_invariants() {
    let start = M::new();
    let mut seen = HashSet::from([start.clone()]);
    let mut queue = VecDeque::from([start]);
    while let Some(state) = queue.pop_front() {
        state.check();
        state.quiesce();
        for next in state.steps() {
            if seen.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }
    assert!(
        seen.len() > 1_000,
        "the exploration was too small: {}",
        seen.len()
    );
}
