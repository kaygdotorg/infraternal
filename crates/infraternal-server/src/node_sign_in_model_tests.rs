//! An exhaustive model of one (sign-in, terminal, node) triple, checked against the
//! invariants of docs/design/node-authorization-state-machine.md (#580, round 5).
//!
//! Every order of the events is explored breadth first with a bound on how often
//! each can happen: rule commits (with or without their revision bump), the read and
//! the commit of issuing a permit, the engine's two reads (rows, then the grant) and
//! its apply, the send and the node's apply of a cut, the acknowledgement or its
//! loss, a failing disk write, a down link, the renewal of a connection's end, time
//! (boot-clock ticks) and a wall-clock jump, the retention of a denial and the
//! give-up of an undelivered cut, a server-route viewer, the shell's effective
//! account, a sign-out, a sign-in that is extended, a server crash, a node crash and
//! the node's restart with the coordinator away (HTTPS-only or with an endpoint).
//!
//! In each reachable state the invariants hold; and from each reachable state,
//! running every pending step to completion reaches a quiescent state where
//! what is left open is exactly what the rules and the session allow.
//!
//! The model is the specification the implementation follows: a change to the
//! protocol changes this file first. Each [`Fault`] is a deliberately broken
//! variant of one rule; [`every_broken_variant_turns_the_model_red`] runs them all
//! and requires each to violate an invariant.
use std::collections::{BTreeSet, HashSet, VecDeque};

/// The generation that stands for a whole sign-in.
const MAX: u8 = 255;
/// The most a connection may run from its admission or its last renewal (seven days).
const MAXS: u8 = 2;
/// How long a signed permission can still be presented.
const PERMIT_LIFE: u8 = 1;
/// How long a node keeps a denial (longer than a permission can be presented).
const RETENTION: u8 = 3;
/// A renewal is due this long before the end.
const RENEW_BEFORE: u8 = 1;
/// The last tick of the model's clock.
const LAST_TICK: u8 = 5;
/// The end of the grant key's certificate.
const CERT_END: u8 = 6;

/// One deliberately broken rule, or `None` for the design.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Fault {
    /// The design.
    None,
    /// The pass reads the grant before the rows (J1668: stale cut after a restore).
    GrantBeforeRows,
    /// A rule commit does not bump the revision.
    NoRevisionBump,
    /// A server restart loses the queued cut.
    LoseQueuedEnd,
    /// The node forgets a denial sooner than a permission can be presented.
    ShortRetention,
    /// A direct open of an account the host lacks falls back to root.
    FallbackToRoot,
    /// A rule change does not cut the server-route viewer.
    NoViewerCut,
    /// A raised cut keeps the first cut's date at the node.
    InheritedDenialDate,
    /// A raised cut keeps the first cut's give-up time on the server.
    InheritedGiveUp,
    /// The node acknowledges a cut before it is on disk and attached.
    AckBeforeDurable,
    /// The end is measured on the wall clock instead of the boot clock.
    WallClockBound,
    /// The restored view is published only when the server link dials an endpoint.
    RestoreOnlyOnDial,
    /// Nothing renews the end of an open connection.
    NoRenewal,
    /// The server stores the deadline it asked for, not the one the signer
    /// shortened it to, and schedules the renewal from it.
    StoreRequestedDeadline,
    /// A renewal is sent while the rule pass is incomplete or a revision waits.
    RenewUnfenced,
    /// A revision whose server-route viewer verdict could not be read is
    /// consumed with no retry.
    ViewerReadConsumes,
    /// The node keeps serving a connection for a grace after a cut.
    GraceServes,
}

/// The whole state of the triple, server, node and client.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "a model state is a flat record of independent facts; grouping them would hide the steps"
)]
struct M {
    /// The variant under test.
    fault: Fault,
    /// The scope: `false` explores authority (rules, snapshots, cuts, crashes, the
    /// account, the viewer, the restart) with no clock; `true` explores time (ends,
    /// renewals, retention, give-up, the wall clock, a down link) with the rest cut
    /// down to what time interacts with. Together they cover every rule; neither
    /// alone fits in a test run.
    timed: bool,
    /// Within the time scope, the narrower one that explores the stored deadline
    /// against a rotating certificate, an unreadable rule pass and the grace.
    fence: bool,
    /// The end of the grant key's certificate now; a rotation moves it later.
    cert_end: u8,
    /// Rotations of the certificate so far.
    rotations: u8,
    /// Whether the rules cannot be read now (a failed read; it recovers).
    unreadable: bool,
    /// Failed-read episodes so far.
    flaky: u8,
    /// Ghost: a renewal was sent while the rule pass was incomplete.
    bad_renewal: bool,
    /// Whether the node's server link is HTTPS only (no endpoint to dial).
    https_only: bool,
    /// Whether the rules allow the account now.
    allowed: bool,
    /// The committed rule revision.
    rev: u8,
    /// The revision the engine has applied.
    done_rev: u8,
    /// The highest generation issued.
    issued: u8,
    /// The recorded permission: (generation, revision it was recorded under, end
    /// signed, when it was issued).
    row: Option<(u8, u8, u8, u8)>,
    /// The cut still to deliver, through this generation; 0 is none.
    ends: u8,
    /// When that cut was last raised (a tick).
    ends_born: u8,
    /// Whether the sign-in's session exists.
    alive: bool,
    /// The sign-in's end (a tick); it slides while the person is active.
    signin_end: u8,
    /// An issue step that read the revision and found the rules allowing.
    issuing: Option<u8>,
    /// An engine pass in progress: (revision, row generation read, grant read, alive).
    snap: Option<Snap>,
    /// A cut on its way to the node.
    inflight: Option<u8>,
    /// An acknowledgement on its way back.
    acking: Option<u8>,
    /// A renewal on its way to the node: (generation, new end).
    renewing: Option<(u8, u8)>,
    /// Whether the coordinator can reach the node.
    link_up: bool,
    /// The node's enforced denial, through this generation (memory).
    denied: u8,
    /// The node's stored denial; what survives a restart.
    stored: u8,
    /// When the node learned its newest cut (a tick).
    denied_at: u8,
    /// Whether the node has published its restored view, opened its listener and
    /// attached its denial file.
    published: bool,
    /// The listener is open (and the file attached).
    listening: bool,
    /// The node's open connections: (generation, end on the boot clock, last
    /// granted or renewed at, end as the wall clock reads it).
    conns: BTreeSet<(u8, u8, u8, i8)>,
    /// Permits signed and not yet presented: (generation, issued at, end signed).
    permits: BTreeSet<(u8, u8, u8)>,
    /// Streams that were admitted and may be resumed with their expired permission
    /// until their own end: (generation, end). Only the time scope uses it.
    resumes: BTreeSet<(u8, u8)>,
    /// A server-route viewer is attached.
    viewer: bool,
    /// The shell the node opened: `Some(true)` runs as root, `Some(false)` as the
    /// recorded account; `None` before any.
    shell: Option<bool>,
    /// Whether the host has the account the shell was asked for.
    host_has_account: bool,
    /// The boot clock.
    t: u8,
    /// The wall clock minus the boot clock (a jump moves it, never the boot clock).
    skew: i8,
    /// Ghost: the highest cut the node ever enforced, never reset.
    high_cut: u8,
    /// Ghost: the highest cut the node ever acknowledged: after that it must hold.
    acked_cut: u8,
    /// Ghost: an undelivered cut was dropped while a connection it covers lived.
    lost_cut: bool,
    /// Ghost: a cut was applied to a permission issued under rules newer than the
    /// ones the pass read.
    stale_cut: bool,
    /// Counters that bound the exploration.
    toggles: u8,
    issues: u8,
    server_crashes: u8,
    node_crashes: u8,
    link_flips: u8,
    jumps: u8,
    extensions: u8,
    viewers: u8,
    disk_failures: u8,
}

/// What an engine pass has read so far.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Snap {
    /// The revision read with the rows.
    rev: u8,
    /// The generation of the row read, once read.
    #[allow(
        clippy::option_option,
        reason = "outer: not read yet; inner: no row existed when it was read"
    )]
    row_gen: Option<Option<u8>>,
    /// The grant read, once read.
    allowed: Option<bool>,
    /// Whether the sign-in lived when read.
    alive: bool,
}

impl M {
    /// The start: rules allow, the session lives, nothing issued, node just started.
    fn new(fault: Fault, https_only: bool, scope: Scope) -> Self {
        let (timed, fence) = (scope != Scope::Authority, scope == Scope::Fence);
        Self {
            fault,
            timed,
            fence,
            cert_end: if fence { 3 } else { CERT_END },
            rotations: 0,
            unreadable: false,
            flaky: 0,
            bad_renewal: false,
            https_only,
            allowed: true,
            rev: 1,
            done_rev: 1,
            issued: 0,
            row: None,
            ends: 0,
            ends_born: 0,
            alive: true,
            signin_end: 4,
            issuing: None,
            snap: None,
            inflight: None,
            acking: None,
            renewing: None,
            link_up: true,
            denied: 0,
            stored: 0,
            denied_at: 0,
            published: false,
            listening: false,
            conns: BTreeSet::new(),
            permits: BTreeSet::new(),
            resumes: BTreeSet::new(),
            viewer: false,
            shell: None,
            host_has_account: true,
            t: 0,
            skew: 0,
            high_cut: 0,
            acked_cut: 0,
            lost_cut: false,
            stale_cut: false,
            toggles: 0,
            issues: 0,
            server_crashes: 0,
            node_crashes: 0,
            link_flips: 0,
            jumps: 0,
            extensions: 0,
            viewers: 0,
            disk_failures: 0,
        }
    }

    /// The most a connection may run: longer in the fence scope, where a certificate
    /// that ends soon must leave room for a renewal after the permission's life.
    const fn maxs(&self) -> u8 {
        if self.fence { 3 } else { MAXS }
    }

    /// The end a connection admitted or renewed now would get: the least of the
    /// maximum stream, the sign-in's end and the key's end (all boot-clock ticks).
    fn end_now(&self, signed: u8) -> u8 {
        (self.t + self.maxs()).min(signed).min(self.cert_end)
    }

    /// Whether a renewal step is enabled (the server's timer has fired).
    fn renewal_due(&self) -> Option<(u8, u8)> {
        let (generation, _, until, issued) = self.row?;
        // Due a day before the end, which is long after the permit itself could
        // still be presented, so a renewal never meets a permit that is not yet open.
        if !self.timed
            || self.fault == Fault::NoRenewal
            || self.t < issued + PERMIT_LIFE
            || !self.alive
            || !self.link_up
            || self.renewing.is_some()
            || self.t + RENEW_BEFORE < until
            || (self.fault != Fault::RenewUnfenced
                && (self.done_rev != self.rev || self.snap.is_some() || self.unreadable))
        {
            return None;
        }
        let new = (self.t + self.maxs())
            .min(self.signin_end)
            .min(self.cert_end);
        (new > until).then_some((generation, new))
    }

    /// The steps the system itself takes (everything but the world's choices).
    fn system_steps(&self) -> Vec<Self> {
        let mut next = Vec::new();
        // Issue, commit: only if the revision is unchanged and the session lives.
        if let Some(read) = self.issuing {
            let mut s = self.clone();
            s.issuing = None;
            if s.rev == read && s.alive {
                s.issued += 1;
                let until = (s.t + s.maxs()).min(s.signin_end).min(s.cert_end);
                // The record keeps the signed deadline; the broken variant keeps the
                // one that was asked for, before the certificate shortened it.
                let stored = if s.fault == Fault::StoreRequestedDeadline {
                    (s.t + s.maxs()).min(s.signin_end)
                } else {
                    until
                };
                s.row = Some((s.issued, read, stored, s.t));
                s.permits.insert((s.issued, s.t, until));
                s.issues += 1;
            }
            next.push(s);
        }
        // Engine, first read: the rows (the design) or the grant (the broken order).
        if self.snap.is_none()
            && !self.unreadable
            && (self.done_rev < self.rev || (!self.alive && self.row.is_some()))
        {
            let mut s = self.clone();
            s.snap = Some(if self.fault == Fault::GrantBeforeRows {
                Snap {
                    rev: s.rev,
                    row_gen: None,
                    allowed: Some(s.allowed),
                    alive: s.alive,
                }
            } else {
                Snap {
                    rev: s.rev,
                    row_gen: Some(s.row.map(|row| row.0)),
                    allowed: None,
                    alive: s.alive,
                }
            });
            next.push(s);
        }
        // Engine, second read: the grant (the design) or the rows (the broken order).
        if let Some(snap) = self.snap
            && !self.unreadable
            && (snap.row_gen.is_none() || snap.allowed.is_none())
        {
            let mut s = self.clone();
            if let Some(read) = &mut s.snap {
                if read.row_gen.is_none() {
                    read.row_gen = Some(self.row.map(|row| row.0));
                }
                if read.allowed.is_none() {
                    read.allowed = Some(self.allowed);
                }
            }
            next.push(s);
        }
        // Engine, apply: one transaction.
        if let Some(Snap {
            rev,
            row_gen: Some(row_gen),
            allowed: Some(allowed),
            alive,
        }) = self.snap
            && (!self.unreadable || self.fault == Fault::ViewerReadConsumes)
        {
            let mut s = self.clone();
            s.snap = None;
            if !alive {
                if s.row.is_some() {
                    s.raise(MAX);
                    s.row = None;
                }
            } else if !allowed {
                if let Some(g) = row_gen {
                    if s.row.is_some_and(|row| row.0 == g && row.1 > rev) {
                        s.stale_cut = true;
                    }
                    s.raise(g);
                    // Compare and delete: a newer permission survives.
                    if s.row.map(|row| row.0) == Some(g) {
                        s.row = None;
                    }
                }
                // The server route is cut by the same pass, through the same revision.
                let verdict_unread = s.unreadable && s.fault == Fault::ViewerReadConsumes;
                if s.fault != Fault::NoViewerCut && !verdict_unread {
                    s.viewer = false;
                }
            }
            s.done_rev = s.done_rev.max(rev);
            next.push(s);
        }
        // Renewal: the server's timer fires and tells the node a later end.
        if let Some((generation, new)) = self.renewal_due() {
            let mut s = self.clone();
            if s.done_rev != s.rev || s.snap.is_some() || s.unreadable {
                s.bad_renewal = true;
            }
            s.renewing = Some((generation, new));
            next.push(s);
        }
        // Send a cut over a working link.
        if self.link_up && self.inflight.is_none() && self.ends != 0 {
            let mut s = self.clone();
            s.inflight = Some(s.ends);
            next.push(s);
        }
        // Node apply of a cut: enforce at once; durable and attached first, then acknowledge.
        if let Some(through) = self.inflight {
            let broken = self.fault == Fault::AckBeforeDurable;
            let mut s = self.clone();
            s.inflight = None;
            s.enforce(through);
            if self.listening {
                // The file is attached: stored, then acknowledged.
                let mut stored = s.clone();
                stored.stored = stored.denied;
                stored.acking = Some(through);
                stored.acked_cut = stored.acked_cut.max(through);
                next.push(stored);
                // The disk write fails: enforced in memory, never acknowledged
                // (the broken variant acknowledges anyway).
                if !self.timed && self.disk_failures < 1 {
                    let mut failed = s.clone();
                    failed.disk_failures += 1;
                    failed.acking = broken.then_some(through);
                    if broken {
                        failed.acked_cut = failed.acked_cut.max(through);
                    }
                    next.push(failed);
                }
            } else {
                // No file attached yet: enforced in memory, not acknowledged; the
                // server keeps the cut and sends it again (the broken variant
                // acknowledges it).
                s.acking = broken.then_some(through);
                if broken {
                    s.acked_cut = s.acked_cut.max(through);
                }
                next.push(s);
            }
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
        // Renewal arrives at the node.
        if let Some((generation, new)) = self.renewing {
            let mut s = self.clone();
            s.renewing = None;
            if s.listening && s.denied < generation {
                // The node accepted: the server stores the new end (a lost renewal
                // leaves the old one, so it is due again).
                if let Some(row) = &mut s.row
                    && row.0 == generation
                {
                    row.2 = new;
                }
                let granted = s.t;
                let wall = s.skew;
                s.conns = s
                    .conns
                    .iter()
                    .map(|&(g, end, at, wend)| {
                        if g == generation && g > s.denied && new > end {
                            (g, new, granted, wall_end(new, wall))
                        } else {
                            (g, end, at, wend)
                        }
                    })
                    .collect();
            }
            next.push(s);
        }
        // A client presents a permit; the node checks and registers atomically.
        if self.listening {
            for permit in &self.permits {
                let mut s = self.clone();
                s.permits.remove(permit);
                let &(generation, _, until) = permit;
                if generation > s.denied {
                    // The shell is opened with the account the coordinator recorded.
                    if s.shell.is_none() {
                        if s.host_has_account {
                            s.shell = Some(false);
                        } else if s.fault == Fault::FallbackToRoot {
                            s.shell = Some(true);
                        } else {
                            next.push(s);
                            continue;
                        }
                    }
                    let end = s.end_now(until);
                    let wall = s.skew;
                    if end > s.t {
                        s.conns.insert((generation, end, s.t, wall_end(end, wall)));
                        if s.timed {
                            s.resumes.insert((generation, end));
                        }
                    }
                }
                next.push(s);
            }
            // A closed stream is resumed with its expired permission, within its end.
            for &(generation, end) in &self.resumes {
                if generation > self.denied
                    && end > self.t
                    && !self.conns.iter().any(|c| c.0 == generation)
                {
                    let mut s = self.clone();
                    s.conns
                        .insert((generation, end, s.t, wall_end(end, s.skew)));
                    next.push(s);
                }
            }
        }
        // Node: restore the saved view and publish it. With an endpoint the dial
        // asks for it; the design asks at start whichever link is used.
        if !self.published && (self.fault != Fault::RestoreOnlyOnDial || !self.https_only) {
            let mut s = self.clone();
            s.published = true;
            next.push(s);
        }
        // Node: bind the listener once the view is published; it attaches its file.
        if self.published && !self.listening {
            let mut s = self.clone();
            s.listening = true;
            next.push(s);
        }
        next
    }

    /// Raise the cut still to deliver to `through`: a larger cut is a new fact with
    /// its own give-up time.
    fn raise(&mut self, through: u8) {
        if self.ends == 0 {
            self.ends = through;
            self.ends_born = self.t;
        } else if through > self.ends {
            self.ends = through;
            if self.fault != Fault::InheritedGiveUp {
                self.ends_born = self.t;
            }
        }
    }

    /// The node enforces a cut at once: denial in memory, connections closed.
    fn enforce(&mut self, through: u8) {
        if through > self.denied {
            // A larger cut is a new fact with its own date; the broken variant
            // keeps the date of the denial it raises.
            if self.fault != Fault::InheritedDenialDate || self.denied == 0 {
                self.denied_at = self.t;
            }
            self.denied = through;
        }
        self.high_cut = self.high_cut.max(through);
        let denied = self.denied;
        if self.fault != Fault::GraceServes {
            self.conns.retain(|&(generation, ..)| generation > denied);
        }
    }

    /// Every step, including the world's choices.
    fn steps(&self) -> Vec<Self> {
        let mut next = self.system_steps();
        // A rule commit flips the rules and bumps the revision atomically.
        if self.toggles < if self.fence { 2 } else { 3 } {
            let mut s = self.clone();
            s.allowed = !s.allowed;
            if s.fault != Fault::NoRevisionBump {
                s.rev += 1;
            }
            s.toggles += 1;
            next.push(s);
        }
        // Issue, read.
        if self.issuing.is_none() && self.issues < 2 && self.alive && self.allowed {
            let mut s = self.clone();
            s.issuing = Some(s.rev);
            next.push(s);
        }
        // Sign-out: the session ends, and with it the server-route viewer.
        if self.alive {
            let mut s = self.clone();
            s.alive = false;
            s.viewer = false;
            next.push(s);
        }
        // The sign-in is extended. It slides to thirty days from now on every
        // activity, so an active person's end is always far beyond a permit's
        // seven days; the model lets it move only before the first permit, where
        // it can still change what that permit is signed for.
        if self.timed
            && !self.fence
            && self.alive
            && self.extensions < 1
            && self.issues == 0
            && self.issuing.is_none()
        {
            let mut s = self.clone();
            s.signin_end += 1;
            s.extensions += 1;
            next.push(s);
        }
        // A server-route viewer attaches while the rules allow.
        if !self.timed && self.alive && self.allowed && !self.viewer && self.viewers < 2 {
            let mut s = self.clone();
            s.viewer = true;
            s.viewers += 1;
            next.push(s);
        }
        // A lost acknowledgement: the server will resend.
        if self.acking.is_some() {
            let mut s = self.clone();
            s.acking = None;
            next.push(s);
        }
        // The server crashes: what is not durable is lost.
        if !self.timed && self.server_crashes < 1 {
            let mut s = self.clone();
            s.server_crashes += 1;
            s.issuing = None;
            s.snap = None;
            s.acking = None;
            s.renewing = None;
            if s.fault == Fault::LoseQueuedEnd {
                s.ends = 0;
            }
            next.push(s);
        }
        // The node crashes or restarts: connections close, the stored denial stays,
        // and it must publish its view and bind its listener again.
        if !self.timed && self.node_crashes < 1 {
            let mut s = self.clone();
            s.node_crashes += 1;
            s.conns.clear();
            s.inflight = None;
            s.renewing = None;
            s.denied = s.stored;
            s.published = false;
            s.listening = false;
            next.push(s);
        }
        // The grant key's certificate is replaced by one that ends later.
        if self.fence && self.rotations < 1 {
            let mut s = self.clone();
            s.cert_end = CERT_END;
            s.rotations += 1;
            next.push(s);
        }
        // The rules cannot be read for a while: a failed read, which recovers.
        if (self.fence || !self.timed) && self.flaky < 2 {
            let mut s = self.clone();
            s.unreadable = !s.unreadable;
            s.flaky += 1;
            next.push(s);
        }
        // The coordinator's link to the node goes down or comes back.
        if self.timed && !self.fence && self.link_flips < 1 {
            let mut s = self.clone();
            s.link_up = !s.link_up;
            s.link_flips += 1;
            if !s.link_up {
                s.inflight = None;
                s.renewing = None;
            }
            next.push(s);
        }
        // The host loses the account (before any shell was opened).
        if !self.timed && self.host_has_account && self.shell.is_none() {
            let mut s = self.clone();
            s.host_has_account = false;
            next.push(s);
        }
        // The wall clock jumps; the boot clock does not.
        if self.timed && !self.fence && self.jumps < 1 {
            for jump in [-2_i8, 2] {
                let mut s = self.clone();
                s.skew += jump;
                s.jumps += 1;
                next.push(s);
            }
        }
        // Time passes, unless the server's renewal timer has fired and not run yet.
        if self.timed && self.t < LAST_TICK && self.renewal_due().is_none() {
            next.push(self.tick());
        }
        next
    }

    /// One tick of the boot clock: ends are reached, permits and denials age, an
    /// undelivered cut is given up.
    fn tick(&self) -> Self {
        let mut s = self.clone();
        s.t += 1;
        let (t, skew, fault) = (s.t, s.skew, s.fault);
        let denied = s.denied;
        s.conns.retain(|&(generation, ..)| generation > denied);
        s.conns.retain(|&(_, end, _, wend)| {
            if fault == Fault::WallClockBound {
                i16::from(wend) > i16::from(t) + i16::from(skew)
            } else {
                end > t
            }
        });
        s.permits.retain(|&(_, issued, _)| t < issued + PERMIT_LIFE);
        s.resumes.retain(|&(_, end)| end > t);
        let retention = if fault == Fault::ShortRetention {
            1
        } else {
            RETENTION
        };
        if s.denied != 0 && t >= s.denied_at + retention {
            s.denied = 0;
            s.stored = 0;
        }
        // The server keeps an undelivered cut longer than a connection can run, counted
        // from a permission that may still be presented when the cut is made.
        if s.ends != 0 && t > s.ends_born + s.maxs() + PERMIT_LIFE {
            // The cut is dropped; no connection it covers may still be open.
            let ends = s.ends;
            s.lost_cut |= s.conns.iter().any(|&(g, ..)| g <= ends);
            s.ends = 0;
        }
        s
    }

    /// The invariants that hold in every reachable state.
    fn check(&self) {
        assert!(
            self.conns.iter().all(|&(g, ..)| g > self.acked_cut),
            "I1: a connection is open at or below a cut the node acknowledged: {self:?}"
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
        // A restored generation, issued under the current allowing revision, is
        // never covered by a cut: no older grant may be applied to it.
        if self.alive
            && self.allowed
            && let Some((generation, rev, ..)) = self.row
            && rev == self.rev
        {
            assert!(
                self.ends < generation && self.high_cut < generation,
                "R: a cut covers a generation issued under the current allowing rules: {self:?}"
            );
        }
        // A connection never outlives seven days from its admission or renewal on
        // the boot clock, whatever the wall clock does.
        assert!(
            self.conns
                .iter()
                .all(|&(_, _, granted, _)| self.t < granted + self.maxs()),
            "S: a connection outlived its bound on the boot clock: {self:?}"
        );
        assert!(
            !self.bad_renewal,
            "S2: a renewal was sent while the rule pass was incomplete: {self:?}"
        );
        assert!(
            !self.stale_cut,
            "R: a pass cut a permission issued under rules newer than the ones it read: {self:?}"
        );
        assert!(
            !self.lost_cut,
            "D: an undelivered cut was given up while a connection it covers lived: {self:?}"
        );
        // The shell runs as the account that was recorded, never a fallback.
        assert!(
            self.shell != Some(true),
            "A: the shell runs as another account than the recorded one: {self:?}"
        );
    }

    /// Run every step the system owes to completion (no new choices by the world,
    /// no time passing, acknowledgements arrive) and check where it comes to rest.
    fn quiesce(&self) {
        let mut state = self.clone();
        // A failed read recovers; the rest is what the system owes by then.
        state.unreadable = false;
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
        // The listener opens after a restart with no coordinator, whichever link.
        assert!(
            state.listening,
            "Q5: the restored view was never published, so the listener never opened: {state:?}"
        );
        // A connection on a node the coordinator cannot reach stays until its own
        // end (S); a viewer on the server route is cut whatever the link does.
        let open = (!state.conns.is_empty() && state.link_up) || state.viewer;
        assert!(
            !open || (state.alive && state.allowed),
            "Q1: a connection or viewer survives that the rules or the session forbid: {state:?}"
        );
        assert!(
            (state.ends == 0 || !state.link_up) && state.done_rev == state.rev,
            "Q2: a cut or a revision is still owed: {state:?}"
        );
        if state.alive && state.allowed && state.denied != MAX {
            assert!(
                state.denied <= state.issued,
                "Q3: a restored rule could not issue a new generation: {state:?}"
            );
        }
        // A person who is signed in and allowed keeps the open connection: when its
        // end is near and the sign-in reaches further, the renewal has been sent.
        if state.alive
            && state.allowed
            && state.link_up
            && let Some((generation, _, _, issued)) = state.row
            && state.t >= issued + PERMIT_LIFE
        {
            let extendable = (state.t + state.maxs())
                .min(state.signin_end)
                .min(state.cert_end);
            for &(g, end, ..) in &state.conns {
                assert!(
                    !(g == generation && state.t + RENEW_BEFORE >= end && extendable > end),
                    "Q6: an active connection was left to run out its end: {state:?}"
                );
            }
        }
    }
}

/// The wall-clock reading of a boot-clock end, for the broken wall-clock variant.
fn wall_end(end: u8, skew: i8) -> i8 {
    i8::try_from(i16::from(end) + i16::from(skew)).unwrap_or(i8::MAX)
}

/// Which part of the rules a run explores.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scope {
    /// Rules, snapshots, cuts, crashes, the account, the viewer and the restart.
    Authority,
    /// Ends, renewals, retention, give-up, the wall clock and a down link.
    Time,
    /// The stored deadline, a rotating certificate, an unreadable rule pass and
    /// the grace after a cut, with the rest cut down.
    Fence,
}

/// How many states the regular workspace row explores per run. The search is
/// breadth first, so this covers every order of the shortest sequences; the
/// exhaustive runs (millions of states, over a gigabyte) are `#[ignore]`d and run
/// in `scripts/verify nightly`, which prints their state counts as a receipt.
const ROW_BUDGET: usize = 1_000_000;

/// What an exploration found: the states seen, and whether the whole reachable
/// space was covered (`false`: stopped at the budget, every state seen was fine).
struct Explored {
    /// States visited.
    states: usize,
    /// Whether the search ran to the end.
    complete: bool,
}

/// Explore the reachable states of `fault`'s variant, up to `budget` states when
/// one is given (`None`: all of them); what was covered, or the first violated
/// invariant.
fn explore(fault: Fault, scope: Scope, budget: Option<usize>) -> Result<Explored, String> {
    let run = || {
        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();
        let mut next_report = 5_000_000;
        for https_only in [false, true] {
            let start = M::new(fault, https_only, scope);
            seen.insert(start.clone());
            queue.push_back(start);
        }
        let mut complete = true;
        while let Some(state) = queue.pop_front() {
            if budget.is_some_and(|limit| seen.len() >= limit) {
                complete = false;
                break;
            }
            state.check();
            state.quiesce();
            if seen.len() >= next_report {
                next_report += 5_000_000;
                eprintln!(
                    "MODEL progress {fault:?} {scope:?}: {} seen, {} queued",
                    seen.len(),
                    queue.len()
                );
            }
            for next in state.steps() {
                if seen.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }
        Explored {
            states: seen.len(),
            complete,
        }
    };
    std::panic::catch_unwind(run).map_err(|panic| {
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
            .unwrap_or_default()
    })
}

/// Explore `scope` with the design as written and require every invariant to hold.
fn check_green(scope: Scope, budget: Option<usize>) {
    match explore(Fault::None, scope, budget) {
        Ok(Explored { states, complete }) => {
            eprintln!(
                "MODEL {scope:?} scope: {states} states ({}), every invariant holds",
                if complete { "exhaustive" } else { "bounded" }
            );
            assert!(states > 10_000, "the exploration was too small: {states}");
        }
        Err(violation) => panic!("the design violates an invariant: {violation}"),
    }
}

/// Every reachable state of the design satisfies the invariants and comes to rest
/// correctly, in the authority scope and in the time scope.
#[test]
fn every_order_of_issue_cut_end_crash_and_restore_keeps_the_invariants() {
    check_green(Scope::Authority, Some(ROW_BUDGET));
}

/// The same, over every reachable state (nightly; see [`ROW_BUDGET`]).
#[test]
#[ignore = "exhaustive model run: scripts/verify nightly"]
fn exhaustive_every_order_of_issue_cut_end_crash_and_restore_keeps_the_invariants() {
    check_green(Scope::Authority, None);
}

/// The time scope: ends on the boot clock, renewals, retention, give-up, a down
/// link and a wall-clock jump.
#[test]
fn every_order_of_time_renewal_retention_and_give_up_keeps_the_invariants() {
    check_green(Scope::Time, Some(ROW_BUDGET));
}

/// The same, over every reachable state (nightly; see [`ROW_BUDGET`]).
#[test]
#[ignore = "exhaustive model run: scripts/verify nightly"]
fn exhaustive_every_order_of_time_renewal_retention_and_give_up_keeps_the_invariants() {
    check_green(Scope::Time, None);
}

/// The fence scope: the signed deadline kept as signed against a rotating
/// certificate, no renewal while the rule pass is incomplete, and no service after a cut.
#[test]
fn every_order_of_deadline_fence_and_grace_keeps_the_invariants() {
    check_green(Scope::Fence, Some(ROW_BUDGET));
}

/// The same, over every reachable state (nightly; see [`ROW_BUDGET`]).
#[test]
#[ignore = "exhaustive model run: scripts/verify nightly"]
fn exhaustive_every_order_of_deadline_fence_and_grace_keeps_the_invariants() {
    check_green(Scope::Fence, None);
}

/// Each deliberately broken variant violates an invariant, in the scope where its
/// rule lives: the model can tell the failures J1668 named from the design. The
/// messages are printed for the record.
#[test]
fn every_broken_variant_turns_the_model_red() {
    broken_variants(Some(ROW_BUDGET));
}

/// The same, with no bound on the search (nightly; see [`ROW_BUDGET`]).
#[test]
#[ignore = "exhaustive model run: scripts/verify nightly"]
fn exhaustive_every_broken_variant_turns_the_model_red() {
    broken_variants(None);
}

/// Run each broken variant and require its violation.
fn broken_variants(budget: Option<usize>) {
    let faults = [
        (Fault::GrantBeforeRows, Scope::Authority, "R:"),
        (Fault::NoRevisionBump, Scope::Authority, "Q1:"),
        (Fault::LoseQueuedEnd, Scope::Authority, "Q1:"),
        (Fault::FallbackToRoot, Scope::Authority, "A:"),
        (Fault::NoViewerCut, Scope::Authority, "Q1:"),
        (Fault::AckBeforeDurable, Scope::Authority, "Q1:"),
        (Fault::RestoreOnlyOnDial, Scope::Authority, "Q5:"),
        (Fault::ShortRetention, Scope::Time, "Q1:"),
        (Fault::InheritedDenialDate, Scope::Time, "Q1:"),
        (Fault::InheritedGiveUp, Scope::Time, "D:"),
        (Fault::WallClockBound, Scope::Time, "S:"),
        (Fault::NoRenewal, Scope::Time, "Q6:"),
        (Fault::ViewerReadConsumes, Scope::Authority, "Q1:"),
        (Fault::StoreRequestedDeadline, Scope::Fence, "Q6:"),
        (Fault::RenewUnfenced, Scope::Fence, "S2:"),
        (Fault::GraceServes, Scope::Fence, "Q1:"),
    ];
    let mut deep = Vec::new();
    for (fault, scope, expected) in faults {
        match explore(fault, scope, budget) {
            // Within a bound, a violation that lies deeper than the search reaches is
            // reported, not failed: the exhaustive run (no bound) must find every one.
            Ok(Explored { states, complete }) if !complete => {
                eprintln!("DEEP {fault:?}: no violation in the first {states} states");
                deep.push(fault);
            }
            Ok(Explored { states, .. }) => {
                panic!("{fault:?} stayed green over {states} states")
            }
            Err(violation) => {
                let head: String = violation.chars().take(200).collect();
                eprintln!("RED {fault:?}: {head}");
                assert!(
                    violation.starts_with(expected),
                    "{fault:?} failed for another reason: {head}"
                );
            }
        }
    }
    eprintln!("MODEL broken variants left to the exhaustive run: {deep:?}");
}
