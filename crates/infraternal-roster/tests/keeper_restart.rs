//! Keeper restart safety (J1828f, #763, D449).
//!
//! A keeper whose database and continuity record roll back together (a
//! restored disk or VM snapshot, or a cloned VM) cannot tell from its own
//! files that it is behind. These tests pin the fix: after a restart with
//! machines in the roster the keeper waits until live peers confirm its
//! head, halts on proof that a peer is ahead (also past compacted history
//! and after an admin replaced it), and still admits unattended joins a few
//! seconds after a normal restart.

#![cfg(feature = "keeper")]
#![allow(clippy::unwrap_used)]

/// Shared fixtures: deployment, admin, keeper and signed genesis.
mod common;

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{Fixture, machine, order};
use infraternal_roster::keeper::{
    Continuity, Keeper, KeeperError, KeeperRecovery, PEER_SETTLE, Receipt, SetupClaim, TrustedClock,
};
use infraternal_roster::object::{RawSignature, claim_statement, contexts};
use infraternal_roster::setup::{SetupSecret, commit};
use infraternal_roster::{
    InstallationId, Next, Operation, PinStore, PolicyId, RequestId, Role, RoleKey, SetupPolicy,
    Verifier, propose, prove_possession,
};

/// Wall and monotonic time the test sets by hand.
struct Clock {
    /// Trusted wall time in Unix seconds.
    wall: Cell<u64>,
    /// Monotonic time for the settle window and offline windows.
    mono: Cell<Instant>,
}

impl Clock {
    /// A clock at wall time 1 000 and the current instant.
    fn new() -> Self {
        Self {
            wall: Cell::new(1_000),
            mono: Cell::new(Instant::now()),
        }
    }

    /// Move monotonic time forward.
    fn advance(&self, by: Duration) {
        self.mono.set(self.mono.get() + by);
    }
}

impl TrustedClock for Clock {
    fn now(&self) -> Option<u64> {
        Some(self.wall.get())
    }

    fn monotonic_now(&self) -> Instant {
        self.mono.get()
    }
}

/// A second handle on the same role key (the keeper takes ownership).
fn copy_key(k: &RoleKey) -> RoleKey {
    RoleKey {
        delegation_id: k.delegation_id,
        secret: infraternal_sig::SecretKey::from_seed_bytes(zeroize::Zeroizing::new(
            *k.secret.seed_bytes(),
        )),
    }
}

/// A test deployment: fixture, keeper directory and a scratch directory.
struct Setup {
    /// Genesis, admin and keeper key.
    fx: Fixture,
    /// Keeps the directories alive.
    _dir: tempfile::TempDir,
    /// The keeper directory.
    path: PathBuf,
    /// Where snapshots of the keeper files go.
    snapshot: PathBuf,
}

impl Setup {
    /// A fresh deployment with a new keeper.
    fn new() -> (Self, Keeper) {
        let fx = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        let snapshot = dir.path().join("snapshot");
        std::fs::create_dir(&snapshot).unwrap();
        let keeper = Keeper::create(&path, &fx.genesis, &fx.pin, copy_key(&fx.keeper)).unwrap();
        (
            Self {
                fx,
                _dir: dir,
                path,
                snapshot,
            },
            keeper,
        )
    }

    /// Take a disk snapshot of the closed keeper: database and continuity
    /// record together, as a VM or disk snapshot would.
    fn take_snapshot(&self) {
        copy_files(&self.path, &self.snapshot);
    }

    /// Restore the snapshot over the keeper directory.
    fn restore_snapshot(&self) {
        copy_files(&self.snapshot, &self.path);
    }

    /// Open the keeper directory again.
    fn open(&self) -> Keeper {
        Keeper::open(&self.path).unwrap()
    }
}

/// Copy `keeper.db` and `keeper.head`, dropping any write-ahead log.
fn copy_files(from: &Path, to: &Path) {
    for name in ["keeper.db", "keeper.head"] {
        std::fs::copy(from.join(name), to.join(name)).unwrap();
    }
    for name in ["keeper.db-wal", "keeper.db-shm"] {
        let _ = std::fs::remove_file(to.join(name));
    }
}

/// Order a fresh machine and return its installation ID and receipt.
fn add_member(fx: &Fixture, keeper: &mut Keeper) -> (InstallationId, Receipt) {
    let (record, secret) = machine(vec![]);
    let id = record.installation_id;
    let op = Operation::AddMachine(record);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let proposal = propose(&keeper.view(), op, &fx.admin, Some(proof)).unwrap();
    (id, keeper.order(&proposal.to_bytes()).unwrap())
}

/// A join-key policy valid from 500 to 5 000 and its secret.
fn new_policy(fx: &Fixture, max_uses: u32) -> (SetupPolicy, SetupSecret) {
    let policy_id = PolicyId::random().unwrap();
    let secret = SetupSecret::generate().unwrap();
    let policy = SetupPolicy {
        policy_id,
        issuer: infraternal_roster::AdminSigner::admin_id(&fx.admin),
        not_before: 500,
        not_after: 5_000,
        inactivity_seconds: None,
        initial_deadline: 5_000,
        max_uses,
        allowed_kinds: 0b01,
        allowed_modes: 0b01,
        tags: vec![],
        settings_digest: [3; 32],
        offline_seconds: None,
        secret_commitment: commit(&policy_id, &secret).0,
    };
    (policy, secret)
}

/// Order a join key with `max_uses` through the keeper.
fn issue_policy(fx: &Fixture, keeper: &mut Keeper, max_uses: u32) -> (PolicyId, SetupSecret) {
    let (policy, secret) = new_policy(fx, max_uses);
    let policy_id = policy.policy_id;
    let proposal = propose(
        &keeper.view(),
        Operation::IssueSetupPolicy(policy),
        &fx.admin,
        None,
    )
    .unwrap();
    keeper.order(&proposal.to_bytes()).unwrap();
    (policy_id, secret)
}

/// A claim with a valid possession proof for a fresh machine.
fn claim(fx: &Fixture, policy_id: PolicyId) -> SetupClaim {
    let (record, secret) = machine(vec![]);
    let request_id = RequestId::random().unwrap();
    let statement = claim_statement(&fx.deployment, &policy_id, &request_id, &record);
    let proof = RawSignature::from_sig(&secret.sign(contexts::CLAIM, &statement.0).unwrap());
    SetupClaim {
        policy_id,
        request_id,
        record,
        proof,
    }
}

/// A peer verifier that replayed every change the keeper holds.
fn peer_of(fx: &Fixture, keeper: &Keeper) -> Verifier {
    let mut peer = fx.verifier();
    for change in keeper.changes_after(0).unwrap() {
        peer.offer(&change).unwrap();
    }
    peer
}

/// Let two members confirm the keeper's head and wait out the settle
/// window, as live peers do after a normal restart.
fn confirm(keeper: &mut Keeper, members: &[InstallationId], clock: &Clock) {
    let head = keeper.head();
    for id in members {
        assert_eq!(keeper.peer_head(*id, head, clock), Next::InSync);
    }
    clock.advance(PEER_SETTLE);
    keeper.peer_head(members[0], head, clock);
    assert_eq!(keeper.continuity(), &Continuity::Proven);
}

/// HIGH 1: a snapshot restore of the database and its continuity record
/// together. Before the fix the keeper opened Proven and spent the join
/// key's only use a second time (a fork that stale peers and new hosts
/// accept). Now it waits for peers, one stale peer cannot confirm it, and
/// an up-to-date peer's changes halt it before it signs anything.
#[test]
fn snapshot_rollback_waits_for_peers_and_halts_on_newer_head() {
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    let (up_to_date, _) = add_member(&s.fx, &mut keeper);
    let (stale, _) = add_member(&s.fx, &mut keeper);
    let (policy, secret) = issue_policy(&s.fx, &mut keeper, 1);
    let mut stale_peer = peer_of(&s.fx, &keeper);
    drop(keeper);
    s.take_snapshot();

    let mut keeper = s.open();
    confirm(&mut keeper, &[up_to_date, stale], &clock);
    let spent = keeper
        .claim_setup_use(&claim(&s.fx, policy), &secret, &clock)
        .unwrap();
    let up_to_date_peer = peer_of(&s.fx, &keeper);
    drop(keeper);

    s.restore_snapshot();
    let mut keeper = s.open();
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);
    let fork = claim(&s.fx, policy);
    assert!(matches!(
        keeper.claim_setup_use(&fork, &secret, &clock),
        Err(KeeperError::AwaitingPeers)
    ));

    // The stale peer alone cannot confirm the rolled-back head, however
    // long it waits.
    assert_eq!(
        keeper.peer_head(stale, stale_peer.head(), &clock),
        Next::InSync
    );
    clock.advance(PEER_SETTLE * 4);
    assert!(matches!(
        keeper.claim_setup_use(&fork, &secret, &clock),
        Err(KeeperError::AwaitingPeers)
    ));

    // The up-to-date peer is ahead; its changes prove the rollback.
    let after = match keeper.peer_head(up_to_date, up_to_date_peer.head(), &clock) {
        Next::RequestSuffix { after } => after,
        other => panic!("expected a suffix request, got {other:?}"),
    };
    for change in up_to_date_peer.changes_for_peer(after) {
        keeper.observe(&change).unwrap();
    }
    assert!(matches!(keeper.continuity(), Continuity::Halted(_)));
    assert!(matches!(
        keeper.claim_setup_use(&fork, &secret, &clock),
        Err(KeeperError::Halted(_))
    ));

    // Nothing was signed on the rolled-back head: the stale peer has
    // nothing to accept, and the spent use stays spent.
    assert_eq!(
        keeper.changes_after(spent.generation - 1).unwrap(),
        Vec::<Vec<u8>>::new()
    );
    let before = stale_peer.head();
    for change in keeper.changes_after(before.generation).unwrap() {
        stale_peer.offer(&change).unwrap();
    }
    assert_eq!(stale_peer.head(), before);
}

/// A higher head from a member blocks confirmation even when enough
/// other members agree, until that peer reports again or goes away.
#[test]
fn a_higher_member_head_blocks_confirmation() {
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    let (a, _) = add_member(&s.fx, &mut keeper);
    let (b, _) = add_member(&s.fx, &mut keeper);
    let (c, _) = add_member(&s.fx, &mut keeper);
    drop(keeper);
    let mut keeper = s.open();
    let head = keeper.head();
    let mut ahead = head;
    ahead.generation += 1;
    keeper.peer_head(a, head, &clock);
    keeper.peer_head(b, head, &clock);
    assert!(matches!(
        keeper.peer_head(c, ahead, &clock),
        Next::RequestSuffix { .. }
    ));
    clock.advance(PEER_SETTLE);
    keeper.peer_head(a, head, &clock);
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);

    // A non-member's report never counts as a confirmation.
    let stranger = InstallationId::random().unwrap();
    keeper.peer_gone(c);
    keeper.peer_gone(b);
    keeper.peer_head(stranger, head, &clock);
    clock.advance(PEER_SETTLE);
    keeper.peer_head(a, head, &clock);
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);

    // A conflicting head (same generation, other digest) also blocks.
    let mut conflict = head;
    conflict.digest.0[0] ^= 1;
    assert_eq!(keeper.peer_head(b, conflict, &clock), Next::Conflict);
    keeper.peer_head(c, head, &clock);
    clock.advance(PEER_SETTLE);
    keeper.peer_head(a, head, &clock);
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);

    // Once b reconnects with the right head, a and c confirm.
    keeper.peer_head(b, head, &clock);
    clock.advance(PEER_SETTLE);
    keeper.peer_head(a, head, &clock);
    assert_eq!(keeper.continuity(), &Continuity::Proven);
}

/// Unattended joins resume within seconds of a normal restart: two live
/// members confirm the head, and after the settle window a join key
/// admits a machine. A one-machine deployment needs its one member.
#[test]
fn unattended_join_resumes_seconds_after_a_normal_restart() {
    assert!(PEER_SETTLE <= Duration::from_secs(5));
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    let (a, _) = add_member(&s.fx, &mut keeper);
    let (policy, secret) = issue_policy(&s.fx, &mut keeper, 3);
    drop(keeper);

    // One member: its confirmation is enough.
    let mut keeper = s.open();
    let started = clock.monotonic_now();
    keeper.peer_head(a, keeper.head(), &clock);
    let join = claim(&s.fx, policy);
    assert!(matches!(
        keeper.claim_setup_use(&join, &secret, &clock),
        Err(KeeperError::AwaitingPeers)
    ));
    clock.advance(PEER_SETTLE);
    keeper.claim_setup_use(&join, &secret, &clock).unwrap();
    assert!(clock.monotonic_now() - started <= Duration::from_secs(5));
    let joined = join.record.installation_id;
    drop(keeper);

    // Two members now: both confirm, joins resume after the window.
    let mut keeper = s.open();
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);
    let started = clock.monotonic_now();
    keeper.peer_head(a, keeper.head(), &clock);
    keeper.peer_head(joined, keeper.head(), &clock);
    clock.advance(PEER_SETTLE);
    keeper
        .claim_setup_use(&claim(&s.fx, policy), &secret, &clock)
        .unwrap();
    assert!(clock.monotonic_now() - started <= Duration::from_secs(5));

    // A roster with no machines has no peer to ask and starts Proven.
    let (empty, keeper) = Setup::new();
    drop(keeper);
    let reopened = empty.open();
    assert_eq!(reopened.continuity(), &Continuity::Proven);
}

/// HIGH 2: a rollback deeper than the history a compacted peer keeps
/// (64 changes). The peer cannot send the suffix, so it sends its newest
/// changes; one ordered by this keeper halts it.
#[test]
fn deep_rollback_past_compacted_history_halts() {
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    let (a, _) = add_member(&s.fx, &mut keeper);
    drop(keeper);
    s.take_snapshot();
    let mut keeper = s.open();
    confirm(&mut keeper, &[a], &clock);
    for _ in 0..70 {
        issue_policy(&s.fx, &mut keeper, 1);
    }
    let rolled_back = keeper.head();
    let peer_dir = tempfile::tempdir().unwrap();
    let mut store = PinStore::open(peer_dir.path()).unwrap();
    let mut peer = s.fx.verifier();
    store.initialize(&peer).unwrap();
    for change in keeper.changes_after(0).unwrap() {
        store.offer(&mut peer, &change).unwrap();
    }
    store.compact(&peer).unwrap();
    let peer = store.load().unwrap();
    assert_eq!(peer.head(), rolled_back);
    drop(keeper);

    s.restore_snapshot();
    let mut keeper = s.open();
    let after = match keeper.peer_head(a, peer.head(), &clock) {
        Next::RequestSuffix { after } => after,
        other => panic!("expected a suffix request, got {other:?}"),
    };
    assert!(peer.suffix_after(after).is_none(), "the suffix is gone");
    let newest = peer.changes_for_peer(after);
    assert_eq!(
        newest.len(),
        64,
        "a compacted peer sends its newest changes"
    );
    let mut halted = false;
    for change in &newest {
        halted |= keeper.observe(change).unwrap();
    }
    assert!(halted);
    assert!(matches!(keeper.continuity(), Continuity::Halted(_)));
}

/// HIGH 2: an admin replaced this keeper, and the replacement ordered
/// more than a compacted peer keeps. This keeper cannot check the new
/// keeper's signatures, but an admin-signed change built on a head it does
/// not hold proves it fell behind, so it halts. A plain proposal on its
/// own head proves nothing.
#[test]
fn admin_signed_change_after_replacement_halts_the_old_keeper() {
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    let (a, _) = add_member(&s.fx, &mut keeper);
    drop(keeper);
    s.take_snapshot();

    // The true history, built by a peer: the old keeper orders its own
    // replacement, then the new keeper orders 70 more changes.
    let mut keeper = s.open();
    confirm(&mut keeper, &[a], &clock);
    let next = RoleKey::generate().unwrap();
    let op = Operation::SetDelegation(next.delegation(Role::Keeper, 2));
    let proof = prove_possession(&s.fx.deployment, &op, &next.secret).unwrap();
    let rotation = propose(&keeper.view(), op, &s.fx.admin, Some(proof)).unwrap();
    keeper.order(&rotation.to_bytes()).unwrap();
    let mut peer = peer_of(&s.fx, &keeper);
    drop(keeper);
    for _ in 0..70 {
        let (policy, _) = new_policy(&s.fx, 1);
        let change = order(
            propose(
                &peer.view(),
                Operation::IssueSetupPolicy(policy),
                &s.fx.admin,
                None,
            )
            .unwrap(),
            &next,
        );
        peer.offer(&change).unwrap();
    }
    let peer_dir = tempfile::tempdir().unwrap();
    let mut store = PinStore::open(peer_dir.path()).unwrap();
    store.initialize(&peer).unwrap();
    let peer = store.load().unwrap();
    let old_key = infraternal_roster::CompositeKey::from_public(s.fx.keeper.secret.public_key());
    assert!(peer.retained().all(|r| r.ordering_key != old_key));

    s.restore_snapshot();
    let mut keeper = s.open();
    // A proposal on this keeper's own head is ordinary, not evidence.
    let own = plain_proposal(&s.fx, &keeper);
    assert!(!keeper.observe(&own).unwrap());
    let after = match keeper.peer_head(a, peer.head(), &clock) {
        Next::RequestSuffix { after } => after,
        other => panic!("expected a suffix request, got {other:?}"),
    };
    let mut halted = false;
    for change in peer.changes_for_peer(after) {
        halted |= keeper.observe(&change).unwrap();
    }
    assert!(halted);
    assert!(matches!(keeper.continuity(), Continuity::Halted(_)));
}

/// An admin proposal for a roster head the keeper does not hold, sent to
/// `order`, halts it instead of answering a plain conflict.
#[test]
fn admin_proposal_on_a_head_the_keeper_lacks_halts_it() {
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    let (a, _) = add_member(&s.fx, &mut keeper);
    drop(keeper);
    s.take_snapshot();
    let mut keeper = s.open();
    confirm(&mut keeper, &[a], &clock);
    add_member(&s.fx, &mut keeper);
    let newer = plain_proposal(&s.fx, &keeper);
    drop(keeper);

    s.restore_snapshot();
    let mut keeper = s.open();
    assert!(matches!(keeper.order(&newer), Err(KeeperError::Halted(_))));
    assert!(matches!(keeper.continuity(), Continuity::Halted(_)));
}

/// An admin-signed proposal on the keeper's current head.
fn plain_proposal(fx: &Fixture, keeper: &Keeper) -> Vec<u8> {
    let (policy, _) = new_policy(fx, 1);
    propose(
        &keeper.view(),
        Operation::IssueSetupPolicy(policy),
        &fx.admin,
        None,
    )
    .unwrap()
    .to_bytes()
}

/// With no peer reachable, the one-tap admin recovery for the keeper's
/// own head lets a waiting keeper write again.
#[test]
fn admin_recovery_unblocks_a_waiting_keeper() {
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    add_member(&s.fx, &mut keeper);
    let (policy, secret) = issue_policy(&s.fx, &mut keeper, 1);
    drop(keeper);
    let mut keeper = s.open();
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);
    let recovery =
        KeeperRecovery::sign(&s.fx.admin, keeper.delegation_id(), keeper.head()).unwrap();
    keeper.recover(&recovery, &[]).unwrap();
    assert_eq!(keeper.continuity(), &Continuity::Proven);
    keeper
        .claim_setup_use(&claim(&s.fx, policy), &secret, &clock)
        .unwrap();
}

/// MEDIUM 3: `recover` imports an offline setup removal with its removal
/// row and time high-water mark, so the receipt is found again and the
/// clock cannot go back below the removal time.
#[test]
fn recover_keeps_offline_setup_removals() {
    let clock = Clock::new();
    let (s, mut keeper) = Setup::new();
    let (mut policy, secret) = new_policy(&s.fx, 2);
    policy.offline_seconds = std::num::NonZeroU32::new(600);
    let policy_id = policy.policy_id;
    let proposal = propose(
        &keeper.view(),
        Operation::IssueSetupPolicy(policy),
        &s.fx.admin,
        None,
    )
    .unwrap();
    keeper.order(&proposal.to_bytes()).unwrap();
    let ephemeral = claim(&s.fx, policy_id);
    let id = ephemeral.record.installation_id;
    keeper.claim_setup_use(&ephemeral, &secret, &clock).unwrap();
    let staying = claim(&s.fx, policy_id);
    keeper.claim_setup_use(&staying, &secret, &clock).unwrap();
    drop(keeper);
    // Database restored behind its continuity record later on.
    std::fs::copy(s.path.join("keeper.db"), s.snapshot.join("keeper.db")).unwrap();

    let mut keeper = s.open();
    confirm(&mut keeper, &[id, staying.record.installation_id], &clock);
    keeper.observe_setup_offline(id, &clock).unwrap();
    clock.wall.set(1_700);
    clock.advance(Duration::from_secs(600));
    let removal = keeper
        .remove_offline_setup_machine(policy_id, id, &clock)
        .unwrap();
    drop(keeper);

    std::fs::copy(s.snapshot.join("keeper.db"), s.path.join("keeper.db")).unwrap();
    for name in ["keeper.db-wal", "keeper.db-shm"] {
        let _ = std::fs::remove_file(s.path.join(name));
    }
    let mut keeper = s.open();
    assert!(matches!(keeper.continuity(), Continuity::Unproven(_)));
    let mut peer = peer_of(&s.fx, &keeper);
    peer.offer(&removal.change).unwrap();
    let recovery = KeeperRecovery::sign(&s.fx.admin, keeper.delegation_id(), peer.head()).unwrap();
    keeper
        .recover(&recovery, std::slice::from_ref(&removal.change))
        .unwrap();
    assert_eq!(
        keeper
            .remove_offline_setup_machine(policy_id, id, &clock)
            .unwrap(),
        removal
    );
    assert_eq!(keeper.setup_removals_after(0).unwrap(), vec![removal]);
    // The removal time is the floor for the next claim.
    clock.wall.set(1_699);
    assert!(matches!(
        keeper.claim_setup_use(&claim(&s.fx, policy_id), &secret, &clock),
        Err(KeeperError::ClockWentBack)
    ));
}
