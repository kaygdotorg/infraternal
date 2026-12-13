//! Regression tests for the J1862 review of roster slice 1 (#763).
//!
//! Each test started as a red probe in the review (R1 to R8) and states the
//! safe behaviour the fix must keep. The finding number (F1 to F11) is in
//! each test's doc comment.

#![cfg(feature = "keeper")]
#![allow(clippy::unwrap_used)]

/// Shared fixtures: deployment, admin, keeper and signed genesis.
mod common;

use std::cell::Cell;

use common::{Fixture, add_machine_change, machine, order, plain_change};
use infraternal_roster::keeper::{Continuity, Keeper, KeeperError, SetupClaim, TrustedClock};
use infraternal_roster::object::{RawSignature, claim_statement, contexts};
use infraternal_roster::permit::GrantSubkey;
use infraternal_roster::setup::{SetupSecret, commit};
use infraternal_roster::{
    AccountId, AdminRecord, AdminSigner, CompositeKey, LocalAdminKey, Offer, Operation, PinStore,
    PolicyId, RequestId, Role, RoleKey, SetupPolicy, propose, prove_possession,
};

/// A test clock the keeper trusts, set by hand.
struct Clock(Cell<Option<u64>>);

impl TrustedClock for Clock {
    fn now(&self) -> Option<u64> {
        self.0.get()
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

/// Create a keeper for the fixture's genesis in `dir`.
fn new_keeper(fx: &Fixture, dir: &std::path::Path) -> Keeper {
    Keeper::create(dir, &fx.genesis, &fx.pin, copy_key(&fx.keeper)).unwrap()
}

/// A signed setup claim for a fresh machine under `policy_id`.
fn claim(fx: &Fixture, policy_id: PolicyId) -> SetupClaim {
    let (mut record, secret) = machine(vec![]);
    record.mesh_v4 = None;
    // Claimed hosts start without a WireGuard key (D449).
    record.wireguard_key = None;
    let request_id = RequestId::random().unwrap();
    let st = claim_statement(&fx.deployment, &policy_id, &request_id, &record);
    SetupClaim {
        policy_id,
        request_id,
        record,
        proof: RawSignature::from_sig(&secret.sign(contexts::CLAIM, &st.0).unwrap()),
    }
}

/// Order a setup policy with `max_uses` and return its ID and secret.
fn issue(fx: &Fixture, keeper: &mut Keeper, max_uses: u32) -> (PolicyId, SetupSecret) {
    let policy_id = PolicyId::random().unwrap();
    let secret = SetupSecret::generate().unwrap();
    let policy = SetupPolicy {
        policy_id,
        issuer: fx.admin.admin_id(),
        not_before: 0,
        not_after: 10_000,
        inactivity_seconds: None,
        initial_deadline: 10_000,
        max_uses,
        allowed_kinds: 1,
        allowed_modes: 1,
        tags: vec![],
        settings_digest: [0; 32],
        offline_seconds: None,
        secret_commitment: commit(&policy_id, &secret).0,
    };
    let p = propose(
        &keeper.view(),
        Operation::IssueSetupPolicy(policy),
        &fx.admin,
        None,
    )
    .unwrap();
    keeper.order(&p.to_bytes(), &common::SystemClock).unwrap();
    (policy_id, secret)
}

/// R5a (F5): a removed admin key never returns, not even under a new
/// admin ID.
#[test]
fn removed_admin_key_cannot_return() {
    let fx = Fixture::new();
    let mut v = fx.verifier();
    let sk = infraternal_sig::SecretKey::generate().unwrap();
    let copy =
        infraternal_sig::SecretKey::from_seed_bytes(zeroize::Zeroizing::new(*sk.seed_bytes()));
    let second = LocalAdminKey::new(
        infraternal_roster::AdminId::random().unwrap(),
        AccountId::random().unwrap(),
        copy,
    );
    let op = Operation::AddAdmin(second.record());
    let proof = prove_possession(&fx.deployment, &op, &sk).unwrap();
    v.offer(&order(
        propose(&v.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    ))
    .unwrap();
    v.offer(&plain_change(
        &fx,
        &v.view(),
        Operation::RemoveAdmin(second.admin_id()),
    ))
    .unwrap();
    let back = AdminRecord {
        admin_id: infraternal_roster::AdminId::random().unwrap(),
        account_id: AccountId::random().unwrap(),
        key: second.record().key,
    };
    let op = Operation::AddAdmin(back);
    let proof = prove_possession(&fx.deployment, &op, &sk).unwrap();
    assert!(propose(&v.view(), op, &fx.admin, Some(proof)).is_err());
}

/// R5b (F5): a withdrawn permit publisher cannot be set again with the same
/// ID, epoch and key, so its old grant subkeys stay dead.
#[test]
fn withdrawn_publisher_subkeys_stay_dead() {
    let fx = Fixture::new();
    let mut v = fx.verifier();
    let publisher = RoleKey::generate().unwrap();
    let set_op = || Operation::SetDelegation(publisher.delegation(Role::PermitPublisher, 1));
    let proof = prove_possession(&fx.deployment, &set_op(), &publisher.secret).unwrap();
    v.offer(&order(
        propose(&v.view(), set_op(), &fx.admin, Some(proof.clone())).unwrap(),
        &fx.keeper,
    ))
    .unwrap();
    let sub = infraternal_sig::SecretKey::generate().unwrap();
    let grant = GrantSubkey::sign(
        fx.deployment,
        &publisher,
        1,
        CompositeKey::from_public(sub.public_key()),
        1_000,
        2_000,
    )
    .unwrap();
    grant.verify(&v.view(), 1_500).unwrap();
    v.offer(&plain_change(
        &fx,
        &v.view(),
        Operation::WithdrawDelegation(publisher.delegation_id),
    ))
    .unwrap();
    assert!(grant.verify(&v.view(), 1_500).is_err());
    assert!(propose(&v.view(), set_op(), &fx.admin, Some(proof)).is_err());

    // A fresh key under the withdrawn ID is refused too.
    let other = RoleKey {
        delegation_id: publisher.delegation_id,
        secret: infraternal_sig::SecretKey::generate().unwrap(),
    };
    let op = Operation::SetDelegation(other.delegation(Role::PermitPublisher, 2));
    let proof = prove_possession(&fx.deployment, &op, &other.secret).unwrap();
    assert!(propose(&v.view(), op, &fx.admin, Some(proof)).is_err());
}

/// F5: a replaced keeper's key and ID are retired; the replaced key cannot
/// come back as a permit publisher.
#[test]
fn replaced_keeper_key_is_retired() {
    let fx = Fixture::new();
    let mut v = fx.verifier();
    let next = RoleKey::generate().unwrap();
    let op = Operation::SetDelegation(next.delegation(Role::Keeper, 2));
    let proof = prove_possession(&fx.deployment, &op, &next.secret).unwrap();
    v.offer(&order(
        propose(&v.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    ))
    .unwrap();
    assert_eq!(v.view().keeper().delegation_id, next.delegation_id);
    let reuse = RoleKey {
        delegation_id: infraternal_roster::DelegationId::random().unwrap(),
        secret: copy_key(&fx.keeper).secret,
    };
    let op = Operation::SetDelegation(reuse.delegation(Role::PermitPublisher, 1));
    let proof = prove_possession(&fx.deployment, &op, &reuse.secret).unwrap();
    assert!(propose(&v.view(), op, &fx.admin, Some(proof)).is_err());
}

/// R7: a spent key can recover its receipt until its signed policy is revoked.
#[test]
fn retry_after_spent_returns_receipt_until_revoked() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let mut k = new_keeper(&fx, &dir.path().join("k"));
    let (policy_id, secret) = issue(&fx, &mut k, 1);
    let clock = Clock(Cell::new(Some(100)));
    let c = claim(&fx, policy_id);
    let first = k.claim_setup_use(&c, &secret, &clock).unwrap();
    assert_eq!(k.claim_setup_use(&c, &secret, &clock).unwrap(), first);
    assert_eq!(k.head().generation, first.generation);
    let p = propose(
        &k.view(),
        Operation::RevokeSetupPolicy(policy_id),
        &fx.admin,
        None,
    )
    .unwrap();
    k.order(&p.to_bytes(), &common::SystemClock).unwrap();
    let head = k.head().generation;
    assert!(matches!(
        k.claim_setup_use(&c, &secret, &clock),
        Err(KeeperError::UnknownPolicy)
    ));
    assert_eq!(k.head().generation, head);
}

/// R1 (F1): after the keeper delegation is replaced, the old keeper refuses
/// to order, writes nothing, and its database still opens.
#[test]
fn replaced_keeper_refuses_and_database_stays_usable() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");
    let mut keeper = new_keeper(&fx, &path);
    let next = RoleKey::generate().unwrap();
    let op = Operation::SetDelegation(next.delegation(Role::Keeper, 2));
    let proof = prove_possession(&fx.deployment, &op, &next.secret).unwrap();
    let rotation = propose(&keeper.view(), op, &fx.admin, Some(proof)).unwrap();
    let receipt = keeper
        .order(&rotation.to_bytes(), &common::SystemClock)
        .unwrap();

    let (record, secret) = machine(vec![]);
    let op = Operation::AddMachine(record);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let p = propose(&keeper.view(), op, &fx.admin, Some(proof)).unwrap();
    assert!(matches!(
        keeper.order(&p.to_bytes(), &common::SystemClock),
        Err(KeeperError::Replaced)
    ));
    let head = keeper.head();
    // A retry of the committed rotation still returns its receipt.
    assert_eq!(
        keeper
            .order(&rotation.to_bytes(), &common::SystemClock)
            .unwrap(),
        receipt
    );
    drop(keeper);

    let mut reopened = Keeper::open(&path).unwrap();
    assert_eq!(reopened.continuity(), &Continuity::Proven);
    assert_eq!(reopened.head(), head);
    assert!(matches!(
        reopened.order(&p.to_bytes(), &common::SystemClock),
        Err(KeeperError::Replaced)
    ));
    let mut peer = fx.verifier();
    for change in reopened.changes_after(0).unwrap() {
        peer.offer(&change).unwrap();
    }
    assert_eq!(peer.head(), head);
}

/// R2 (F2): a torn final append is cut off on load, so the next record
/// starts on a record boundary and the store keeps loading. Covers a torn
/// length prefix too.
#[test]
fn torn_append_then_record_still_loads() {
    for torn in [2usize, 4 + 100] {
        let fx = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("roster");
        let mut v = fx.verifier();
        let mut store = PinStore::open(&root).unwrap();
        store.initialize(&v).unwrap();
        let (record, secret) = machine(vec![]);
        let first = add_machine_change(&fx, &v.view(), &record, &secret);
        v.offer(&first).unwrap();
        store.record(&v, &first).unwrap();
        // Crash in the middle of appending the next change.
        let (r2, s2) = machine(vec![]);
        let c2 = add_machine_change(&fx, &v.view(), &r2, &s2);
        let mut framed = u32::try_from(c2.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&c2);
        {
            use std::io::Write;
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(root.join("changes.log"))
                .unwrap();
            log.write_all(&framed[..torn]).unwrap();
        }
        let mut store = PinStore::open(&root).unwrap();
        let mut v = store.load().unwrap();
        assert_eq!(v.head().generation, 1);
        assert_eq!(v.offer(&c2).unwrap(), Offer::Applied);
        store.record(&v, &c2).unwrap();
        let again = PinStore::open(&root).unwrap().load().unwrap();
        assert_eq!(again.head(), v.head());
    }
}

/// R3 (F3): a proven fork offered through the pin store halts the
/// verifier, and the halt survives a restart until a pinned recovery
/// re-initializes the store.
#[test]
fn fork_halt_survives_restart() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("roster");
    let mut v = fx.verifier();
    let mut store = PinStore::open(&root).unwrap();
    store.initialize(&v).unwrap();
    let parent = v.view();
    let (a, secret_a) = machine(vec![]);
    let (b, secret_b) = machine(vec![]);
    let ours = add_machine_change(&fx, &parent, &a, &secret_a);
    let theirs = add_machine_change(&fx, &parent, &b, &secret_b);
    assert_eq!(store.offer(&mut v, &ours).unwrap(), Offer::Applied);
    assert!(store.offer(&mut v, &theirs).is_err());
    assert!(v.halted().is_some());

    let mut reloaded = PinStore::open(&root).unwrap().load().unwrap();
    assert!(reloaded.halted().is_some());
    let (c, secret_c) = machine(vec![]);
    let next = add_machine_change(&fx, &reloaded.view(), &c, &secret_c);
    assert!(reloaded.offer(&next).is_err());
    // Compaction of a halted verifier keeps the halt.
    PinStore::open(&root).unwrap().compact(&reloaded).unwrap();
    assert!(
        PinStore::open(&root)
            .unwrap()
            .load()
            .unwrap()
            .halted()
            .is_some()
    );

    // A pinned recovery (here: genesis again) clears it.
    let mut store = PinStore::open(&root).unwrap();
    store.initialize(&fx.verifier()).unwrap();
    let recovered = store.load().unwrap();
    assert!(recovered.halted().is_none());
    assert!(!root.join("fork.bin").exists());
}

/// R4 (F4): after compaction and a restart, a keeper-signed sibling of the
/// head is still a proven fork, not a stale change.
#[test]
fn fork_at_head_detected_after_compaction() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("roster");
    let mut v = fx.verifier();
    let mut store = PinStore::open(&root).unwrap();
    store.initialize(&v).unwrap();
    let parent = v.view();
    let (a, secret_a) = machine(vec![]);
    let (b, secret_b) = machine(vec![]);
    let ours = add_machine_change(&fx, &parent, &a, &secret_a);
    let theirs = add_machine_change(&fx, &parent, &b, &secret_b);
    store.offer(&mut v, &ours).unwrap();
    store.compact(&v).unwrap();
    let mut store = PinStore::open(&root).unwrap();
    let mut reloaded = store.load().unwrap();
    assert_eq!(reloaded.retained().count(), 1);
    assert!(store.offer(&mut reloaded, &theirs).is_err());
    assert!(reloaded.halted().is_some());
    assert!(
        PinStore::open(&root)
            .unwrap()
            .load()
            .unwrap()
            .halted()
            .is_some()
    );
}

/// R6, R6b (F6): only one keeper opens a directory at a time. Racing
/// opens from four threads admit exactly one; the others get `Busy`, so
/// two keeper instances can never spend uses side by side. The directory
/// opens again once the first keeper is dropped.
#[test]
fn second_keeper_instance_is_refused() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");
    let mut first = new_keeper(&fx, &path);
    let (policy_id, secret) = issue(&fx, &mut first, 1);
    assert!(matches!(Keeper::open(&path), Err(KeeperError::Busy)));
    assert!(matches!(
        Keeper::create(&path, &fx.genesis, &fx.pin, copy_key(&fx.keeper)),
        Err(KeeperError::Busy)
    ));
    drop(first);

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let barrier = std::sync::Arc::clone(&barrier);
            let path = path.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let opened = Keeper::open(&path);
                let busy = matches!(opened, Err(KeeperError::Busy));
                // Hold the winner until every thread has tried.
                barrier.wait();
                (opened.is_ok(), busy)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|(ok, _)| *ok).count(), 1);
    assert_eq!(results.iter().filter(|(_, busy)| *busy).count(), 3);

    let mut keeper = Keeper::open(&path).unwrap();
    let clock = Clock(Cell::new(Some(100)));
    keeper
        .claim_setup_use(&claim(&fx, policy_id), &secret, &clock)
        .unwrap();
    assert!(
        keeper
            .claim_setup_use(&claim(&fx, policy_id), &secret, &clock)
            .is_err()
    );
    assert_eq!(keeper.view().policy(&policy_id).unwrap().uses, 1);
}

/// F7: genesis is hashed and compared with its pin before the body is
/// decoded, so a body that would not even decode is refused as a pin
/// mismatch, and the real genesis still verifies.
#[test]
fn genesis_pin_is_checked_before_decoding() {
    let fx = Fixture::new();
    // The delegation count follows the header, the 8-byte time, the admin
    // count and the fixture's one admin record.
    let at = infraternal_roster::object::HEADER_BYTES
        + 8
        + 2
        + infraternal_roster::limits::ADMIN_RECORD_BYTES;
    let mut broken = fx.genesis.clone();
    broken[at..at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(
        infraternal_roster::Verifier::from_genesis(&broken, &fx.pin).unwrap_err(),
        infraternal_roster::RosterError::PinMismatch
    );
    assert!(infraternal_roster::Verifier::from_genesis(&fx.genesis, &fx.pin).is_ok());
    // Too short to hold the signatures it announces.
    let short = &fx.genesis[..infraternal_roster::object::HEADER_BYTES + 10];
    assert!(infraternal_roster::Verifier::from_genesis(short, &fx.pin).is_err());
}

/// F10: in the D168 cutover, two proven entries that claim the same
/// installation ID or key are both set aside, whatever their order; an
/// entry without a valid proof cannot push out a real machine.
#[test]
fn cutover_conflicts_never_let_the_first_entry_win() {
    use infraternal_roster::cutover::{InventoryEntry, SetAside, plan_genesis, prove_for_cutover};
    let fx = Fixture::new();
    let entry = |record: &infraternal_roster::MachineRecord,
                 secret: &infraternal_sig::SecretKey| {
        InventoryEntry {
            proof: Some(prove_for_cutover(&fx.deployment, record, secret).unwrap()),
            record: record.clone(),
            legacy_fingerprint: None,
        }
    };
    let (real, real_secret) = machine(vec![]);
    let (other, other_secret) = machine(vec![]);
    // A hostile entry with its own key and a valid proof, claiming the
    // real machine's installation ID.
    let (mut hostile, hostile_secret) = machine(vec![]);
    hostile.installation_id = real.installation_id;
    // An entry with the real machine's key but no valid proof.
    let (mut unproven, _) = machine(vec![]);
    unproven.identity_key = real.identity_key.clone();
    let unproven = InventoryEntry {
        record: unproven,
        proof: Some(common::junk_signature()),
        legacy_fingerprint: None,
    };
    for hostile_first in [true, false] {
        let mut inventory = vec![entry(&other, &other_secret), unproven.clone()];
        if hostile_first {
            inventory.insert(0, entry(&hostile, &hostile_secret));
            inventory.push(entry(&real, &real_secret));
        } else {
            inventory.insert(0, entry(&real, &real_secret));
            inventory.push(entry(&hostile, &hostile_secret));
        }
        let plan = plan_genesis(fx.deployment, inventory);
        assert_eq!(plan.admitted, vec![other.clone()]);
        let conflicts = plan
            .set_aside
            .iter()
            .filter(|(_, why)| *why == SetAside::Conflict)
            .count();
        assert_eq!(conflicts, 2);
    }

    // Without the hostile entry, the bad-proof entry does not displace
    // the real machine.
    let plan = plan_genesis(
        fx.deployment,
        vec![unproven.clone(), entry(&real, &real_secret)],
    );
    assert_eq!(plan.admitted, vec![real.clone()]);
    assert_eq!(plan.set_aside[0].1, SetAside::BadProof);
}

/// Copy `keeper.db` from `from` to `to`, dropping any write-ahead log, to
/// simulate restoring the database from a backup.
fn restore_db(from: &std::path::Path, to: &std::path::Path) {
    std::fs::copy(from.join("keeper.db"), to.join("keeper.db")).unwrap();
    for f in ["keeper.db-wal", "keeper.db-shm"] {
        let _ = std::fs::remove_file(to.join(f));
    }
}

/// Order one fresh machine and return the receipt.
fn order_machine(fx: &Fixture, keeper: &mut Keeper) -> infraternal_roster::keeper::Receipt {
    let (record, secret) = machine(vec![]);
    let op = Operation::AddMachine(record);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let p = propose(&keeper.view(), op, &fx.admin, Some(proof)).unwrap();
    keeper.order(&p.to_bytes(), &common::SystemClock).unwrap()
}

/// F11: a keeper whose database was restored behind its continuity record
/// resumes only with an admin-signed recovery for a head at or above the
/// generation it already signed, after importing the missing changes.
#[test]
fn unproven_keeper_recovers_with_admin_statement() {
    use infraternal_roster::keeper::KeeperRecovery;
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");
    let backup = dir.path().join("backup");
    std::fs::create_dir(&backup).unwrap();
    drop(new_keeper(&fx, &path));
    restore_db(&path, &backup);
    let mut keeper = Keeper::open(&path).unwrap();
    let lost = order_machine(&fx, &mut keeper);
    drop(keeper);
    restore_db(&backup, &path);

    let mut keeper = Keeper::open(&path).unwrap();
    assert!(matches!(keeper.continuity(), Continuity::Unproven(_)));
    let id = keeper.delegation_id();

    // Resuming at the restored head would let it sign generation 1 again.
    let old = KeeperRecovery::sign(&fx.admin, id, keeper.head()).unwrap();
    assert!(keeper.recover(&old, &[]).is_err());

    let mut peer = fx.verifier();
    peer.offer(&lost.change).unwrap();
    // A statement for another head, or by an unknown admin, is refused.
    let wrong_head = KeeperRecovery::sign(&fx.admin, id, keeper.head()).unwrap();
    assert!(
        keeper
            .recover(&wrong_head, std::slice::from_ref(&lost.change))
            .is_err()
    );
    let stranger = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let unknown = KeeperRecovery::sign(&stranger, id, peer.head()).unwrap();
    assert!(
        keeper
            .recover(&unknown, std::slice::from_ref(&lost.change))
            .is_err()
    );
    assert!(matches!(keeper.continuity(), Continuity::Unproven(_)));

    let good = KeeperRecovery::sign(&fx.admin, id, peer.head()).unwrap();
    assert_eq!(
        keeper
            .recover(&good, std::slice::from_ref(&lost.change))
            .unwrap(),
        peer.head()
    );
    assert_eq!(keeper.continuity(), &Continuity::Proven);
    let next = order_machine(&fx, &mut keeper);
    assert_eq!(next.generation, 2);
    // A second recovery is refused: continuity is proven.
    assert!(keeper.recover(&good, &[]).is_err());
    drop(keeper);
    let keeper = Keeper::open(&path).unwrap();
    // Continuity holds; with machines in the roster it waits for peers.
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);
    assert_eq!(keeper.changes_after(0).unwrap().len(), 2);
}

/// F11, R8: database and continuity record restored together open as
/// Proven; a gossiped change this keeper signed halts it for good, and an
/// admin-signed recovery that imports that change clears the halt.
#[test]
fn halted_keeper_recovers_with_the_missing_change() {
    use infraternal_roster::keeper::KeeperRecovery;
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");
    let backup = dir.path().join("backup");
    std::fs::create_dir(&backup).unwrap();
    drop(new_keeper(&fx, &path));
    restore_db(&path, &backup);
    std::fs::copy(path.join("keeper.head"), backup.join("keeper.head")).unwrap();
    let mut keeper = Keeper::open(&path).unwrap();
    let lost = order_machine(&fx, &mut keeper);
    drop(keeper);
    restore_db(&backup, &path);
    std::fs::copy(backup.join("keeper.head"), path.join("keeper.head")).unwrap();

    let mut keeper = Keeper::open(&path).unwrap();
    assert_eq!(keeper.continuity(), &Continuity::Proven);
    assert!(keeper.observe(&lost.change).unwrap());
    drop(keeper);
    let mut keeper = Keeper::open(&path).unwrap();
    assert!(matches!(keeper.continuity(), Continuity::Halted(_)));

    let id = keeper.delegation_id();
    let stay = KeeperRecovery::sign(&fx.admin, id, keeper.head()).unwrap();
    assert!(keeper.recover(&stay, &[]).is_err());
    let mut peer = fx.verifier();
    peer.offer(&lost.change).unwrap();
    let good = KeeperRecovery::sign(&fx.admin, id, peer.head()).unwrap();
    keeper
        .recover(&good, std::slice::from_ref(&lost.change))
        .unwrap();
    drop(keeper);
    let mut keeper = Keeper::open(&path).unwrap();
    assert_eq!(keeper.continuity(), &Continuity::AwaitingPeers);
    common::confirm_restart(&mut keeper);
    assert_eq!(order_machine(&fx, &mut keeper).generation, 2);
}
