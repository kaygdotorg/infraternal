//! Roster keeper tests: ordering, setup uses, durability and fail-closed
//! continuity (D449 owner choice Q1 a, #763).

#![cfg(feature = "keeper")]
#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use std::cell::Cell;
use std::collections::HashSet;
use std::time::{Duration, Instant};

use common::{Fixture, machine};
use infraternal_roster::keeper::{Continuity, Keeper, KeeperError, SetupClaim, TrustedClock};
use infraternal_roster::object::{
    Delta, Header, ObjectType, RawSignature, claim_statement, contexts,
};
use infraternal_roster::setup::{SetupSecret, commit};
use infraternal_roster::{
    Approver, HostKeyRotation, MachineRecord, Offer, Operation, PolicyId, RequestId, RosterError,
    SetupClaimOp, SetupPolicy, TagId, Verifier, propose, propose_rotation, prove_possession,
};

/// A clock the test sets by hand; `None` means untrusted.
struct TestClock(Cell<Option<u64>>);

/// Reports the time the test set.
impl TrustedClock for TestClock {
    fn now(&self) -> Option<u64> {
        self.0.get()
    }
}

/// A signed revoke blocks fresh claims at the keeper and at a peer replaying the roster.
#[test]
fn revoked_setup_policy_refuses_keeper_and_peer_claims() {
    let (fx, mut keeper, _dir) = keeper();
    let clock = TestClock(Cell::new(Some(1_000)));
    let (policy, secret) = issue_policy(&fx, &mut keeper, (500, 2_000), 2, vec![]);
    let previously_admitted = claim(&fx, policy, vec![]);
    keeper
        .claim_setup_use(&previously_admitted, &secret, &clock)
        .unwrap();
    let proposal = propose(
        &keeper.view(),
        Operation::RevokeSetupPolicy(policy),
        &fx.admin,
        None,
    )
    .unwrap();
    let revoked = keeper
        .order(&proposal.to_bytes(), &common::SystemClock)
        .unwrap();
    assert_eq!(
        keeper
            .order(&proposal.to_bytes(), &common::SystemClock)
            .unwrap(),
        revoked
    );
    let next = claim(&fx, policy, vec![]);
    assert!(matches!(
        keeper.claim_setup_use(&next, &secret, &clock),
        Err(KeeperError::UnknownPolicy)
    ));
    assert!(matches!(
        keeper.claim_setup_use(&previously_admitted, &secret, &clock),
        Err(KeeperError::UnknownPolicy)
    ));

    let mut peer = fx.verifier();
    for bytes in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&bytes).unwrap(), Offer::Applied);
    }
    let admission = Delta {
        header: Header {
            deployment: fx.deployment,
            generation: revoked.generation + 1,
            parent: revoked.digest,
            object_type: ObjectType::Delta,
        },
        op: Operation::ClaimSetupUse(SetupClaimOp {
            policy_id: policy,
            request_id: next.request_id,
            use_number: 2,
            accepted_at: 1_001,
            record: next.record.clone(),
        }),
        approver: None,
        keeper_id: fx.keeper.delegation_id,
        subject_sig: Some(next.proof),
        approver_sig: None,
        keeper_sig: None,
    };
    assert!(matches!(
        peer.offer(&common::order(admission, &fx.keeper)),
        Err(RosterError::Refused("setup policy is not active"))
    ));
    assert!(peer.view().machine(&next.record.installation_id).is_none());
    assert!(
        peer.view()
            .machine(&previously_admitted.record.installation_id)
            .is_some()
    );
}

/// A keeper in a temporary directory, its fixture and the directory.
fn keeper() -> (Fixture, Keeper, tempfile::TempDir) {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let key = infraternal_roster::RoleKey {
        delegation_id: fx.keeper.delegation_id,
        secret: infraternal_sig::SecretKey::from_seed_bytes(zeroize::Zeroizing::new(
            *fx.keeper.secret.seed_bytes(),
        )),
    };
    let keeper = Keeper::create(dir.path().join("k"), &fx.genesis, &fx.pin, key).unwrap();
    (fx, keeper, dir)
}

/// An admin proposal adding a fresh machine on the keeper's head.
fn add_proposal(fx: &Fixture, keeper: &Keeper) -> (Vec<u8>, MachineRecord) {
    let (record, secret) = machine(vec![]);
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let proposal = propose(&keeper.view(), op, &fx.admin, Some(proof)).unwrap();
    (proposal.to_bytes(), record)
}

/// Commit a setup policy through the keeper and return it with its secret.
fn issue_policy(
    fx: &Fixture,
    keeper: &mut Keeper,
    window: (u64, u64),
    max_uses: u32,
    tags: Vec<TagId>,
) -> (PolicyId, SetupSecret) {
    issue_policy_with_window(fx, keeper, window, max_uses, tags, None)
}

/// Commit an optional offline window as part of the signed policy.
fn issue_policy_with_window(
    fx: &Fixture,
    keeper: &mut Keeper,
    window: (u64, u64),
    max_uses: u32,
    tags: Vec<TagId>,
    offline_seconds: Option<std::num::NonZeroU32>,
) -> (PolicyId, SetupSecret) {
    issue_configured_policy(fx, keeper, window, max_uses, tags, |policy| {
        policy.offline_seconds = offline_seconds;
    })
}

/// Order a policy after the test sets the fields it wants to exercise.
fn issue_configured_policy(
    fx: &Fixture,
    keeper: &mut Keeper,
    window: (u64, u64),
    max_uses: u32,
    tags: Vec<TagId>,
    configure: impl FnOnce(&mut SetupPolicy),
) -> (PolicyId, SetupSecret) {
    let policy_id = PolicyId::random().unwrap();
    let secret = SetupSecret::generate().unwrap();
    let mut policy = SetupPolicy {
        policy_id,
        issuer: infraternal_roster::AdminSigner::admin_id(&fx.admin),
        not_before: window.0,
        not_after: window.1,
        inactivity_seconds: None,
        initial_deadline: window.1,
        max_uses,
        allowed_kinds: 0b01,
        allowed_modes: 0b01,
        tags,
        settings_digest: [3; 32],
        offline_seconds: None,
        secret_commitment: commit(&policy_id, &secret).0,
    };
    configure(&mut policy);
    let proposal = propose(
        &keeper.view(),
        Operation::IssueSetupPolicy(policy),
        &fx.admin,
        None,
    )
    .unwrap();
    keeper
        .order(&proposal.to_bytes(), &common::SystemClock)
        .unwrap();
    (policy_id, secret)
}

/// Committed uses renew a signed idle deadline. Retries never renew it.
#[test]
fn idle_expiry_uses_only_signed_policy_and_committed_claim_times() {
    let (fx, mut keeper, dir) = keeper();
    let (policy_id, secret) =
        issue_configured_policy(&fx, &mut keeper, (1_000, 1_220), 0, vec![], |policy| {
            policy.inactivity_seconds = std::num::NonZeroU32::new(100);
            policy.initial_deadline = 1_100;
        });
    let clock = TestClock(Cell::new(Some(1_099)));
    let first = claim(&fx, policy_id, vec![]);
    let receipt = keeper.claim_setup_use(&first, &secret, &clock).unwrap();
    clock.0.set(Some(1_150));
    assert_eq!(
        keeper.claim_setup_use(&first, &secret, &clock).unwrap(),
        receipt
    );
    drop(keeper);
    let mut keeper = Keeper::open(dir.path().join("k")).unwrap();
    common::confirm_restart(&mut keeper);
    let second = claim(&fx, policy_id, vec![]);
    let mut peer = fx.verifier();
    for bytes in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&bytes).unwrap(), Offer::Applied);
    }
    let (checkpoint, pin) = peer.checkpoint();
    let mut peer = Verifier::from_checkpoint(&checkpoint, &pin).unwrap();
    let mut expired = Delta::from_bytes(&receipt.change).unwrap();
    expired.header.generation += 1;
    expired.header.parent = receipt.digest;
    expired.op = Operation::ClaimSetupUse(SetupClaimOp {
        policy_id,
        request_id: second.request_id,
        use_number: 2,
        accepted_at: 1_199,
        record: second.record.clone(),
    });
    expired.subject_sig = Some(second.proof.clone());
    expired.keeper_sig = None;
    assert!(matches!(
        peer.offer(&common::order(expired, &fx.keeper)),
        Err(RosterError::Refused(
            "setup claim outside the policy window"
        ))
    ));
    clock.0.set(Some(1_198));
    let second_receipt = keeper.claim_setup_use(&second, &secret, &clock).unwrap();
    assert_eq!(peer.offer(&second_receipt.change).unwrap(), Offer::Applied);
    clock.0.set(Some(1_220));
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, policy_id, vec![]), &secret, &clock),
        Err(KeeperError::Refused(RosterError::Refused(
            "setup claim outside the policy window"
        )))
    ));
    clock.0.set(Some(1_219));
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, policy_id, vec![]), &secret, &clock),
        Err(KeeperError::ClockWentBack)
    ));
    assert_eq!(keeper.view().policy(&policy_id).unwrap().uses, 2);
}

/// Advance wall and monotonic clocks independently, without waiting in tests.
struct PresenceClock {
    /// Wall time for signed removal records.
    wall: Cell<u64>,
    /// Monotonic time for checking how long a host was offline.
    monotonic: Cell<Instant>,
}

impl TrustedClock for PresenceClock {
    fn now(&self) -> Option<u64> {
        Some(self.wall.get())
    }

    fn monotonic_now(&self) -> Instant {
        self.monotonic.get()
    }
}

/// A removal cannot cross policy boundaries, benefit from a wall jump, or
/// retire a machine that reconnected. Peers can replay a valid removal.
#[test]
fn ephemeral_removal_stays_with_its_policy_and_continuous_offline_window() {
    let (fx, mut keeper, dir) = keeper();
    let start = Instant::now();
    let clock = PresenceClock {
        wall: Cell::new(1_000),
        monotonic: Cell::new(start),
    };
    let window = std::num::NonZeroU32::new(600);
    let (policy, secret) =
        issue_policy_with_window(&fx, &mut keeper, (500, 1_100), 1, vec![], window);
    let (other, other_secret) =
        issue_policy_with_window(&fx, &mut keeper, (500, 1_100), 1, vec![], window);
    let first = claim(&fx, policy, vec![]);
    let second = claim(&fx, other, vec![]);
    let first_id = first.record.installation_id;
    let other_id = second.record.installation_id;
    keeper.claim_setup_use(&first, &secret, &clock).unwrap();
    keeper
        .claim_setup_use(&second, &other_secret, &clock)
        .unwrap();
    keeper.observe_setup_offline(first_id, &clock).unwrap();
    keeper.observe_setup_offline(other_id, &clock).unwrap();

    clock.wall.set(1_600);
    clock.monotonic.set(start + Duration::from_secs(599));
    assert!(
        keeper
            .remove_offline_setup_machine(policy, first_id, &clock)
            .is_err()
    );
    clock.monotonic.set(start + Duration::from_mins(10));
    assert!(
        keeper
            .remove_offline_setup_machine(policy, other_id, &clock)
            .is_err()
    );
    keeper.observe_setup_online(first_id);
    assert!(
        keeper
            .remove_offline_setup_machine(policy, first_id, &clock)
            .is_err()
    );
    keeper.observe_setup_offline(first_id, &clock).unwrap();
    assert!(
        keeper
            .remove_offline_setup_machine(policy, first_id, &clock)
            .is_err()
    );
    clock.wall.set(2_200);
    clock.monotonic.set(start + Duration::from_mins(20));
    let receipt = keeper
        .remove_offline_setup_machine(policy, first_id, &clock)
        .unwrap();
    assert_eq!(keeper.view().policy(&policy).unwrap().uses, 1);
    assert!(keeper.view().machine(&other_id).is_some());
    assert!(keeper.view().machine(&first_id).is_none());
    let Operation::RemoveOfflineSetupMachine(removal) =
        Delta::from_bytes(&receipt.change).unwrap().op
    else {
        panic!("expected an auditable offline removal");
    };
    assert_eq!(
        (removal.policy_id, removal.installation_id),
        (policy, first_id)
    );
    assert_eq!((removal.offline_since, removal.removed_at), (1_600, 2_200));
    let mut peer = fx.verifier();
    for bytes in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&bytes).unwrap(), Offer::Applied);
    }
    assert!(peer.view().machine(&first_id).is_none());
    assert!(peer.view().machine(&other_id).is_some());
    drop(keeper);
    let mut keeper = Keeper::open(dir.path().join("k")).unwrap();
    common::confirm_restart(&mut keeper);
    assert_eq!(
        keeper
            .remove_offline_setup_machine(policy, first_id, &clock)
            .unwrap(),
        receipt
    );
    assert!(keeper.next_setup_removal().is_none());
    assert!(
        keeper
            .remove_offline_setup_machine(other, other_id, &clock)
            .is_err()
    );
    keeper
        .begin_setup_presence(&HashSet::from([other_id]), &clock)
        .unwrap();
    assert!(keeper.next_setup_removal().is_none());
    keeper
        .begin_setup_presence(&HashSet::new(), &clock)
        .unwrap();
    assert!(
        keeper
            .remove_offline_setup_machine(other, other_id, &clock)
            .is_err()
    );
    clock.wall.set(2_800);
    clock.monotonic.set(start + Duration::from_mins(30));
    keeper
        .begin_setup_presence(&HashSet::new(), &clock)
        .unwrap();
    assert!(
        keeper
            .remove_offline_setup_machine(other, other_id, &clock)
            .is_err()
    );
    clock.wall.set(3_395);
    clock.monotonic.set(start + Duration::from_mins(40));
    assert!(!keeper.process_due_setup_removal(&clock).unwrap());
    assert_eq!(
        keeper.next_setup_removal(),
        Some((
            clock.monotonic.get() + Duration::from_secs(5),
            other,
            other_id
        ))
    );
    clock.wall.set(3_400);
    clock
        .monotonic
        .set(clock.monotonic.get() + Duration::from_secs(5));
    assert!(keeper.process_due_setup_removal(&clock).unwrap());
    assert!(keeper.next_setup_removal().is_none());
}

/// A setup host reinstalled while offline gets a fresh offline window when
/// its key is replaced, so the removal timer started for the old install
/// cannot retire the new one before it first connects (review of
/// a4855b5c7f). A host that then stays offline for a full window is still
/// removed, and the removal retires the new key too.
#[test]
fn a_key_replacement_restarts_the_offline_window() {
    let (fx, mut keeper, _dir) = keeper();
    let start = Instant::now();
    let clock = PresenceClock {
        wall: Cell::new(1_000),
        monotonic: Cell::new(start),
    };
    let window = std::num::NonZeroU32::new(600);
    let (policy, secret) =
        issue_policy_with_window(&fx, &mut keeper, (500, 1_100), 1, vec![], window);
    let host = claim(&fx, policy, vec![]);
    let id = host.record.installation_id;
    keeper.claim_setup_use(&host, &secret, &clock).unwrap();
    keeper.observe_setup_offline(id, &clock).unwrap();

    clock.wall.set(1_598);
    clock.monotonic.set(start + Duration::from_secs(598));
    let (fresh, fresh_secret) = machine(vec![]);
    let op = Operation::ReplaceMachineKey(infraternal_roster::MachineKeyReplacement {
        installation_id: id,
        identity_key: fresh.identity_key.clone(),
        wireguard_key: None,
    });
    let proof = prove_possession(&fx.deployment, &op, &fresh_secret).unwrap();
    let proposal = propose(&keeper.view(), op, &fx.admin, Some(proof)).unwrap();
    keeper.order(&proposal.to_bytes(), &clock).unwrap();

    clock.wall.set(1_700);
    clock.monotonic.set(start + Duration::from_secs(700));
    assert!(!keeper.process_due_setup_removal(&clock).unwrap());
    assert!(
        keeper
            .remove_offline_setup_machine(policy, id, &clock)
            .is_err()
    );
    assert!(keeper.view().authorizes(&id, &fresh.identity_key));

    clock.wall.set(2_200);
    clock.monotonic.set(start + Duration::from_secs(1_198));
    keeper
        .remove_offline_setup_machine(policy, id, &clock)
        .unwrap();
    let view = keeper.view();
    assert!(view.is_retired(&id));
    let mut peer = fx.verifier();
    for bytes in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&bytes).unwrap(), Offer::Applied);
    }
    let (bytes, pin) = peer.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    let (mut again, _) = machine(vec![]);
    again.identity_key = fresh.identity_key;
    again.wireguard_key = None;
    let op = Operation::AddMachine(again);
    let proof = prove_possession(&fx.deployment, &op, &fresh_secret).unwrap();
    assert!(matches!(
        propose(&reloaded.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));
}

/// A claim with a valid possession proof for a fresh machine.
fn claim(fx: &Fixture, policy_id: PolicyId, tags: Vec<TagId>) -> SetupClaim {
    let (mut record, secret) = machine(tags);
    record.mesh_v4 = None;
    // Claimed hosts start without a WireGuard key (D449).
    record.wireguard_key = None;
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

/// Ordering commits one child per parent, retries return the same receipt,
/// and peers accept the keeper's output.
#[test]
fn orders_one_child_per_parent() {
    let (fx, mut keeper, _dir) = keeper();
    let mut peer = fx.verifier();
    let (first, record) = add_proposal(&fx, &keeper);
    let (sibling, _) = add_proposal(&fx, &keeper);

    let receipt = keeper.order(&first, &common::SystemClock).unwrap();
    assert_eq!(receipt.generation, 1);
    assert_eq!(
        keeper.order(&first, &common::SystemClock).unwrap(),
        receipt,
        "retry returns the receipt"
    );
    assert!(matches!(
        keeper.order(&sibling, &common::SystemClock),
        Err(KeeperError::Conflict { head }) if head.generation == 1
    ));

    assert_eq!(peer.offer(&receipt.change).unwrap(), Offer::Applied);
    assert!(
        peer.view()
            .authorizes(&record.installation_id, &record.identity_key)
    );
    assert_eq!(
        keeper.changes_after(0).unwrap(),
        vec![receipt.change.clone()]
    );

    // A proposal the roster refuses is not ordered.
    let (again, _) = add_proposal(&fx, &keeper);
    let mut forged = infraternal_roster::Delta::from_bytes(&again).unwrap();
    forged.subject_sig = Some(common::junk_signature());
    assert!(matches!(
        keeper.order(&forged.to_bytes(), &common::SystemClock),
        Err(KeeperError::Refused(RosterError::Signature(_)))
    ));
}

/// A setup claimant cannot choose either mesh address, even with valid
/// signatures from its identity and from the keeper.
#[test]
fn setup_claims_with_mesh_addresses_are_refused_on_replay() {
    let (fx, mut keeper, _dir) = keeper();
    let clock = TestClock(Cell::new(Some(1_000)));
    let (policy_id, secret) = issue_policy(&fx, &mut keeper, (500, 2_000), 2, vec![]);
    let mut peer = fx.verifier();
    for bytes in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&bytes).unwrap(), Offer::Applied);
    }
    let head = peer.head();
    for (mesh_v4, mesh_v6) in [(Some([100, 64, 0, 2]), None), (None, Some([2; 16]))] {
        let (mut record, identity) = machine(vec![]);
        record.mesh_v4 = mesh_v4;
        record.mesh_v6 = mesh_v6;
        record.wireguard_key = None;
        let request_id = RequestId::random().unwrap();
        let statement = claim_statement(&fx.deployment, &policy_id, &request_id, &record);
        let proof = RawSignature::from_sig(&identity.sign(contexts::CLAIM, &statement.0).unwrap());
        let claim = SetupClaim {
            policy_id,
            request_id,
            record: record.clone(),
            proof: proof.clone(),
        };
        assert!(matches!(
            keeper.claim_setup_use(&claim, &secret, &clock),
            Err(KeeperError::Refused(RosterError::Refused(
                "setup claims cannot assign mesh addresses"
            )))
        ));
        let admission = Delta {
            header: Header {
                deployment: head.deployment,
                generation: head.generation + 1,
                parent: head.digest,
                object_type: ObjectType::Delta,
            },
            op: Operation::ClaimSetupUse(SetupClaimOp {
                policy_id,
                request_id,
                use_number: 1,
                accepted_at: 1_000,
                record,
            }),
            approver: None,
            keeper_id: fx.keeper.delegation_id,
            subject_sig: Some(proof),
            approver_sig: None,
            keeper_sig: None,
        };
        assert!(matches!(
            peer.offer(&common::order(admission, &fx.keeper)),
            Err(RosterError::Refused(
                "setup claims cannot assign mesh addresses"
            ))
        ));
        assert_eq!(peer.head(), head);
    }
}

/// A setup claim cannot carry a `WireGuard` key, even with valid signatures
/// from its identity and from the keeper. A claim has no approver and peers
/// cannot check the join key's secret, so a keeper holding a live policy
/// could otherwise add a mesh-ready host in one change (#951, #949). The
/// keeper refuses it, and so does every peer that replays it.
#[test]
fn setup_claims_with_a_wireguard_key_are_refused_on_replay() {
    let (fx, mut keeper, _dir) = keeper();
    let clock = TestClock(Cell::new(Some(1_000)));
    let (policy_id, secret) = issue_policy(&fx, &mut keeper, (500, 2_000), 2, vec![]);
    let mut peer = fx.verifier();
    for bytes in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&bytes).unwrap(), Offer::Applied);
    }
    let head = peer.head();
    let (mut record, identity) = machine(vec![]);
    record.mesh_v4 = None;
    assert!(record.wireguard_key.is_some());
    let request_id = RequestId::random().unwrap();
    let statement = claim_statement(&fx.deployment, &policy_id, &request_id, &record);
    let proof = RawSignature::from_sig(&identity.sign(contexts::CLAIM, &statement.0).unwrap());
    let claim = SetupClaim {
        policy_id,
        request_id,
        record: record.clone(),
        proof: proof.clone(),
    };
    assert!(matches!(
        keeper.claim_setup_use(&claim, &secret, &clock),
        Err(KeeperError::Refused(RosterError::Refused(
            "setup claims cannot carry a WireGuard key"
        )))
    ));
    let admission = Delta {
        header: Header {
            deployment: head.deployment,
            generation: head.generation + 1,
            parent: head.digest,
            object_type: ObjectType::Delta,
        },
        op: Operation::ClaimSetupUse(SetupClaimOp {
            policy_id,
            request_id,
            use_number: 1,
            accepted_at: 1_000,
            record,
        }),
        approver: None,
        keeper_id: fx.keeper.delegation_id,
        subject_sig: Some(proof),
        approver_sig: None,
        keeper_sig: None,
    };
    assert!(matches!(
        peer.offer(&common::order(admission, &fx.keeper)),
        Err(RosterError::Refused(
            "setup claims cannot carry a WireGuard key"
        ))
    ));
    assert_eq!(peer.head(), head);
}

/// A host admitted without a `WireGuard` key never gives itself one by its
/// own rotation (#951). Two changes, both with valid signatures from the
/// claimed identity and the keeper: the keyless admission is applied, and
/// the host's rotation to a fresh mesh key is refused by the builder, the
/// keeper and every peer that replays it. No admin or person signed either
/// change, and peers cannot check the join key's secret, so this would let a
/// keeper holding a live policy put an identity it controls into the mesh.
#[test]
fn a_keyless_claimed_host_never_rotates_into_a_first_wireguard_key() {
    let (fx, mut keeper, _dir) = keeper();
    let clock = TestClock(Cell::new(Some(1_000)));
    let (policy_id, secret) = issue_policy(&fx, &mut keeper, (500, 2_000), 2, vec![]);
    let (mut record, identity) = machine(vec![]);
    record.mesh_v4 = None;
    record.wireguard_key = None;
    let request_id = RequestId::random().unwrap();
    let statement = claim_statement(&fx.deployment, &policy_id, &request_id, &record);
    let claim = SetupClaim {
        policy_id,
        request_id,
        record: record.clone(),
        proof: RawSignature::from_sig(&identity.sign(contexts::CLAIM, &statement.0).unwrap()),
    };
    keeper.claim_setup_use(&claim, &secret, &clock).unwrap();
    let mut peer = fx.verifier();
    for bytes in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&bytes).unwrap(), Offer::Applied);
    }
    assert_eq!(
        peer.view()
            .machine(&record.installation_id)
            .unwrap()
            .wireguard_key,
        None
    );
    let head = peer.head();

    let (fresh, fresh_secret) = machine(vec![]);
    assert!(fresh.wireguard_key.is_some());
    let rotation = HostKeyRotation {
        installation_id: record.installation_id,
        identity_key: fresh.identity_key,
        wireguard_key: fresh.wireguard_key,
        accepted_at: 1_000,
    };
    let refusal = "a host's own rotation never gives it a first WireGuard key; an admin or its person enrols it";
    assert!(matches!(
        propose_rotation(&peer.view(), rotation.clone(), &identity, &fresh_secret),
        Err(RosterError::Refused(message)) if message == refusal
    ));

    // The same change built by hand, as a keeper and the claimed identity
    // acting together could publish it.
    let op = Operation::RotateHostKey(rotation);
    let approver = Approver::Host(record.installation_id);
    let mut forged = Delta {
        header: Header {
            deployment: head.deployment,
            generation: head.generation + 1,
            parent: head.digest,
            object_type: ObjectType::Delta,
        },
        subject_sig: Some(prove_possession(&fx.deployment, &op, &fresh_secret).unwrap()),
        op,
        approver: Some(approver),
        keeper_id: fx.keeper.delegation_id,
        approver_sig: None,
        keeper_sig: None,
    };
    let digest = forged.digest();
    forged.approver_sig = Some(RawSignature::from_sig(
        &identity.sign(approver.context(), &digest.0).unwrap(),
    ));
    assert!(matches!(
        keeper.order(&forged.to_bytes(), &common::SystemClock),
        Err(KeeperError::Refused(RosterError::Refused(message))) if message == refusal
    ));
    assert!(matches!(
        peer.offer(&common::order(forged, &fx.keeper)),
        Err(RosterError::Refused(message)) if message == refusal
    ));
    assert_eq!(peer.head(), head);
}

/// Setup uses: exact counting, idempotent retries, and every refusal.
#[test]
fn setup_claims_count_exactly() {
    let (fx, mut keeper, _dir) = keeper();
    let tag = TagId([5; 16]);
    let clock = TestClock(Cell::new(Some(1_000)));
    let (policy_id, secret) = issue_policy(&fx, &mut keeper, (500, 2_000), 2, vec![tag]);

    let first = claim(&fx, policy_id, vec![tag]);
    let receipt = keeper.claim_setup_use(&first, &secret, &clock).unwrap();
    assert_eq!(keeper.view().policy(&policy_id).unwrap().uses, 1);
    // A retry with the same request and record spends nothing.
    assert_eq!(
        keeper.claim_setup_use(&first, &secret, &clock).unwrap(),
        receipt
    );
    assert_eq!(keeper.view().policy(&policy_id).unwrap().uses, 1);
    // The same request with other keys is refused.
    let mut reused = claim(&fx, policy_id, vec![tag]);
    reused.request_id = first.request_id;
    assert!(matches!(
        keeper.claim_setup_use(&reused, &secret, &clock),
        Err(KeeperError::RequestReused)
    ));

    // Wrong secret, bad proof, wrong tags, unknown policy.
    let wrong = SetupSecret::generate().unwrap();
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, policy_id, vec![tag]), &wrong, &clock),
        Err(KeeperError::WrongSecret)
    ));
    let mut bad = claim(&fx, policy_id, vec![tag]);
    bad.proof = common::junk_signature();
    assert!(matches!(
        keeper.claim_setup_use(&bad, &secret, &clock),
        Err(KeeperError::BadProof)
    ));
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, policy_id, vec![]), &secret, &clock),
        Err(KeeperError::Refused(_))
    ));
    assert!(matches!(
        keeper.claim_setup_use(
            &claim(&fx, PolicyId::random().unwrap(), vec![tag]),
            &secret,
            &clock
        ),
        Err(KeeperError::UnknownPolicy)
    ));

    // Clock rules: untrusted, and going back below a used time.
    clock.0.set(None);
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, policy_id, vec![tag]), &secret, &clock),
        Err(KeeperError::ClockUntrusted)
    ));
    clock.0.set(Some(999));
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, policy_id, vec![tag]), &secret, &clock),
        Err(KeeperError::ClockWentBack)
    ));

    // The second use succeeds; the third is refused.
    clock.0.set(Some(1_100));
    keeper
        .claim_setup_use(&claim(&fx, policy_id, vec![tag]), &secret, &clock)
        .unwrap();
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, policy_id, vec![tag]), &secret, &clock),
        Err(KeeperError::Refused(_))
    ));

    // Peers replay the claims and agree on the count.
    let mut peer = fx.verifier();
    for change in keeper.changes_after(0).unwrap() {
        assert_eq!(peer.offer(&change).unwrap(), Offer::Applied);
    }
    assert_eq!(peer.view().policy(&policy_id).unwrap().uses, 2);
    assert!(
        peer.view()
            .authorizes(&first.record.installation_id, &first.record.identity_key)
    );

    // Outside the window.
    let (late, late_secret) = issue_policy(&fx, &mut keeper, (5_000, 6_000), 0, vec![]);
    assert!(matches!(
        keeper.claim_setup_use(&claim(&fx, late, vec![]), &late_secret, &clock),
        Err(KeeperError::Refused(_))
    ));
}

/// A stored setup receipt still requires the bearer and the bound machine proof.
#[test]
fn setup_receipt_retries_require_authentication() {
    let (fx, mut keeper, _dir) = keeper();
    let clock = TestClock(Cell::new(Some(1_000)));
    let (policy, secret) = issue_policy(&fx, &mut keeper, (500, 2_000), 1, vec![]);
    let original = claim(&fx, policy, vec![]);
    let receipt = keeper.claim_setup_use(&original, &secret, &clock).unwrap();
    let mut bad_proof = original.clone();
    bad_proof.proof = common::junk_signature();
    let wrong_secret = SetupSecret::generate().unwrap();

    let rejected_secret = keeper.claim_setup_use(&original, &wrong_secret, &clock);
    let rejected_proof = keeper.claim_setup_use(&bad_proof, &secret, &clock);
    assert!(matches!(rejected_secret, Err(KeeperError::WrongSecret)));
    assert!(matches!(rejected_proof, Err(KeeperError::BadProof)));
    clock.0.set(None);
    assert_eq!(
        keeper.claim_setup_use(&original, &secret, &clock).unwrap(),
        receipt
    );
    assert_eq!(keeper.view().policy(&policy).unwrap().uses, 1);
}

/// Reopening replays the chain; a restored older database stays read-only;
/// a stranger's key file is refused.
#[test]
fn reopen_and_continuity() {
    let (fx, mut keeper, dir) = keeper();
    let path = dir.path().join("k");
    let (proposal, _) = add_proposal(&fx, &keeper);
    keeper.order(&proposal, &common::SystemClock).unwrap();
    let head = keeper.head();
    drop(keeper);

    let reopened = Keeper::open(&path).unwrap();
    assert_eq!(reopened.head(), head);
    // Its files continue, and it has a machine: it waits for peers.
    assert_eq!(reopened.continuity(), &Continuity::AwaitingPeers);
    // Closing the last connection folds the WAL into the database file, so
    // a copy of that file is a complete file-level backup at generation 1.
    drop(reopened);
    let backup = dir.path().join("backup.db");
    std::fs::copy(path.join("keeper.db"), &backup).unwrap();

    let mut reopened = Keeper::open(&path).unwrap();
    common::confirm_restart(&mut reopened);
    let (proposal, _) = add_proposal(&fx, &reopened);
    reopened.order(&proposal, &common::SystemClock).unwrap();
    drop(reopened);

    // Restore the old database: it is behind its continuity record.
    std::fs::copy(&backup, path.join("keeper.db")).unwrap();
    let _ = std::fs::remove_file(path.join("keeper.db-wal"));
    let _ = std::fs::remove_file(path.join("keeper.db-shm"));
    let mut restored = Keeper::open(&path).unwrap();
    assert_eq!(restored.head().generation, 1);
    assert!(matches!(restored.continuity(), Continuity::Unproven(_)));
    let (proposal, _) = add_proposal(&fx, &restored);
    assert!(matches!(
        restored.order(&proposal, &common::SystemClock),
        Err(KeeperError::Unproven(_))
    ));

    // A missing continuity record also blocks writes.
    drop(restored);
    std::fs::remove_file(path.join("keeper.head")).unwrap();
    assert!(matches!(
        Keeper::open(&path).unwrap().continuity(),
        Continuity::Unproven(_)
    ));

    // A key file readable by others is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            path.join("keeper.key"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(matches!(Keeper::open(&path), Err(KeeperError::Key(_))));
    }
}

/// A change ordered by this keeper that its database lacks halts it, and
/// the halt survives a restart.
#[test]
fn observing_a_foreign_commit_halts_for_good() {
    let (fx, mut keeper, dir) = keeper();
    // Build a change ordered with the keeper's key outside this database,
    // as a second writer restored from the same key would.
    let (proposal, _) = add_proposal(&fx, &keeper);
    let rogue = common::order(
        infraternal_roster::Delta::from_bytes(&proposal).unwrap(),
        &fx.keeper,
    );
    // Gossip of an unrelated or unsigned change proves nothing.
    assert!(!keeper.observe(&proposal).unwrap());
    assert!(!keeper.observe(b"not a change").unwrap());

    assert!(keeper.observe(&rogue).unwrap());
    assert!(matches!(keeper.continuity(), Continuity::Halted(_)));
    let (next, _) = add_proposal(&fx, &keeper);
    assert!(matches!(
        keeper.order(&next, &common::SystemClock),
        Err(KeeperError::Halted(_))
    ));
    drop(keeper);
    let reopened = Keeper::open(dir.path().join("k")).unwrap();
    assert!(matches!(reopened.continuity(), Continuity::Halted(_)));
    // Reads still work for existing members.
    let _ = Verifier::from_genesis(&fx.genesis, &fx.pin).unwrap();
    assert_eq!(reopened.head().generation, 0);
}

/// A keeper directory can be created only once, for its own key.
#[test]
fn create_refuses_reuse_and_wrong_key() {
    let (fx, keeper, dir) = keeper();
    drop(keeper);
    let key = infraternal_roster::RoleKey::generate().unwrap();
    assert!(Keeper::create(dir.path().join("k"), &fx.genesis, &fx.pin, key).is_err());
    let key = infraternal_roster::RoleKey::generate().unwrap();
    assert!(matches!(
        Keeper::create(dir.path().join("other"), &fx.genesis, &fx.pin, key),
        Err(KeeperError::Refused(_))
    ));
}

/// The keeper refuses a second genesis in its folder even for its own key and a genesis that
/// verifies, and the first genesis is what the folder keeps (#801, D26 as amended on
/// 2026-12-12: only the explicit `roster regenesis`, which moves the folder aside, starts over).
#[test]
fn create_refuses_a_second_genesis_for_its_own_key() {
    let (fx, keeper, dir) = keeper();
    let first = keeper.genesis().unwrap();
    drop(keeper);
    let same_key = infraternal_roster::RoleKey {
        delegation_id: fx.keeper.delegation_id,
        secret: infraternal_sig::SecretKey::from_seed_bytes(zeroize::Zeroizing::new(
            *fx.keeper.secret.seed_bytes(),
        )),
    };
    assert!(matches!(
        Keeper::create(dir.path().join("k"), &fx.genesis, &fx.pin, same_key),
        Err(KeeperError::Key(_))
    ));
    let reopened = Keeper::open(dir.path().join("k")).unwrap();
    assert_eq!(reopened.genesis().unwrap(), first);
    assert_eq!(reopened.genesis_pin().unwrap(), fx.pin);
}

/// `set_aside` moves a keeper folder whole, even one a `create` cut short, never while a
/// keeper holds it, and never onto a taken name; afterwards a fresh `create` takes the old
/// place (#801, D26 as amended on 2026-12-12; JSETUP review P2-1).
#[test]
fn set_aside_moves_only_a_folder_no_keeper_holds() {
    let (fx, keeper, dir) = keeper();
    let folder = dir.path().join("k");
    let aside = dir.path().join("k.unfinished-1");
    assert!(matches!(
        Keeper::set_aside(&folder, &aside),
        Err(KeeperError::Busy)
    ));
    drop(keeper);
    std::fs::create_dir(&aside).unwrap();
    assert!(matches!(
        Keeper::set_aside(&folder, &aside),
        Err(KeeperError::Key(_))
    ));
    std::fs::remove_dir(&aside).unwrap();

    // A folder cut short after the key file moves too.
    for name in ["keeper.db", "keeper.db-wal", "keeper.db-shm", "keeper.head"] {
        let _ = std::fs::remove_file(folder.join(name));
    }
    assert!(Keeper::set_aside(&folder, &aside).unwrap());
    assert!(aside.join("keeper.key").exists(), "nothing is deleted");
    assert!(!folder.exists());
    assert!(
        !Keeper::set_aside(&folder, &aside).unwrap(),
        "no folder, nothing to move"
    );

    let key = infraternal_roster::RoleKey {
        delegation_id: fx.keeper.delegation_id,
        secret: infraternal_sig::SecretKey::from_seed_bytes(zeroize::Zeroizing::new(
            *fx.keeper.secret.seed_bytes(),
        )),
    };
    let fresh = Keeper::create(&folder, &fx.genesis, &fx.pin, key).unwrap();
    assert_eq!(fresh.genesis_pin().unwrap(), fx.pin);
}

/// A peer with only the genesis pin (a fresh browser, #580) catches up through the keeper's
/// genesis and its changes, one page at a time; a short page means the head.
#[test]
fn genesis_and_change_pages_catch_a_fresh_peer_up() {
    let (fx, mut keeper, _dir) = keeper();
    for _ in 0..3 {
        let (proposal, _) = add_proposal(&fx, &keeper);
        keeper.order(&proposal, &common::SystemClock).unwrap();
    }
    let mut peer = Verifier::from_genesis(&keeper.genesis().unwrap(), &fx.pin).unwrap();
    let first = keeper.changes_page(0, 2).unwrap();
    assert_eq!(first.len(), 2);
    for change in &first {
        assert_eq!(peer.offer(change).unwrap(), Offer::Applied);
    }
    let rest = keeper.changes_page(peer.head().generation, 2).unwrap();
    assert_eq!(rest.len(), 1, "a short page reaches the head");
    assert_eq!(peer.offer(&rest[0]).unwrap(), Offer::Applied);
    assert_eq!(peer.head(), keeper.head());
    assert_eq!(keeper.changes_page(3, 2).unwrap(), Vec::<Vec<u8>>::new());
}

/// Commit `count` machine additions and return each receipt's generation and digest, oldest
/// first.
fn commit_machines(
    fx: &Fixture,
    keeper: &mut Keeper,
    count: usize,
) -> Vec<(u64, infraternal_roster::Digest)> {
    (0..count)
        .map(|_| {
            let (proposal, _) = add_proposal(fx, keeper);
            let receipt = keeper.order(&proposal, &common::SystemClock).unwrap();
            (receipt.generation, receipt.digest)
        })
        .collect()
}

/// `head_at` answers every generation up to the head (#897 FA3): the genesis digest at 0, the
/// committed digest at a middle generation and at the head, and `None` for any generation past
/// the head, so the relay can tell a stale approver from one claiming a future generation.
#[test]
fn head_at_each_generation() {
    let (fx, mut keeper, _dir) = keeper();
    // Genesis only: generation 0 is the genesis digest, which is also the head.
    assert_eq!(keeper.head().generation, 0);
    assert_eq!(keeper.head_at(0).unwrap(), Some(fx.pin.digest));
    assert_eq!(keeper.head().digest, fx.pin.digest);
    assert_eq!(keeper.head_at(1).unwrap(), None);

    let committed = commit_machines(&fx, &mut keeper, 3);
    assert_eq!(
        committed.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(keeper.head_at(0).unwrap(), Some(fx.pin.digest));
    // A middle generation.
    assert_eq!(keeper.head_at(2).unwrap(), Some(committed[1].1));
    // Every generation, and the head itself.
    for (generation, digest) in &committed {
        assert_eq!(keeper.head_at(*generation).unwrap(), Some(*digest));
    }
    let head = keeper.head();
    assert_eq!(keeper.head_at(head.generation).unwrap(), Some(head.digest));
    // Future generations, including one past i64::MAX, are refused, never an error.
    for future in [head.generation + 1, head.generation + 100, u64::MAX] {
        assert_eq!(keeper.head_at(future).unwrap(), None, "{future}");
    }
}

/// The first-anchor record check (#897 FA3) accepts an approver at any generation it can
/// honestly hold, so the keeper must keep every committed change's digest, across a restart
/// too. A later change that prunes `changes` (or drops its `digest`) makes this test fail; it
/// must keep the digests or the relay starts refusing stale approvers.
#[test]
fn keeper_keeps_every_generation_digest() {
    let (fx, mut keeper, dir) = keeper();
    let committed = commit_machines(&fx, &mut keeper, 6);
    let head = keeper.head();
    drop(keeper);

    let reopened = Keeper::open(dir.path().join("k")).unwrap();
    assert_eq!(reopened.head(), head);
    assert_eq!(reopened.head_at(0).unwrap(), Some(fx.pin.digest));
    for (generation, digest) in &committed {
        assert_eq!(
            reopened.head_at(*generation).unwrap(),
            Some(*digest),
            "generation {generation} lost its digest"
        );
    }
    assert_eq!(reopened.head_at(head.generation + 1).unwrap(), None);
}

/// Timing row for `head_at` (#897 FA3; the plan estimates under 0.1 ms). Ignored in the
/// functional run, which never asserts speed; the build-std runner runs it with `--ignored
/// --nocapture` and records the printed numbers.
#[test]
#[ignore = "timing row: run with --ignored --nocapture; prints, asserts nothing about speed"]
fn head_at_timing_row() {
    const GENERATIONS: usize = 64;
    const LOOKUPS: usize = 20_000;
    let (fx, mut keeper, _dir) = keeper();
    let committed = commit_machines(&fx, &mut keeper, GENERATIONS);
    let mut samples = Vec::with_capacity(LOOKUPS);
    for i in 0..LOOKUPS {
        // Walk every generation, genesis included, so both read paths are timed.
        let generation = u64::try_from(i % (GENERATIONS + 1)).unwrap();
        let started = Instant::now();
        let digest = keeper.head_at(generation).unwrap();
        samples.push(started.elapsed());
        std::hint::black_box(digest);
    }
    assert_eq!(
        keeper.head_at(u64::try_from(GENERATIONS).unwrap()).unwrap(),
        Some(committed[GENERATIONS - 1].1)
    );
    samples.sort_unstable();
    let at = |q: usize| samples[(samples.len() - 1) * q / 100];
    let total: Duration = samples.iter().sum();
    println!(
        "head_at timing: generations={GENERATIONS} lookups={LOOKUPS} p50={:?} p99={:?} max={:?} mean={:?}",
        at(50),
        at(99),
        samples[samples.len() - 1],
        total / u32::try_from(LOOKUPS).unwrap(),
    );
}
