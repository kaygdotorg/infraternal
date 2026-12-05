//! Roster format, verification, gossip, pin store, permit publisher and
//! cutover tests (D449, #763).

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, junk_signature, machine, order, plain_change};
use infraternal_roster::object::{Header, possession_statement};
use infraternal_roster::permit::GrantSubkey;
use infraternal_roster::setup::{SetupSecret, commit};
use infraternal_roster::store::StoreError;
use infraternal_roster::{
    AccountId, Checkpoint, CompositeKey, DecodeError, Delta, Digest, GenesisPin, HeadTuple,
    LocalAdminKey, Next, Offer, Operation, PinStore, PolicyId, Role, RoleKey, RosterError,
    SetupPolicy, TagId, Verifier, compare, cutover, propose, prove_possession,
};

/// Genesis verifies only against its exact pin, and any changed byte fails.
#[test]
fn genesis_needs_its_exact_pin() {
    let fx = Fixture::new();
    let verifier = fx.verifier();
    assert_eq!(verifier.head().generation, 0);
    assert_eq!(verifier.head().digest, fx.pin.digest);

    let wrong = GenesisPin {
        digest: Digest([7; 64]),
        ..fx.pin
    };
    assert_eq!(
        Verifier::from_genesis(&fx.genesis, &wrong).unwrap_err(),
        RosterError::PinMismatch
    );

    let mut tampered = fx.genesis.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        Verifier::from_genesis(&tampered, &fx.pin),
        Err(RosterError::Signature(_))
    ));

    // A trailing byte moves where the signatures start, so the signed
    // part no longer hashes to the pin (the pin is checked first).
    let mut trailing = fx.genesis.clone();
    trailing.push(0);
    assert_eq!(
        Verifier::from_genesis(&trailing, &fx.pin).unwrap_err(),
        RosterError::PinMismatch
    );
}

/// Genesis assembly refuses a missing keeper or a missing admin signature.
#[test]
fn genesis_needs_keeper_and_every_admin() {
    let fx = Fixture::new();
    let second = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let builder = infraternal_roster::GenesisBuilder::new(fx.deployment).admin(fx.admin.record());
    assert!(builder.pin().is_err(), "no keeper");

    let builder = infraternal_roster::GenesisBuilder::new(fx.deployment)
        .admin(fx.admin.record())
        .admin(second.record())
        .delegation(fx.keeper.delegation(Role::Keeper, 1));
    assert!(matches!(
        builder.sign(&[&fx.admin], &fx.keeper),
        Err(RosterError::Signature(_))
    ));
}

/// The full machine life: admit, look up, remove, and never readmit.
#[test]
fn add_lookup_remove_and_retire() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let tag = TagId([1; 16]);
    let (record, secret) = machine(vec![tag]);

    let change = add_machine_change(&fx, &verifier.view(), &record, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    let view = verifier.view();
    assert_eq!(view.generation(), 1);
    assert!(view.authorizes(&record.installation_id, &record.identity_key));
    assert_eq!(
        view.machine_by_identity(&record.identity_key.ed25519_half())
            .unwrap()
            .installation_id,
        record.installation_id
    );
    assert!(
        view.machine_by_wireguard(&record.wireguard_key.unwrap())
            .is_some()
    );
    // Offering the same change again changes nothing.
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Known);

    let other = machine(vec![]).0;
    assert!(!view.authorizes(&record.installation_id, &other.identity_key));

    let remove = plain_change(&fx, &view, Operation::RemoveMachine(record.installation_id));
    assert_eq!(verifier.offer(&remove).unwrap(), Offer::Applied);
    let view = verifier.view();
    assert!(!view.authorizes(&record.installation_id, &record.identity_key));
    assert!(view.is_retired(&record.installation_id));

    // The same installation, or its old keys under a new ID, cannot return.
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose(&view, op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));
    let mut reused = record.clone();
    reused.installation_id = infraternal_roster::InstallationId::random().unwrap();
    let op = Operation::AddMachine(reused);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose(&view, op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));
}

/// Every signature role is required and checked against the parent state.
#[test]
fn signatures_are_required_and_role_bound() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let (record, secret) = machine(vec![]);
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let proposal = propose(&verifier.view(), op.clone(), &fx.admin, Some(proof)).unwrap();

    // Not ordered by the keeper.
    assert!(matches!(
        verifier.offer(&proposal.to_bytes()),
        Err(RosterError::Signature(_))
    ));
    // Ordered by a key that is not the keeper.
    let impostor = RoleKey {
        delegation_id: fx.keeper.delegation_id,
        secret: infraternal_sig::SecretKey::generate().unwrap(),
    };
    assert!(matches!(
        verifier.offer(&order(proposal.clone(), &impostor)),
        Err(RosterError::Signature(_))
    ));
    // Signed by an admin who is not in the roster.
    let stranger = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let mut forged = proposal.clone();
    forged.admin_id = Some(infraternal_roster::AdminSigner::admin_id(&stranger));
    forged.subject_sig = Some(proof);
    let digest = forged.digest();
    forged.admin_sig = Some(
        infraternal_roster::AdminSigner::sign(&stranger, "infraternal/roster/change/v1", &digest.0)
            .unwrap(),
    );
    assert!(matches!(
        verifier.offer(&order(forged, &fx.keeper)),
        Err(RosterError::Signature(_))
    ));
    // A possession proof from the wrong key.
    let mut bad_proof = proposal.clone();
    bad_proof.subject_sig = Some(junk_signature());
    assert!(matches!(
        verifier.offer(&order(bad_proof, &fx.keeper)),
        Err(RosterError::Signature(_))
    ));
    // A keeper signature made for genesis does not order a change.
    let mut wrong_context = proposal.clone();
    let digest = wrong_context.digest();
    wrong_context.keeper_sig = Some(
        fx.keeper
            .sign("infraternal/roster/genesis/v1", &digest.0)
            .unwrap(),
    );
    assert!(matches!(
        verifier.offer(&wrong_context.to_bytes()),
        Err(RosterError::Signature(_))
    ));
    // The correct change still applies.
    assert_eq!(
        verifier.offer(&order(proposal, &fx.keeper)).unwrap(),
        Offer::Applied
    );
    assert_eq!(
        possession_statement(
            &fx.deployment,
            &Operation::RemoveMachine(record.installation_id)
        ),
        None
    );
}

/// Gaps, stale and known changes, and another deployment's changes.
#[test]
fn ordering_gaps_and_foreign_deployments() {
    let fx = Fixture::new();
    let mut ahead = fx.verifier();
    let mut behind = fx.verifier();
    let mut changes = Vec::new();
    for _ in 0..3 {
        let (record, secret) = machine(vec![]);
        let change = add_machine_change(&fx, &ahead.view(), &record, &secret);
        assert_eq!(ahead.offer(&change).unwrap(), Offer::Applied);
        changes.push(change);
    }
    assert_eq!(
        behind.offer(&changes[2]).unwrap(),
        Offer::Gap {
            local: 0,
            offered: 3
        }
    );
    let suffix = ahead.suffix_after(behind.head().generation).unwrap();
    assert_eq!(suffix.len(), 3);
    for change in suffix {
        assert_eq!(behind.offer(&change).unwrap(), Offer::Applied);
    }
    assert_eq!(behind.head(), ahead.head());
    assert_eq!(ahead.suffix_after(3).unwrap().len(), 0);

    let other = Fixture::new();
    assert_eq!(
        other.verifier().offer(&changes[0]).unwrap_err(),
        RosterError::WrongDeployment
    );
}

/// Two keeper-ordered children of one parent halt the verifier for good.
#[test]
fn a_keeper_fork_halts_the_verifier() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let base = verifier.view();
    let (a, a_secret) = machine(vec![]);
    let (b, b_secret) = machine(vec![]);
    let first = add_machine_change(&fx, &base, &a, &a_secret);
    let sibling = add_machine_change(&fx, &base, &b, &b_secret);
    assert_eq!(verifier.offer(&first).unwrap(), Offer::Applied);
    assert_eq!(verifier.offer(&sibling).unwrap_err(), RosterError::Halted);
    let evidence = verifier.halted().unwrap();
    assert_eq!(evidence.generation, 1);
    // The pinned state keeps serving existing members.
    assert!(
        verifier
            .view()
            .authorizes(&a.installation_id, &a.identity_key)
    );
    let (c, c_secret) = machine(vec![]);
    let next = add_machine_change(&fx, &verifier.view(), &c, &c_secret);
    assert_eq!(verifier.offer(&next).unwrap_err(), RosterError::Halted);
}

/// A sibling without a valid keeper signature proves nothing.
#[test]
fn an_unsigned_sibling_is_not_a_fork() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let base = verifier.view();
    let (a, a_secret) = machine(vec![]);
    let (b, b_secret) = machine(vec![]);
    assert_eq!(
        verifier
            .offer(&add_machine_change(&fx, &base, &a, &a_secret))
            .unwrap(),
        Offer::Applied
    );
    let op = Operation::AddMachine(b.clone());
    let proof = prove_possession(&fx.deployment, &op, &b_secret).unwrap();
    let unsigned = propose(&base, op, &fx.admin, Some(proof)).unwrap();
    assert!(matches!(
        verifier.offer(&unsigned.to_bytes()),
        Err(RosterError::Signature(_))
    ));
    assert!(verifier.halted().is_none());
}

/// The last admin stays; removing an admin cancels the policies it issued.
#[test]
fn admin_rules() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let admin_id = infraternal_roster::AdminSigner::admin_id(&fx.admin);
    assert!(matches!(
        propose(
            &verifier.view(),
            Operation::RemoveAdmin(admin_id),
            &fx.admin,
            None
        ),
        Err(RosterError::Refused(_))
    ));

    let second = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let op = Operation::AddAdmin(second.record());
    // LocalAdminKey keeps its secret private, so the candidate signs its
    // possession proof through the AdminSigner trait.
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof = infraternal_roster::AdminSigner::sign(
        &second,
        infraternal_roster::object::contexts::ADMIN_POSSESSION,
        &statement.0,
    )
    .unwrap();
    let change = order(
        propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    // The second admin issues a policy, then is removed by the first.
    let policy = policy(&second, 0, u64::MAX, 0, vec![]);
    let policy_id = policy.policy_id;
    let change = order(
        propose(
            &verifier.view(),
            Operation::IssueSetupPolicy(policy),
            &second,
            None,
        )
        .unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(verifier.view().policy(&policy_id).is_some());
    let change = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveAdmin(infraternal_roster::AdminSigner::admin_id(&second)),
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(verifier.view().policy(&policy_id).is_none());

    // A policy must be signed by its issuer.
    let foreign = self::policy(&second, 0, 10, 1, vec![]);
    assert!(matches!(
        propose(
            &verifier.view(),
            Operation::IssueSetupPolicy(foreign),
            &fx.admin,
            None
        ),
        Err(RosterError::Refused(_))
    ));
}

/// A setup policy issued by `issuer`.
fn policy(
    issuer: &LocalAdminKey,
    not_before: u64,
    not_after: u64,
    max_uses: u32,
    tags: Vec<TagId>,
) -> SetupPolicy {
    let policy_id = PolicyId::random().unwrap();
    let secret = SetupSecret::generate().unwrap();
    SetupPolicy {
        policy_id,
        issuer: infraternal_roster::AdminSigner::admin_id(issuer),
        not_before,
        not_after,
        max_uses,
        allowed_kinds: 0b01,
        allowed_modes: 0b11,
        tags,
        secret_commitment: commit(&policy_id, &secret).0,
    }
}

/// The keeper is replaced by an admin change ordered by the old keeper;
/// from the next generation only the new keeper orders.
#[test]
fn keeper_replacement() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let next = RoleKey::generate().unwrap();
    let delegation = next.delegation(Role::Keeper, 2);
    let op = Operation::SetDelegation(delegation);
    let proof = prove_possession(&fx.deployment, &op, &next.secret).unwrap();
    let change = order(
        propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert_eq!(verifier.view().keeper().delegation_id, next.delegation_id);

    let (record, secret) = machine(vec![]);
    let op = Operation::AddMachine(record);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let proposal = propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap();
    assert!(
        verifier
            .offer(&order(proposal.clone(), &fx.keeper))
            .is_err()
    );
    assert_eq!(
        verifier.offer(&order(proposal, &next)).unwrap(),
        Offer::Applied
    );
}

/// The permit publisher delegates bounded subkeys; withdrawal and epoch
/// changes end them at once.
#[test]
fn permit_publisher_subkeys() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let publisher = RoleKey::generate().unwrap();
    let op = Operation::SetDelegation(publisher.delegation(Role::PermitPublisher, 1));
    let proof = prove_possession(&fx.deployment, &op, &publisher.secret).unwrap();
    let change = order(
        propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    let subkey =
        CompositeKey::from_public(infraternal_sig::SecretKey::generate().unwrap().public_key());
    let now = 1_800_000_000;
    let grant = GrantSubkey::sign(
        fx.deployment,
        &publisher,
        1,
        subkey.clone(),
        now,
        now + 3600,
    )
    .unwrap();
    let decoded = GrantSubkey::from_bytes(&grant.to_bytes()).unwrap();
    decoded.verify(&verifier.view(), now + 10).unwrap();
    assert!(decoded.verify(&verifier.view(), now + 3600 + 61).is_err());
    assert!(
        GrantSubkey::sign(
            fx.deployment,
            &publisher,
            1,
            subkey.clone(),
            now,
            now + 86_401
        )
        .is_err()
    );
    // Signed for an epoch the roster does not hold.
    let stale =
        GrantSubkey::sign(fx.deployment, &publisher, 0, subkey.clone(), now, now + 60).unwrap();
    assert!(stale.verify(&verifier.view(), now).is_err());
    // The keeper's key cannot act as a publisher.
    let wrong = GrantSubkey::sign(fx.deployment, &fx.keeper, 1, subkey, now, now + 60).unwrap();
    assert!(wrong.verify(&verifier.view(), now).is_err());

    let change = plain_change(
        &fx,
        &verifier.view(),
        Operation::WithdrawDelegation(publisher.delegation_id),
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(decoded.verify(&verifier.view(), now + 10).is_err());
    // The keeper itself is never withdrawn.
    assert!(
        propose(
            &verifier.view(),
            Operation::WithdrawDelegation(fx.keeper.delegation_id),
            &fx.admin,
            None
        )
        .is_err()
    );
}

/// A checkpoint restores only against its pin.
#[test]
fn checkpoint_round_trip() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let (record, secret) = machine(vec![TagId([3; 16])]);
    verifier
        .offer(&add_machine_change(&fx, &verifier.view(), &record, &secret))
        .unwrap();
    let (bytes, pin) = verifier.checkpoint();
    let restored = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    assert_eq!(restored.head(), verifier.head());
    assert!(
        restored
            .view()
            .authorizes(&record.installation_id, &record.identity_key)
    );
    let (again, _) = Checkpoint::encode(&restored.view());
    assert_eq!(again, bytes, "the encoding is canonical");

    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        Verifier::from_checkpoint(&tampered, &pin).unwrap_err(),
        RosterError::PinMismatch
    );
}

/// Head tuples encode exactly and compare into the right gossip step.
#[test]
fn gossip_compare() {
    let fx = Fixture::new();
    let head = fx.verifier().head();
    assert_eq!(HeadTuple::from_bytes(&head.to_bytes()).unwrap(), head);
    let ahead = HeadTuple {
        generation: 5,
        digest: Digest([9; 64]),
        ..head
    };
    assert_eq!(compare(&head, &head), Next::InSync);
    assert_eq!(compare(&head, &ahead), Next::RequestSuffix { after: 0 });
    assert_eq!(compare(&ahead, &head), Next::SendSuffix { after: 0 });
    let conflict = HeadTuple {
        digest: Digest([1; 64]),
        ..head
    };
    assert_eq!(compare(&head, &conflict), Next::Conflict);
    let foreign = HeadTuple {
        deployment: infraternal_roster::DeploymentId([0; 32]),
        ..head
    };
    assert_eq!(compare(&head, &foreign), Next::ForeignDeployment);
}

/// The pin store reloads the exact head, compacts, and fails closed when
/// rolled back or tampered with.
#[test]
fn pin_store_survives_restart_and_refuses_rollback() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let mut verifier = fx.verifier();
    let mut store = PinStore::open(dir.path().join("roster")).unwrap();
    store.initialize(&verifier).unwrap();
    let mut log_sizes = Vec::new();
    for _ in 0..3 {
        let (record, secret) = machine(vec![]);
        let change = add_machine_change(&fx, &verifier.view(), &record, &secret);
        verifier.offer(&change).unwrap();
        store.record(&verifier, &change).unwrap();
        log_sizes.push(
            std::fs::metadata(dir.path().join("roster/changes.log"))
                .unwrap()
                .len(),
        );
    }
    let mut reopened = PinStore::open(dir.path().join("roster")).unwrap();
    assert_eq!(reopened.load().unwrap().head(), verifier.head());

    // Roll the log back by one change: the pin is ahead, so load refuses.
    let log = dir.path().join("roster/changes.log");
    let bytes = std::fs::read(&log).unwrap();
    std::fs::write(&log, &bytes[..usize::try_from(log_sizes[1]).unwrap()]).unwrap();
    assert!(matches!(reopened.load(), Err(StoreError::RolledBack)));

    // A torn append below the pinned head also fails closed.
    std::fs::write(&log, &bytes[..bytes.len() - 10]).unwrap();
    assert!(matches!(reopened.load(), Err(StoreError::RolledBack)));
    std::fs::write(&log, &bytes).unwrap();

    store.compact(&verifier).unwrap();
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    let loaded = PinStore::open(dir.path().join("roster"))
        .unwrap()
        .load()
        .unwrap();
    assert_eq!(loaded.head(), verifier.head());

    let empty = tempfile::tempdir().unwrap();
    assert!(matches!(
        PinStore::open(empty.path()).unwrap().load(),
        Err(StoreError::Empty)
    ));
}

/// The cutover admits only machines that prove their keys.
#[test]
fn cutover_sets_aside_unproven_machines() {
    let fx = Fixture::new();
    let (good, good_secret) = machine(vec![]);
    let (silent, _) = machine(vec![]);
    let (liar, _) = machine(vec![]);
    let mut duplicate = good.clone();
    duplicate.installation_id = infraternal_roster::InstallationId::random().unwrap();
    let inventory = vec![
        cutover::InventoryEntry {
            proof: Some(cutover::prove_for_cutover(&fx.deployment, &good, &good_secret).unwrap()),
            record: good.clone(),
            legacy_fingerprint: Some([1; 32]),
        },
        cutover::InventoryEntry {
            record: silent,
            proof: None,
            legacy_fingerprint: None,
        },
        cutover::InventoryEntry {
            record: liar,
            proof: Some(junk_signature()),
            legacy_fingerprint: None,
        },
        cutover::InventoryEntry {
            proof: Some(
                cutover::prove_for_cutover(&fx.deployment, &duplicate, &good_secret).unwrap(),
            ),
            record: duplicate,
            legacy_fingerprint: None,
        },
    ];
    let plan = cutover::plan_genesis(fx.deployment, inventory);
    assert_eq!(plan.admitted, vec![good.clone()]);
    let reasons: Vec<_> = plan.set_aside.iter().map(|(_, r)| *r).collect();
    assert_eq!(
        reasons,
        vec![
            cutover::SetAside::NoProof,
            cutover::SetAside::BadProof,
            cutover::SetAside::InvalidRecord
        ]
    );
    let builder = plan
        .builder
        .admin(fx.admin.record())
        .delegation(fx.keeper.delegation(Role::Keeper, 1));
    let pin = builder.pin().unwrap();
    let genesis = builder.sign(&[&fx.admin], &fx.keeper).unwrap().to_bytes();
    let verifier = Verifier::from_genesis(&genesis, &pin).unwrap();
    assert!(
        verifier
            .view()
            .authorizes(&good.installation_id, &good.identity_key)
    );
}

/// Hostile encodings fail cleanly before allocation.
#[test]
fn decoder_refuses_non_canonical_input() {
    let fx = Fixture::new();
    let (record, secret) = machine(vec![TagId([2; 16]), TagId([1; 16])]);
    let op = Operation::AddMachine(record);
    // Unsorted tags are refused even with a valid possession proof.
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose(&fx.verifier().view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));

    let (record, secret) = machine(vec![]);
    let change = add_machine_change(&fx, &fx.verifier().view(), &record, &secret);
    // Truncation anywhere is refused.
    for cut in [1, 100, change.len() / 2, change.len() - 1] {
        assert!(Delta::from_bytes(&change[..cut]).is_err());
    }
    // Wrong marker.
    let mut marker = change.clone();
    marker[0] = b'X';
    assert_eq!(
        Delta::from_bytes(&marker).unwrap_err(),
        DecodeError::WrongFormat
    );
    let header = Header::peek(&change).unwrap();
    assert_eq!(header.generation, 1);
    // A huge declared tag count is refused without allocating.
    let mut huge = change.clone();
    // Tag count sits right before the admin presence byte: header + op tag +
    // fixed record fields; find it from the end of the record encoding.
    let tag_count_at = infraternal_roster::object::HEADER_BYTES
        + 1
        + 16
        + infraternal_roster::record::COMPOSITE_KEY_BYTES
        + 33
        + 1
        + 1
        + 1
        + 5
        + 1;
    huge[tag_count_at] = 0xff;
    huge[tag_count_at + 1] = 0xff;
    assert_eq!(
        Delta::from_bytes(&huge).unwrap_err(),
        DecodeError::OverLimit("tags per record")
    );
    // Oversize input.
    assert!(Delta::from_bytes(&vec![0; 70_000]).is_err());
}
