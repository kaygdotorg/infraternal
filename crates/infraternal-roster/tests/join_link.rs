//! The join link end to end on a real roster (contract `join-link.md` §7,
//! D498, #801): which operation an approver may sign, the proposal wire
//! form and its checks, and the host's checks before it proves its key.
//!
//! The byte-for-byte vector tests live beside the module
//! (`src/join_link/tests.rs`); these tests use real keys and signatures.

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, junk_signature, machine, order};
use infraternal_roster::join_link::{
    self, HostOffer, JoinOperation, JoinRefusal, JoinSecret, Proposal,
};
use infraternal_roster::object::{
    Approver, Header, ObjectType, OfflineSetupRemoval, contexts, possession_statement,
};
use infraternal_roster::{
    AccountId, DelegationId, Delta, InstallMode, InstallationId, LocalPersonKey, MachineRecord,
    Offer, Operation, PersonSigner, PolicyId, RequestId, Role, RoleKey, RosterError, SetupClaimOp,
    SetupPolicy, TagId, Verifier, propose, prove_possession,
};

/// The origin every test approver serves.
const ORIGIN: &str = "https://mesh.example.org:8443";

/// A host about to join: its offer and its identity secret.
fn host(mode: InstallMode, uid: Option<u32>) -> (HostOffer, infraternal_sig::SecretKey) {
    let (record, secret) = machine(vec![]);
    let offer = HostOffer::new(
        record.installation_id,
        record.identity_key,
        record.wireguard_key,
        mode,
        uid,
        "build-01".to_owned(),
    )
    .unwrap();
    (offer, secret)
}

/// A roster with one live host added through the normal change path.
fn with_live_host(fx: &Fixture) -> (Verifier, MachineRecord, infraternal_sig::SecretKey) {
    let mut verifier = fx.verifier();
    let (record, secret) = machine(vec![TagId([3; 16])]);
    let change = add_machine_change(fx, &verifier.view(), &record, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    (verifier, record, secret)
}

/// The offer a host with exactly `record`'s fields would send.
fn offer_for(record: &MachineRecord) -> HostOffer {
    HostOffer::new(
        record.installation_id,
        record.identity_key.clone(),
        record.wireguard_key,
        record.mode,
        record.execution_uid,
        "build-01".to_owned(),
    )
    .unwrap()
}

/// The whole §7 flow for a new host: the host's link and offer, the
/// approver's checks and proposal, the host's checks from a checkpoint it
/// admits at the approver's pin, its possession proof, and the committed
/// change leaving its record live.
#[test]
fn a_new_host_joins_by_link() {
    let fx = Fixture::new();
    let mut approver_roster = fx.verifier();
    let (offer, host_secret) = host(InstallMode::User, Some(1000));

    // Host: draw s, build the offer and tag_machine, show the link.
    let s = JoinSecret::random().unwrap();
    let origin = join_link::canonical_origin("https://Mesh.Example.org:8443").unwrap();
    assert_eq!(origin, ORIGIN);
    let offer_bytes = offer.to_bytes();
    let machine_tag = join_link::tag_machine(&s, &join_link::offer_digest(&offer_bytes));
    let link = join_link::format_link(&origin, "AbCdEfGhIjKlMnOp", &s).unwrap();

    // Approver: parse the link, open the offer, choose and sign.
    let parsed = join_link::parse_link(&link, &[ORIGIN]).unwrap();
    let opened = HostOffer::open(
        &parsed.secret,
        &offer_bytes,
        &offer.identity_key.0[..],
        &machine_tag,
    )
    .unwrap();
    assert_eq!(opened, offer);
    let state = approver_roster.view();
    assert_eq!(
        join_link::which_operation(&state, &opened),
        JoinOperation::Add
    );
    let record = opened.record(
        fx.admin.record().account_id,
        Some([100, 80, 0, 9]),
        None,
        vec![],
    );
    let proposal =
        join_link::propose_join(&state, Operation::AddMachine(record), &fx.admin).unwrap();
    let (checkpoint, pin) = approver_roster.checkpoint();
    let origin_digest = join_link::origin_digest(ORIGIN);
    let approver_tag = join_link::tag_approver(
        &parsed.secret,
        &opened.digest(),
        &pin,
        &fx.pin.digest,
        &proposal.id(),
        &origin_digest,
    );
    let wire = proposal.to_bytes();

    // A proposal is never a change.
    assert!(Delta::from_bytes(&wire).is_err());
    assert!(approver_roster.offer(&wire).is_err());

    // Host: recompute proposal_id, check the tag, admit the checkpoint at
    // the pin, check the proposal, and only then prove possession.
    let received = Proposal::from_bytes(&wire).unwrap();
    join_link::check_tag_approver(
        &s,
        &offer.digest(),
        &pin,
        &fx.pin.digest,
        &received.id(),
        &origin_digest,
        &approver_tag,
    )
    .unwrap();
    let host_roster = Verifier::from_checkpoint(&checkpoint, &pin).unwrap();
    join_link::check_proposal_for_offer(&host_roster.view(), &received, &offer).unwrap();
    let proof = prove_possession(&fx.deployment, received.operation(), &host_secret).unwrap();

    // Server and keeper: attach the proof and order the change.
    let change = order(received.attach_possession(proof), &fx.keeper);
    assert_eq!(approver_roster.offer(&change).unwrap(), Offer::Applied);
    let mut host_roster = host_roster;
    assert_eq!(host_roster.offer(&change).unwrap(), Offer::Applied);
    assert!(offer.is_live_in(&host_roster.view()));
    assert!(offer.is_live_in(&approver_roster.view()));
}

/// A host whose keys changed gets `ReplaceMachineKey`, which keeps its
/// owner, tags and mesh address, and the host accepts the proposal.
#[test]
fn a_reinstalled_host_gets_new_keys() {
    let fx = Fixture::new();
    let (mut verifier, live, _) = with_live_host(&fx);
    let (fresh, fresh_secret) = machine(vec![]);
    let offer = HostOffer::new(
        live.installation_id,
        fresh.identity_key,
        fresh.wireguard_key,
        live.mode,
        live.execution_uid,
        "build-01".to_owned(),
    )
    .unwrap();
    let state = verifier.view();
    assert_eq!(
        join_link::which_operation(&state, &offer),
        JoinOperation::Replace
    );
    let proposal = join_link::propose_join(
        &state,
        Operation::ReplaceMachineKey(offer.replacement()),
        &fx.admin,
    )
    .unwrap();
    join_link::check_proposal_for_offer(&state, &proposal, &offer).unwrap();
    let proof = prove_possession(&fx.deployment, proposal.operation(), &fresh_secret).unwrap();
    let change = order(proposal.attach_possession(proof), &fx.keeper);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    let view = verifier.view();
    let after = view.machine(&live.installation_id).unwrap();
    assert!(offer.matches_record(after));
    assert_eq!(after.tags, live.tags);
    assert_eq!(after.mesh_v4, live.mesh_v4);
    assert_eq!(after.owner, live.owner);
}

/// A host whose record is already live and equal gets the anchor only, and
/// the host's anchor checks pass from the admitted checkpoint.
#[test]
fn an_equal_live_record_gets_the_anchor_only() {
    let fx = Fixture::new();
    let (verifier, live, _) = with_live_host(&fx);
    let offer = offer_for(&live);
    assert_eq!(
        join_link::which_operation(&verifier.view(), &offer),
        JoinOperation::AnchorOnly
    );
    let s = JoinSecret::random().unwrap();
    let (checkpoint, pin) = verifier.checkpoint();
    let origin_digest = join_link::origin_digest(ORIGIN);
    let tag = join_link::tag_anchor(&s, &offer.digest(), &pin, &fx.pin.digest, &origin_digest);
    join_link::check_tag_anchor(
        &s,
        &offer.digest(),
        &pin,
        &fx.pin.digest,
        &origin_digest,
        &tag,
    )
    .unwrap();
    // An anchor tag never checks as an approver tag, whatever proposal ID.
    assert!(
        join_link::check_tag_approver(
            &s,
            &offer.digest(),
            &pin,
            &fx.pin.digest,
            &pin.head,
            &origin_digest,
            &tag
        )
        .is_err()
    );
    let host_roster = Verifier::from_checkpoint(&checkpoint, &pin).unwrap();
    assert!(offer.is_live_in(&host_roster.view()));
}

/// Every refusal of "Which operation".
#[test]
fn refusals_say_why() {
    let fx = Fixture::new();
    let (mut verifier, live, _) = with_live_host(&fx);
    let state = verifier.view();

    // Same installation, changed mode or uid: remove first.
    let mut changed = offer_for(&live);
    changed.mode = InstallMode::User;
    changed.execution_uid = Some(1000);
    assert_eq!(
        join_link::which_operation(&state, &changed),
        JoinOperation::Refuse(JoinRefusal::RemoveFirst)
    );
    // Same identity key, new WireGuard key: not fresh, remove first.
    let mut wg_only = offer_for(&live);
    wg_only.wireguard_key = Some([9; 32]);
    assert_eq!(
        join_link::which_operation(&state, &wg_only),
        JoinOperation::Refuse(JoinRefusal::RemoveFirst)
    );
    // New identity key but the host's own WireGuard key: not fresh.
    let (fresh, _) = machine(vec![]);
    let mut own_wg = offer_for(&live);
    own_wg.identity_key = fresh.identity_key.clone();
    assert_eq!(
        join_link::which_operation(&state, &own_wg),
        JoinOperation::Refuse(JoinRefusal::RemoveFirst)
    );
    // A new installation reusing a live identity or WireGuard key.
    let mut reuse_identity = offer_for(&live);
    reuse_identity.installation_id = InstallationId::random().unwrap();
    reuse_identity.wireguard_key = None;
    assert_eq!(
        join_link::which_operation(&state, &reuse_identity),
        JoinOperation::Refuse(JoinRefusal::KeysInUse)
    );
    let mut reuse_wg = offer_for(&fresh);
    reuse_wg.wireguard_key = live.wireguard_key;
    assert_eq!(
        join_link::which_operation(&state, &reuse_wg),
        JoinOperation::Refuse(JoinRefusal::KeysInUse)
    );

    // A removed installation never returns, whatever its keys.
    let removal = propose(
        &state,
        Operation::RemoveMachine(live.installation_id),
        &fx.admin,
        None,
    )
    .unwrap();
    assert_eq!(
        verifier.offer(&order(removal, &fx.keeper)).unwrap(),
        Offer::Applied
    );
    let mut retired = offer_for(&fresh);
    retired.installation_id = live.installation_id;
    assert_eq!(
        join_link::which_operation(&verifier.view(), &retired),
        JoinOperation::Refuse(JoinRefusal::Retired)
    );
    // Its old keys stay retired under a new installation ID too.
    let mut old_keys = offer_for(&live);
    old_keys.installation_id = InstallationId::random().unwrap();
    assert_eq!(
        join_link::which_operation(&verifier.view(), &old_keys),
        JoinOperation::Refuse(JoinRefusal::KeysInUse)
    );
}

/// The host refuses a proposal that does not carry its own offer, one on a
/// head other than the pin, and one whose approver signature is bad.
#[test]
fn the_host_refuses_other_proposals() {
    let fx = Fixture::new();
    let verifier = fx.verifier();
    let state = verifier.view();
    let (offer, _) = host(InstallMode::System, None);

    // Another host's record.
    let (other, _) = host(InstallMode::System, None);
    let wrong = join_link::propose_join(
        &state,
        Operation::AddMachine(other.record(AccountId([1; 16]), None, None, vec![])),
        &fx.admin,
    )
    .unwrap();
    assert!(matches!(
        join_link::check_proposal_for_offer(&state, &wrong, &offer),
        Err(RosterError::Refused(_))
    ));
    // Our installation and key, but another WireGuard key.
    let mut swapped = offer.record(AccountId([1; 16]), None, None, vec![]);
    swapped.wireguard_key = Some([5; 32]);
    let swapped =
        join_link::propose_join(&state, Operation::AddMachine(swapped), &fx.admin).unwrap();
    assert!(join_link::check_proposal_for_offer(&state, &swapped, &offer).is_err());

    // The right record on a head the host did not admit.
    let ours = join_link::propose_join(
        &state,
        Operation::AddMachine(offer.record(AccountId([1; 16]), None, None, vec![])),
        &fx.admin,
    )
    .unwrap();
    join_link::check_proposal_for_offer(&state, &ours, &offer).unwrap();
    let (moved, _, _) = with_live_host(&fx);
    assert!(matches!(
        join_link::check_proposal(&moved.view(), &ours),
        Err(RosterError::WrongGeneration { .. } | RosterError::WrongParent)
    ));

    // A tampered approver signature.
    let mut delta = ours.delta().clone();
    delta.approver_sig = Some(junk_signature());
    let tampered = Proposal::from_bytes(&delta.to_bytes()).unwrap();
    assert!(matches!(
        join_link::check_proposal(&state, &tampered),
        Err(RosterError::Signature(_))
    ));

    // A ReplaceMachineKey for a host that is not live at the pin.
    let replace = Delta {
        op: Operation::ReplaceMachineKey(offer.replacement()),
        ..ours.delta().clone()
    };
    let replace = Proposal::from_bytes(&replace.to_bytes()).unwrap();
    assert!(join_link::check_proposal_for_offer(&state, &replace, &offer).is_err());
}

/// A person's own key may propose a join for a host they own, without tags
/// or mesh addresses, and the proposal checks like an admin's.
#[test]
fn a_person_proposes_for_their_own_host() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let person = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    let add_person = Operation::AddPerson(person.record());
    let statement = possession_statement(&fx.deployment, &add_person).unwrap();
    let proof = PersonSigner::sign(&person, contexts::PERSON_POSSESSION, &statement.0).unwrap();
    let change = order(
        propose(&verifier.view(), add_person, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    let state = verifier.view();
    let (offer, _) = host(InstallMode::System, None);
    let account = person.record().account_id;
    let proposal = join_link::propose_join_as_person(
        &state,
        Operation::AddMachine(offer.record(account, None, None, vec![])),
        &person,
    )
    .unwrap();
    join_link::check_proposal_for_offer(&state, &proposal, &offer).unwrap();
    assert!(matches!(
        proposal.delta().approver,
        Some(Approver::Person(_))
    ));
    // Tags are an admin's choice; a person's proposal with tags is refused
    // before the person is asked to sign.
    assert!(
        join_link::propose_join_as_person(
            &state,
            Operation::AddMachine(offer.record(account, None, None, vec![TagId([1; 16])])),
            &person,
        )
        .is_err()
    );
}

/// The builders refuse any operation but `AddMachine` and
/// `ReplaceMachineKey`.
#[test]
fn builders_refuse_other_operations() {
    let fx = Fixture::new();
    let (verifier, live, _) = with_live_host(&fx);
    assert!(
        join_link::propose_join(
            &verifier.view(),
            Operation::RemoveMachine(live.installation_id),
            &fx.admin
        )
        .is_err()
    );
}

/// One example of every operation the proposal parser must refuse.
fn other_operations() -> Vec<Operation> {
    let (record, _) = machine(vec![]);
    let admin = infraternal_roster::LocalAdminKey::generate(AccountId([2; 16])).unwrap();
    let person = LocalPersonKey::generate(AccountId([3; 16])).unwrap();
    let delegation = RoleKey::generate().unwrap().delegation(Role::Keeper, 2);
    let policy = SetupPolicy {
        policy_id: PolicyId([4; 16]),
        issuer: admin.record().admin_id,
        not_before: 1,
        not_after: 2,
        inactivity_seconds: None,
        initial_deadline: 2,
        max_uses: 1,
        allowed_kinds: 1,
        allowed_modes: 1,
        tags: vec![],
        settings_digest: [0; 32],
        offline_seconds: None,
        secret_commitment: [0; 64],
    };
    vec![
        Operation::RemoveMachine(record.installation_id),
        Operation::AddAdmin(admin.record()),
        Operation::RemoveAdmin(admin.record().admin_id),
        Operation::RemoveAccount(AccountId([2; 16])),
        Operation::SetDelegation(delegation),
        Operation::WithdrawDelegation(DelegationId([5; 16])),
        Operation::IssueSetupPolicy(policy),
        Operation::RevokeSetupPolicy(PolicyId([4; 16])),
        Operation::ClaimSetupUse(SetupClaimOp {
            policy_id: PolicyId([4; 16]),
            request_id: RequestId([6; 16]),
            use_number: 1,
            accepted_at: 1,
            record: record.clone(),
        }),
        Operation::RemoveOfflineSetupMachine(OfflineSetupRemoval {
            policy_id: PolicyId([4; 16]),
            installation_id: record.installation_id,
            offline_since: 1,
            removed_at: 2,
        }),
        Operation::AddPerson(person.record()),
        Operation::RemovePerson(AccountId([3; 16])),
    ]
}

/// The proposal parser takes only `AddMachine` and `ReplaceMachineKey`,
/// with an approver, no possession proof and no keeper signature. Every
/// other operation is refused, each in the signer-field shape a valid
/// change of that kind would have, minus the proofs.
#[test]
fn the_proposal_parser_refuses_everything_else() {
    let fx = Fixture::new();
    let state = fx.verifier().view();
    let (offer, secret) = host(InstallMode::System, None);
    let add = join_link::propose_join(
        &state,
        Operation::AddMachine(offer.record(AccountId([1; 16]), None, None, vec![])),
        &fx.admin,
    )
    .unwrap();
    let base = add.delta().clone();
    Proposal::from_bytes(&base.to_bytes()).unwrap();
    let replace = Delta {
        op: Operation::ReplaceMachineKey(offer.replacement()),
        ..base.clone()
    };
    Proposal::from_bytes(&replace.to_bytes()).unwrap();

    let others = other_operations();
    assert_eq!(others.len(), 12, "every other operation tag, 2 to 13");
    for op in others {
        let needs_approver = op.needs_approver();
        let delta = Delta {
            op: op.clone(),
            approver: needs_approver.then_some(base.approver.unwrap()),
            approver_sig: needs_approver.then(junk_signature),
            ..base.clone()
        };
        assert!(Proposal::from_bytes(&delta.to_bytes()).is_err(), "{op:?}");
        // With a proof, as a change would carry one, it is refused too.
        let with_proof = Delta {
            subject_sig: Some(junk_signature()),
            ..delta
        };
        assert!(
            Proposal::from_bytes(&with_proof.to_bytes()).is_err(),
            "{op:?}"
        );
    }

    // A proof, a keeper signature or a missing approver are refused.
    let proof = prove_possession(&fx.deployment, &base.op, &secret).unwrap();
    let proven = Delta {
        subject_sig: Some(proof),
        ..base.clone()
    };
    assert!(Proposal::from_bytes(&proven.to_bytes()).is_err());
    // ... and that change, proven but not ordered, still is not one a peer
    // applies; once ordered it is.
    let ordered = order(proven, &fx.keeper);
    assert!(Proposal::from_bytes(&ordered).is_err());
    assert_eq!(fx.verifier().offer(&ordered).unwrap(), Offer::Applied);
    let keeper_only = Delta {
        keeper_sig: Some(junk_signature()),
        ..base.clone()
    };
    assert!(Proposal::from_bytes(&keeper_only.to_bytes()).is_err());
    let unsigned = Delta {
        approver_sig: None,
        ..base.clone()
    };
    assert!(Proposal::from_bytes(&unsigned.to_bytes()).is_err());
    let no_approver = Delta {
        approver: None,
        approver_sig: None,
        ..base.clone()
    };
    assert!(Proposal::from_bytes(&no_approver.to_bytes()).is_err());
    let genesis_header = Delta {
        header: Header {
            object_type: ObjectType::Genesis,
            ..base.header
        },
        ..base
    };
    assert!(Proposal::from_bytes(&genesis_header.to_bytes()).is_err());
}

/// Contract §12: a `tag_anchor` that arrives with proposal bytes is refused, and so is a
/// `tag_approver` that arrives without them. The matching pairs pass.
#[test]
fn answers_pair_each_tag_with_its_shape() {
    let fx = Fixture::new();
    let verifier = fx.verifier();
    let state = verifier.view();
    let (offer, _) = host(InstallMode::System, None);
    let proposal = join_link::propose_join(
        &state,
        Operation::AddMachine(offer.record(AccountId([1; 16]), None, None, vec![])),
        &fx.admin,
    )
    .unwrap();
    let bytes = proposal.to_bytes();
    let s = JoinSecret::random().unwrap();
    let (_, pin) = verifier.checkpoint();
    let genesis = fx.pin.digest;
    let origin = join_link::origin_digest(ORIGIN);
    let digest = offer.digest();
    let approver = join_link::tag_approver(&s, &digest, &pin, &genesis, &proposal.id(), &origin);
    let anchor = join_link::tag_anchor(&s, &digest, &pin, &genesis, &origin);
    let check = |proposal: Option<&[u8]>, tag: &[u8]| {
        join_link::check_answer(&s, &digest, &pin, &genesis, &origin, proposal, tag)
    };
    assert_eq!(check(Some(&bytes), &approver).unwrap(), Some(proposal));
    assert_eq!(check(None, &anchor).unwrap(), None);
    assert!(matches!(
        check(Some(&bytes), &anchor),
        Err(join_link::AnswerError::Tag(_))
    ));
    assert!(matches!(
        check(None, &approver),
        Err(join_link::AnswerError::Tag(_))
    ));
    let mut tampered = bytes.clone();
    tampered[50] ^= 1;
    assert!(check(Some(&tampered), &approver).is_err());
}
