//! The two U5 roster operations (#801, contract `contracts/u5-roles.md` §3):
//! setting a host's tags (15) and a host rotating its own keys (16).
//!
//! - **`SetHostTags`.** An admin sets any tags. The host's owner, through
//!   their person key, sets plain tags only: the role tags must come out
//!   exactly as they were (owner Q2, 2026-12-10). A set that gives the host
//!   a role tag it did not hold names the capability report the approver
//!   saw.
//! - **`RotateHostKey`.** Only the host approves it ([`Approver::Host`], role
//!   byte 3), signing with the identity key its record holds in the parent
//!   state; the new key proves itself. A device record named as the host
//!   is refused: a device's key approves nothing (JD4 review P2-3). The old
//!   keys retire for good and the rest of the record stays. The keeper adds a clock window and a
//!   one-a-day limit that survives a restart.
//!
//! Each refusal here is a rule a peer enforces on its own: the forged
//! changes are ordered by the real keeper key, so only the rule stops them.

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, machine, order, plain_change};
use infraternal_roster::object::{
    Approver, Delta, HEADER_BYTES, Header, ObjectType, RawSignature, contexts, possession_statement,
};
use infraternal_roster::roles::{HOST_APPROVER, ROTATE_HOST_KEY_OP, SET_HOST_TAGS_OP};
use infraternal_roster::{
    AccountId, AdminSigner, HostKeyRotation, HostRole, LocalPersonKey, MachineKeyReplacement,
    MachineKind, MachineRecord, Offer, Operation, PersonSigner, RosterError, RosterState,
    SetHostTags, TagId, Verifier, propose, propose_as_person, propose_host_tags,
    propose_host_tags_as_person, propose_rotation, prove_possession,
};

/// A plain tag: grants nothing.
const PLAIN_A: TagId = TagId([0x11; 16]);
/// Another plain tag.
const PLAIN_B: TagId = TagId([0xee; 16]);

/// `tags` in the strictly ascending order the wire wants.
fn sorted(mut tags: Vec<TagId>) -> Vec<TagId> {
    tags.sort_unstable();
    tags
}

/// A fixture with one person key and one host that person owns, holding a
/// plain tag and the `relay` role.
struct World {
    /// Genesis, admin and keeper.
    fx: Fixture,
    /// The verifier at the head.
    verifier: Verifier,
    /// The host's owner.
    person: LocalPersonKey,
    /// The host as added.
    host: MachineRecord,
    /// The host's identity secret.
    secret: infraternal_sig::SecretKey,
    /// The host-signed capability report that allowed its `relay` role, so
    /// a keeper replaying the chain sees the same evidence.
    #[cfg_attr(
        not(feature = "keeper"),
        expect(dead_code, reason = "only the keeper-gated tests read the report")
    )]
    role_report: Vec<u8>,
}

impl World {
    /// Build it the way a real deployment does: the admin adds the person
    /// key, the person adds their own host (no tags, no mesh addresses), and
    /// the admin then gives it a plain tag and the `relay` role (D524), with
    /// the host's signed capability report. An admin never adds a person's
    /// device (D520) nor gives a person key to an account that already owns
    /// one (#976).
    fn new() -> Self {
        use infraternal_roster::host_statement::{Body, Capability, Statement, signed_digest};

        let fx = Fixture::new();
        let mut verifier = fx.verifier();
        let person = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
        let op = Operation::AddPerson(person.record());
        let statement = possession_statement(&fx.deployment, &op).unwrap();
        let proof = PersonSigner::sign(&person, contexts::PERSON_POSSESSION, &statement.0).unwrap();
        let change = order(
            propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap(),
            &fx.keeper,
        );
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

        let (mut host, secret) = machine(vec![]);
        host.owner = person.account_id();
        host.mesh_v4 = None;
        host.mesh_v6 = None;
        let op = Operation::AddMachine(host.clone());
        let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
        let change = order(
            propose_as_person(&verifier.view(), op, &person, Some(proof)).unwrap(),
            &fx.keeper,
        );
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

        let role_report = Statement {
            deployment: verifier.view().deployment(),
            host: host.installation_id,
            roster_generation: verifier.view().head(),
            issued_at: 1,
            body: Body::Capability(vec![Capability {
                role: HostRole::Relay.tag(),
                refusal: None,
            }]),
        }
        .sign(&secret)
        .unwrap();
        let set = SetHostTags {
            installation_id: host.installation_id,
            tags: sorted(vec![PLAIN_A, HostRole::Relay.tag()]),
            capability_report: Some(signed_digest(&role_report)),
        };
        let change = order(
            propose_host_tags(&verifier.view(), set, &fx.admin).unwrap(),
            &fx.keeper,
        );
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
        let host = verifier
            .view()
            .machine(&host.installation_id)
            .unwrap()
            .clone();
        Self {
            fx,
            verifier,
            person,
            host,
            secret,
            role_report,
        }
    }

    /// The current state.
    fn state(&self) -> std::sync::Arc<RosterState> {
        self.verifier.view()
    }

    /// Offer one ordered change.
    fn offer(&mut self, change: &[u8]) -> Result<Offer, RosterError> {
        self.verifier.offer(change)
    }

    /// A tag set for the host.
    fn tags(&self, tags: Vec<TagId>, report: Option<[u8; 32]>) -> SetHostTags {
        SetHostTags {
            installation_id: self.host.installation_id,
            tags: sorted(tags),
            capability_report: report,
        }
    }

    /// A rotation of the host to fresh keys at `accepted_at`, and the new
    /// secret.
    fn rotation(&self, accepted_at: u64) -> (HostKeyRotation, infraternal_sig::SecretKey) {
        rotation_for(&self.host, accepted_at)
    }
}

/// A rotation of `host` to fresh keys at `accepted_at`, and the new secret.
fn rotation_for(
    host: &MachineRecord,
    accepted_at: u64,
) -> (HostKeyRotation, infraternal_sig::SecretKey) {
    let (fresh, secret) = machine(vec![]);
    (
        HostKeyRotation {
            installation_id: host.installation_id,
            identity_key: fresh.identity_key,
            wireguard_key: fresh.wireguard_key,
            accepted_at,
        },
        secret,
    )
}

/// An ordered change with any approver, signed by `sign` and none of the
/// builder's checks: what a misbehaving signer and keeper could publish.
fn forged(
    fx: &Fixture,
    state: &RosterState,
    op: Operation,
    approver: Approver,
    subject_sig: Option<RawSignature>,
    sign: impl FnOnce(&str, &[u8]) -> RawSignature,
) -> Vec<u8> {
    let mut delta = Delta {
        header: Header {
            deployment: state.deployment(),
            generation: state.generation() + 1,
            parent: state.head(),
            object_type: ObjectType::Delta,
        },
        op,
        approver: Some(approver),
        keeper_id: state.keeper().delegation_id,
        subject_sig,
        approver_sig: None,
        keeper_sig: None,
    };
    let digest = delta.digest();
    delta.approver_sig = Some(sign(approver.context(), &digest.0));
    order(delta, &fx.keeper)
}

/// A signer closure over a raw composite secret.
fn by_secret(secret: &infraternal_sig::SecretKey) -> impl FnOnce(&str, &[u8]) -> RawSignature {
    move |context, message| RawSignature::from_sig(&secret.sign(context, message).unwrap())
}

/// The ordered, host-signed rotation for `rotation`.
fn rotate(
    w: &World,
    rotation: &HostKeyRotation,
    current: &infraternal_sig::SecretKey,
    new: &infraternal_sig::SecretKey,
) -> Vec<u8> {
    order(
        propose_rotation(&w.state(), rotation.clone(), current, new).unwrap(),
        &w.fx.keeper,
    )
}

// ---------------------------------------------------------------------------
// Wire form

/// Operation 15 and 16 encode with their frozen wire tags, a host approver
/// with role byte 3, and both round-trip through a change.
#[test]
fn the_new_operations_use_their_frozen_wire_tags() {
    let w = World::new();
    let set = w.tags(vec![PLAIN_A, HostRole::Relay.tag()], None);
    let bytes = order(
        propose_host_tags(&w.state(), set.clone(), &w.fx.admin).unwrap(),
        &w.fx.keeper,
    );
    assert_eq!(bytes[HEADER_BYTES], SET_HOST_TAGS_OP);
    assert_eq!(
        Delta::from_bytes(&bytes).unwrap().op,
        Operation::SetHostTags(set)
    );

    let (rotation, new) = w.rotation(1_000);
    let bytes = rotate(&w, &rotation, &w.secret, &new);
    assert_eq!(bytes[HEADER_BYTES], ROTATE_HOST_KEY_OP);
    let delta = Delta::from_bytes(&bytes).unwrap();
    assert_eq!(delta.op, Operation::RotateHostKey(rotation.clone()));
    assert_eq!(
        delta.approver,
        Some(Approver::Host(rotation.installation_id))
    );
    // The approver sits after the operation: presence byte, role byte, ID.
    let mut op = infraternal_roster::codec::Writer::with_capacity(4096);
    delta.op.write(&mut op);
    let at = HEADER_BYTES + op.as_slice().len();
    assert_eq!(&bytes[at..at + 2], &[1, HOST_APPROVER]);
    assert_eq!(&bytes[at + 2..at + 18], &rotation.installation_id.0);
}

// ---------------------------------------------------------------------------
// SetHostTags (15)

/// An admin sets any tags, role tags included when it names a report; only
/// the tags change, and that holds through a checkpoint.
#[test]
fn an_admin_sets_any_tags_and_nothing_else_changes() {
    let mut w = World::new();
    let set = w.tags(
        vec![PLAIN_B, HostRole::Secrets.tag(), HostRole::Backup.tag()],
        Some([7; 32]),
    );
    let change = order(
        propose_host_tags(&w.state(), set.clone(), &w.fx.admin).unwrap(),
        &w.fx.keeper,
    );
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
    let (bytes, pin) = w.verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    for view in [w.state(), reloaded.view()] {
        let now = view.machine(&w.host.installation_id).unwrap();
        assert_eq!(now.tags, set.tags);
        assert_eq!(
            MachineRecord {
                tags: w.host.tags.clone(),
                ..now.clone()
            },
            w.host
        );
    }
}

/// The owner sets plain tags on their own host while its role tags stay,
/// and the change counts against their allowance like any other.
#[test]
fn a_person_sets_plain_tags_on_their_own_host() {
    let mut w = World::new();
    let before = w.state().person_changes(&w.person.account_id()).unwrap();
    let set = w.tags(vec![PLAIN_B, HostRole::Relay.tag()], None);
    let change = order(
        propose_host_tags_as_person(&w.state(), set.clone(), &w.person).unwrap(),
        &w.fx.keeper,
    );
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
    let state = w.state();
    assert_eq!(
        state.machine(&w.host.installation_id).unwrap().tags,
        set.tags
    );
    assert_eq!(
        state.person_changes(&w.person.account_id()).unwrap(),
        before + 1
    );
}

/// A person can neither add, remove nor swap a role tag, with or without
/// a report: the builder refuses to ask them, and a forged change signed
/// with their key is refused by every peer.
#[test]
fn a_person_cannot_add_or_remove_a_role_tag() {
    let mut w = World::new();
    let attempts = [
        // Add `secrets` next to `relay`.
        w.tags(
            vec![PLAIN_A, HostRole::Relay.tag(), HostRole::Secrets.tag()],
            Some([7; 32]),
        ),
        // Drop `relay`.
        w.tags(vec![PLAIN_A], None),
        // Swap `relay` for `secrets`.
        w.tags(vec![PLAIN_A, HostRole::Secrets.tag()], Some([7; 32])),
    ];
    for set in attempts {
        assert!(matches!(
            propose_host_tags_as_person(&w.state(), set.clone(), &w.person),
            Err(RosterError::Refused("only an admin assigns role tags"))
        ));
        let person = &w.person;
        let change = forged(
            &w.fx,
            &w.state(),
            Operation::SetHostTags(set),
            Approver::Person(person.account_id()),
            None,
            |context, message| PersonSigner::sign(person, context, message).unwrap(),
        );
        assert!(matches!(
            w.offer(&change),
            Err(RosterError::Refused("only an admin assigns role tags"))
        ));
    }
    assert_eq!(
        w.state().machine(&w.host.installation_id).unwrap().tags,
        w.host.tags
    );
}

/// A person's key does not tag a host another account owns.
#[test]
fn a_person_cannot_tag_another_accounts_host() {
    let mut w = World::new();
    let (other, other_secret) = machine(vec![]);
    let change = add_machine_change(&w.fx, &w.state(), &other, &other_secret);
    w.offer(&change).unwrap();
    let set = SetHostTags {
        installation_id: other.installation_id,
        tags: vec![PLAIN_A],
        capability_report: None,
    };
    assert!(matches!(
        propose_host_tags_as_person(&w.state(), set, &w.person),
        Err(RosterError::Refused(_))
    ));
}

/// A set that gives the host a role it did not hold needs the capability
/// report; keeping or dropping a role does not.
#[test]
fn a_new_role_tag_needs_a_capability_report() {
    let mut w = World::new();
    let adds = w.tags(vec![HostRole::Relay.tag(), HostRole::Secrets.tag()], None);
    assert!(matches!(
        propose_host_tags(&w.state(), adds.clone(), &w.fx.admin),
        Err(RosterError::Refused(
            "a new role tag needs the host's capability report"
        ))
    ));
    let admin = &w.fx.admin;
    let change = forged(
        &w.fx,
        &w.state(),
        Operation::SetHostTags(adds.clone()),
        Approver::Admin(admin.admin_id()),
        None,
        |context, message| AdminSigner::sign(admin, context, message).unwrap(),
    );
    assert!(matches!(w.offer(&change), Err(RosterError::Refused(_))));

    // Keeping `relay` and changing plain tags needs no report.
    let keeps = w.tags(vec![PLAIN_B, HostRole::Relay.tag()], None);
    let change = order(
        propose_host_tags(&w.state(), keeps, &w.fx.admin).unwrap(),
        &w.fx.keeper,
    );
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
    // Dropping every role needs none either.
    let drops = w.tags(vec![], None);
    let change = order(
        propose_host_tags(&w.state(), drops, &w.fx.admin).unwrap(),
        &w.fx.keeper,
    );
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
    // With the report the role is assigned.
    let with_report = w.tags(vec![HostRole::Secrets.tag()], Some([9; 32]));
    let change = order(
        propose_host_tags(&w.state(), with_report, &w.fx.admin).unwrap(),
        &w.fx.keeper,
    );
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
}

/// The same limits as on a record: at most 64 tags, strictly ascending;
/// and only a live host gets tags.
#[test]
fn tags_keep_the_record_limits_and_need_a_live_host() {
    let mut w = World::new();
    let too_many: Vec<TagId> = (0..=64u8).map(|n| TagId([n; 16])).collect();
    let set = SetHostTags {
        installation_id: w.host.installation_id,
        tags: too_many,
        capability_report: None,
    };
    assert!(matches!(
        propose_host_tags(&w.state(), set, &w.fx.admin),
        Err(RosterError::OverLimit(_))
    ));
    let unsorted = SetHostTags {
        installation_id: w.host.installation_id,
        tags: vec![PLAIN_B, PLAIN_A],
        capability_report: None,
    };
    assert!(propose_host_tags(&w.state(), unsorted, &w.fx.admin).is_err());

    let change = plain_change(
        &w.fx,
        &w.state(),
        Operation::RemoveMachine(w.host.installation_id),
    );
    w.offer(&change).unwrap();
    let set = w.tags(vec![PLAIN_A], None);
    assert!(matches!(
        propose_host_tags(&w.state(), set, &w.fx.admin),
        Err(RosterError::Refused("host is not in the roster"))
    ));
}

// ---------------------------------------------------------------------------
// RotateHostKey (16)

/// A host rotates its own keys: the new identity key authorizes, the old
/// one and the old `WireGuard` key are gone, and owner, kind, mode, mesh
/// addresses and tags stay. The person's allowance is untouched.
#[test]
fn a_host_rotates_its_own_keys_and_keeps_everything_else() {
    let mut w = World::new();
    let changes = w.state().person_changes(&w.person.account_id());
    let (rotation, new) = w.rotation(1_000);
    let change = rotate(&w, &rotation, &w.secret, &new);
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);

    let (bytes, pin) = w.verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    let id = w.host.installation_id;
    for view in [w.state(), reloaded.view()] {
        let now = view.machine(&id).unwrap();
        assert_eq!(now.identity_key, rotation.identity_key);
        assert_eq!(now.wireguard_key, rotation.wireguard_key);
        assert_eq!(
            MachineRecord {
                identity_key: w.host.identity_key.clone(),
                wireguard_key: w.host.wireguard_key,
                ..now.clone()
            },
            w.host
        );
        assert!(view.authorizes(&id, &rotation.identity_key));
        assert!(!view.authorizes(&id, &w.host.identity_key));
        assert!(
            view.machine_by_wireguard(&w.host.wireguard_key.unwrap())
                .is_none()
        );
        assert_eq!(view.person_changes(&w.person.account_id()), changes);
    }
}

/// A rotation signed by the new key alone is refused: the approval must
/// come from the key the roster holds now.
#[test]
fn a_rotation_signed_by_the_new_key_only_is_refused() {
    let mut w = World::new();
    let (rotation, new) = w.rotation(1_000);
    assert!(matches!(
        propose_rotation(&w.state(), rotation.clone(), &new, &new),
        Err(RosterError::Signature("host"))
    ));
    let op = Operation::RotateHostKey(rotation.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &new).unwrap();
    let change = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Host(rotation.installation_id),
        Some(proof),
        by_secret(&new),
    );
    assert!(matches!(
        w.offer(&change),
        Err(RosterError::Signature("host"))
    ));
    // And the old key without the new key's proof is refused too.
    let op = Operation::RotateHostKey(rotation.clone());
    let wrong_proof = prove_possession(&w.fx.deployment, &op, &w.secret).unwrap();
    let change = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Host(rotation.installation_id),
        Some(wrong_proof),
        by_secret(&w.secret),
    );
    assert!(matches!(
        w.offer(&change),
        Err(RosterError::Signature("possession"))
    ));
}

/// One host cannot rotate another: not as itself, and not by naming the
/// other host as approver while signing with its own key.
#[test]
fn a_rotation_by_another_host_is_refused() {
    let mut w = World::new();
    let (other, other_secret) = machine(vec![]);
    let change = add_machine_change(&w.fx, &w.state(), &other, &other_secret);
    w.offer(&change).unwrap();
    let (rotation, new) = w.rotation(1_000);
    let op = Operation::RotateHostKey(rotation.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &new).unwrap();

    let as_itself = forged(
        &w.fx,
        &w.state(),
        op.clone(),
        Approver::Host(other.installation_id),
        Some(proof.clone()),
        by_secret(&other_secret),
    );
    assert!(matches!(
        w.offer(&as_itself),
        Err(RosterError::Refused(
            "a host's key approves only its own key rotation"
        ))
    ));
    let as_victim = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Host(rotation.installation_id),
        Some(proof),
        by_secret(&other_secret),
    );
    assert!(matches!(
        w.offer(&as_victim),
        Err(RosterError::Signature("host"))
    ));
}

/// No admin and no person approves a rotation, and a host approves
/// nothing but its own rotation: not a recovery (14), not tags (15).
#[test]
fn only_the_host_approves_a_rotation_and_nothing_else() {
    let mut w = World::new();
    let (rotation, new) = w.rotation(1_000);
    let op = Operation::RotateHostKey(rotation.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &new).unwrap();
    assert!(!op.person_may_sign());
    assert!(matches!(
        propose(&w.state(), op.clone(), &w.fx.admin, Some(proof.clone())),
        Err(RosterError::Refused(
            "only the host itself approves its key rotation"
        ))
    ));
    assert!(matches!(
        propose_as_person(&w.state(), op.clone(), &w.person, Some(proof.clone())),
        Err(RosterError::Refused(_))
    ));
    let admin = &w.fx.admin;
    let by_admin = forged(
        &w.fx,
        &w.state(),
        op.clone(),
        Approver::Admin(admin.admin_id()),
        Some(proof.clone()),
        |context, message| AdminSigner::sign(admin, context, message).unwrap(),
    );
    assert!(matches!(w.offer(&by_admin), Err(RosterError::Refused(_))));
    let person = &w.person;
    let by_person = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Person(person.account_id()),
        Some(proof),
        |context, message| PersonSigner::sign(person, context, message).unwrap(),
    );
    assert!(matches!(w.offer(&by_person), Err(RosterError::Refused(_))));

    let host = Approver::Host(w.host.installation_id);
    let recovery = Operation::ReplaceMachineKey(MachineKeyReplacement {
        installation_id: rotation.installation_id,
        identity_key: rotation.identity_key.clone(),
        wireguard_key: rotation.wireguard_key,
    });
    let recovery_proof = prove_possession(&w.fx.deployment, &recovery, &new).unwrap();
    let change = forged(
        &w.fx,
        &w.state(),
        recovery,
        host,
        Some(recovery_proof),
        by_secret(&w.secret),
    );
    assert!(matches!(w.offer(&change), Err(RosterError::Refused(_))));
    let tags = Operation::SetHostTags(w.tags(vec![PLAIN_B, HostRole::Relay.tag()], None));
    let change = forged(&w.fx, &w.state(), tags, host, None, by_secret(&w.secret));
    assert!(matches!(w.offer(&change), Err(RosterError::Refused(_))));
}

/// A host signature made under the admin context does not count as a host
/// approval.
#[test]
fn a_host_approval_needs_the_host_context() {
    let mut w = World::new();
    let (rotation, new) = w.rotation(1_000);
    let op = Operation::RotateHostKey(rotation.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &new).unwrap();
    let secret = &w.secret;
    let change = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Host(rotation.installation_id),
        Some(proof),
        |_, message| RawSignature::from_sig(&secret.sign(contexts::CHANGE, message).unwrap()),
    );
    assert!(matches!(
        w.offer(&change),
        Err(RosterError::Signature("host"))
    ));
}

/// The new keys must never have been used: not another host's live key,
/// not a used `WireGuard` key, not a key a rotation retired.
#[test]
fn a_rotation_to_a_used_or_retired_key_is_refused() {
    let mut w = World::new();
    let (other, other_secret) = machine(vec![]);
    let change = add_machine_change(&w.fx, &w.state(), &other, &other_secret);
    w.offer(&change).unwrap();

    // Another host's live identity key, even with a valid proof for it.
    let (mut taken, _) = w.rotation(1_000);
    taken.identity_key = other.identity_key.clone();
    assert!(matches!(
        propose_rotation(&w.state(), taken, &w.secret, &other_secret),
        Err(RosterError::Refused("identity key is in use or retired"))
    ));
    // Another host's live WireGuard key.
    let (mut taken, new) = w.rotation(1_000);
    taken.wireguard_key = other.wireguard_key;
    assert!(matches!(
        propose_rotation(&w.state(), taken, &w.secret, &new),
        Err(RosterError::Refused("WireGuard key is in use or retired"))
    ));

    // Rotate once; the old keys are retired and never come back.
    let (rotation, new) = w.rotation(1_000);
    let change = rotate(&w, &rotation, &w.secret, &new);
    w.offer(&change).unwrap();
    let back = HostKeyRotation {
        installation_id: w.host.installation_id,
        identity_key: w.host.identity_key.clone(),
        wireguard_key: None,
        accepted_at: 200_000,
    };
    assert!(matches!(
        propose_rotation(&w.state(), back, &new, &w.secret),
        Err(RosterError::Refused("identity key is in use or retired"))
    ));
    let (mut old_wireguard, newer) = w.rotation(200_000);
    old_wireguard.wireguard_key = w.host.wireguard_key;
    assert!(matches!(
        propose_rotation(&w.state(), old_wireguard, &new, &newer),
        Err(RosterError::Refused("WireGuard key is in use or retired"))
    ));
}

/// A removed host has no key left to sign a rotation with.
#[test]
fn a_removed_host_cannot_rotate() {
    let mut w = World::new();
    let (rotation, new) = w.rotation(1_000);
    let op = Operation::RotateHostKey(rotation.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &new).unwrap();
    let change = plain_change(
        &w.fx,
        &w.state(),
        Operation::RemoveMachine(w.host.installation_id),
    );
    w.offer(&change).unwrap();
    assert!(propose_rotation(&w.state(), rotation.clone(), &w.secret, &new).is_err());
    let change = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Host(rotation.installation_id),
        Some(proof),
        by_secret(&w.secret),
    );
    assert!(matches!(
        w.offer(&change),
        Err(RosterError::Signature("change signed by an unknown host"))
    ));
}

/// The refusal a device record gets when it is named as a host approver.
const DEVICE_REFUSAL: &str =
    "only a host's own key approves its key rotation; a device's key approves nothing";

/// A live device record cannot rotate its own keys as [`Approver::Host`]
/// (JD4 review P2-3): a device's key approves no roster change. The builder
/// refuses to make the change, a verifier refuses it when a misbehaving
/// signer and keeper publish it anyway, and the roster stays exactly where
/// it was. A real host's own rotation on the same roster still applies.
#[test]
fn a_device_key_cannot_rotate_itself_as_a_host() {
    let mut w = World::new();
    let (mut device, device_secret) = machine(vec![]);
    device.kind = MachineKind::Device;
    device.owner = w.person.account_id();
    // The person enrols their own device: an admin never adds a person's
    // device (D520, #951). Only an admin assigns mesh addresses, so it has none.
    device.mesh_v4 = None;
    device.mesh_v6 = None;
    let op = Operation::AddMachine(device.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &device_secret).unwrap();
    let change = order(
        propose_as_person(&w.state(), op, &w.person, Some(proof)).unwrap(),
        &w.fx.keeper,
    );
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
    let (rotation, new) = rotation_for(&device, 1_000);

    let built = propose_rotation(&w.state(), rotation.clone(), &device_secret, &new).err();
    assert!(
        matches!(built, Some(RosterError::Refused(text)) if text == DEVICE_REFUSAL),
        "a device's key approved a roster change (builder): {built:?}"
    );

    let op = Operation::RotateHostKey(rotation.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &new).unwrap();
    let change = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Host(device.installation_id),
        Some(proof),
        by_secret(&device_secret),
    );
    let before = w.state();
    let offered = w.offer(&change);
    assert!(
        matches!(offered, Err(RosterError::Refused(text)) if text == DEVICE_REFUSAL),
        "a device's key approved a roster change (verifier): {offered:?}"
    );
    let after = w.state();
    assert_eq!(after.generation(), before.generation());
    assert_eq!(after.head(), before.head());
    let id = device.installation_id;
    assert_eq!(after.machine(&id), Some(&device));
    assert!(after.authorizes(&id, &device.identity_key));
    assert!(!after.authorizes(&id, &rotation.identity_key));

    // The host beside it still rotates its own keys.
    let (host_rotation, host_new) = w.rotation(1_000);
    let change = rotate(&w, &host_rotation, &w.secret, &host_new);
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
    assert!(
        w.state()
            .authorizes(&w.host.installation_id, &host_rotation.identity_key)
    );
}

/// A rotation cannot be replayed: the same change again is a no-op, and
/// the same payload signed again on the new head is refused, because the
/// key it brings is now in use and the key that signed it is retired.
#[test]
fn a_rotation_replay_is_refused() {
    let mut w = World::new();
    let (rotation, new) = w.rotation(1_000);
    let change = rotate(&w, &rotation, &w.secret, &new);
    assert_eq!(w.offer(&change).unwrap(), Offer::Applied);
    assert_eq!(w.offer(&change).unwrap(), Offer::Known);

    assert!(matches!(
        propose_rotation(&w.state(), rotation.clone(), &w.secret, &new),
        Err(RosterError::Refused("identity key is in use or retired"))
    ));
    let op = Operation::RotateHostKey(rotation.clone());
    let proof = prove_possession(&w.fx.deployment, &op, &new).unwrap();
    let again = forged(
        &w.fx,
        &w.state(),
        op,
        Approver::Host(rotation.installation_id),
        Some(proof),
        by_secret(&w.secret),
    );
    assert!(w.offer(&again).is_err());
    assert!(
        w.state()
            .authorizes(&rotation.installation_id, &rotation.identity_key)
    );
}

/// A peer pinned before the rotation (at genesis, or at a checkpoint from
/// before it) replays the same chain to the same head and state, checking
/// each rotation against the key the host held at that point.
#[test]
fn a_verifier_at_an_older_pin_replays_the_chain() {
    let mut w = World::new();
    let (old_checkpoint, old_pin) = w.verifier.checkpoint();
    let mut chain = Vec::new();

    let (first, first_secret) = w.rotation(1_000);
    let change = rotate(&w, &first, &w.secret, &first_secret);
    w.offer(&change).unwrap();
    chain.push(change);
    let set = w.tags(vec![PLAIN_B, HostRole::Relay.tag()], None);
    let change = order(
        propose_host_tags_as_person(&w.state(), set, &w.person).unwrap(),
        &w.fx.keeper,
    );
    w.offer(&change).unwrap();
    chain.push(change);
    // A second rotation, approved by the key the first one brought.
    let (second, second_secret) = w.rotation(100_000);
    let change = rotate(&w, &second, &first_secret, &second_secret);
    w.offer(&change).unwrap();
    chain.push(change);

    let mut from_checkpoint = Verifier::from_checkpoint(&old_checkpoint, &old_pin).unwrap();
    for change in &chain {
        assert_eq!(from_checkpoint.offer(change).unwrap(), Offer::Applied);
    }
    let mut from_genesis = w.fx.verifier();
    let full: Vec<_> = w.verifier.suffix_after(0).unwrap();
    for change in &full {
        assert_eq!(from_genesis.offer(change).unwrap(), Offer::Applied);
    }
    let (head_bytes, head_pin) = w.verifier.checkpoint();
    for peer in [&from_checkpoint, &from_genesis] {
        let (bytes, pin) = peer.checkpoint();
        assert_eq!(pin, head_pin);
        assert_eq!(bytes, head_bytes);
    }
    // Out of order, the second rotation is a gap, not an apply under a key
    // the peer has not seen yet.
    let mut behind = Verifier::from_checkpoint(&old_checkpoint, &old_pin).unwrap();
    assert!(matches!(
        behind.offer(&chain[2]).unwrap(),
        Offer::Gap { .. }
    ));
}

// ---------------------------------------------------------------------------
// Keeper limits (feature `keeper`)

/// The keeper's clock window and one-a-day limit for rotations.
#[cfg(feature = "keeper")]
mod keeper_limits {
    use std::cell::Cell;

    use super::*;
    use infraternal_roster::keeper::{Keeper, KeeperError, TrustedClock};
    use infraternal_roster::roles::{ROTATION_CLOCK_SKEW_SECS, ROTATION_MIN_INTERVAL_SECS};

    /// A clock the test sets by hand; `None` means untrusted.
    struct TestClock(Cell<Option<u64>>);

    /// Reports the time the test set.
    impl TrustedClock for TestClock {
        fn now(&self) -> Option<u64> {
            self.0.get()
        }
    }

    /// The time the tests start at.
    const T0: u64 = 1_800_000_000;

    /// A keeper over `w`'s genesis in a temporary directory, with `w`'s
    /// person and host ordered through it.
    fn keeper_for(w: &World) -> (Keeper, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let key = infraternal_roster::RoleKey {
            delegation_id: w.fx.keeper.delegation_id,
            secret: infraternal_sig::SecretKey::from_seed_bytes(zeroize::Zeroizing::new(
                *w.fx.keeper.secret.seed_bytes(),
            )),
        };
        let mut keeper =
            Keeper::create(dir.path().join("k"), &w.fx.genesis, &w.fx.pin, key).unwrap();
        for change in w.verifier.suffix_after(0).unwrap() {
            // The verifier holds ordered changes; the keeper takes them as
            // proposals, so strip the keeper signature first. The role tags
            // World set need the host's report the keeper checks.
            let mut delta = Delta::from_bytes(&change).unwrap();
            delta.keeper_sig = None;
            let report =
                matches!(delta.op, Operation::SetHostTags(_)).then_some(&w.role_report[..]);
            keeper
                .order_with_report(&delta.to_bytes(), &common::SystemClock, report)
                .unwrap();
        }
        (keeper, dir)
    }

    /// The keeper must see matching, current host evidence that explicitly allows the new role.
    #[test]
    fn the_keeper_checks_the_signed_report_for_new_role_tags() {
        use infraternal_roster::host_statement::{
            Body, Capability, Reason, Statement, signed_digest,
        };

        let w = World::new();
        let (mut keeper, _dir) = keeper_for(&w);
        let clock = TestClock(Cell::new(Some(T0)));
        let mut report = Statement {
            deployment: keeper.view().deployment(),
            host: w.host.installation_id,
            roster_generation: keeper.view().head(),
            issued_at: T0,
            body: Body::Capability(vec![Capability {
                role: HostRole::Secrets.tag(),
                refusal: Some(Reason::LowDisk),
            }]),
        };
        let proposal = |keeper: &Keeper, signed: &[u8]| {
            propose_host_tags(
                &keeper.view(),
                w.tags(vec![HostRole::Secrets.tag()], Some(signed_digest(signed))),
                &w.fx.admin,
            )
            .unwrap()
            .to_bytes()
        };
        let refused = report.sign(&w.secret).unwrap();
        let bytes = proposal(&keeper, &refused);
        assert!(keeper.order(&bytes, &clock).is_err());
        assert!(
            keeper
                .order_with_report(&bytes, &clock, Some(&refused))
                .is_err()
        );

        report.body = Body::Capability(vec![Capability {
            role: HostRole::Secrets.tag(),
            refusal: None,
        }]);
        let allowed = report.sign(&w.secret).unwrap();
        assert!(
            keeper
                .order_with_report(&bytes, &clock, Some(&allowed))
                .is_err()
        );
        let bytes = proposal(&keeper, &allowed);
        assert!(
            keeper
                .order_with_report(&bytes, &clock, Some(&allowed))
                .is_ok()
        );
    }

    /// A host-signed rotation proposal on the keeper's head.
    fn proposal(
        keeper: &Keeper,
        rotation: &HostKeyRotation,
        current: &infraternal_sig::SecretKey,
        new: &infraternal_sig::SecretKey,
    ) -> Vec<u8> {
        propose_rotation(&keeper.view(), rotation.clone(), current, new)
            .unwrap()
            .to_bytes()
    }

    /// The keeper takes a rotation at the edge of its clock window and
    /// refuses one a second past it either way, or with no trusted time.
    #[test]
    fn the_keeper_refuses_a_skewed_rotation_clock() {
        let w = World::new();
        let (mut keeper, _dir) = keeper_for(&w);
        let clock = TestClock(Cell::new(Some(T0)));
        for accepted_at in [
            T0 + ROTATION_CLOCK_SKEW_SECS + 1,
            T0 - ROTATION_CLOCK_SKEW_SECS - 1,
        ] {
            let (rotation, new) = w.rotation(accepted_at);
            let bytes = proposal(&keeper, &rotation, &w.secret, &new);
            assert!(matches!(
                keeper.order(&bytes, &clock),
                Err(KeeperError::RotationClock)
            ));
        }
        let (rotation, new) = w.rotation(T0 + ROTATION_CLOCK_SKEW_SECS);
        let bytes = proposal(&keeper, &rotation, &w.secret, &new);
        assert!(matches!(
            keeper.order(&bytes, &TestClock(Cell::new(None))),
            Err(KeeperError::ClockUntrusted)
        ));
        let receipt = keeper.order(&bytes, &clock).unwrap();
        // A retry of the committed rotation returns its receipt, even once
        // the clock has moved on.
        clock.0.set(Some(T0 + 10_000));
        assert_eq!(keeper.order(&bytes, &clock).unwrap(), receipt);
    }

    /// A second rotation of one host inside a day is refused, measured on
    /// `accepted_at`; at exactly a day it is accepted. A recovery inside
    /// the day is not limited and does not reset the count. Another host is
    /// not affected.
    #[test]
    fn the_keeper_allows_one_rotation_a_day() {
        let mut w = World::new();
        let (other, other_secret) = machine(vec![]);
        let change = add_machine_change(&w.fx, &w.state(), &other, &other_secret);
        w.offer(&change).unwrap();
        let (mut keeper, _dir) = keeper_for(&w);
        let clock = TestClock(Cell::new(Some(T0)));
        let (first, first_secret) = w.rotation(T0);
        keeper
            .order(&proposal(&keeper, &first, &w.secret, &first_secret), &clock)
            .unwrap();

        let later = T0 + ROTATION_MIN_INTERVAL_SECS - 1;
        clock.0.set(Some(later));
        let (second, second_secret) = w.rotation(later);
        let bytes = proposal(&keeper, &second, &first_secret, &second_secret);
        assert!(matches!(
            keeper.order(&bytes, &clock),
            Err(KeeperError::RotationTooSoon { next_at })
                if next_at == T0 + ROTATION_MIN_INTERVAL_SECS
        ));
        let (theirs, theirs_secret) = rotation_for(&other, later);
        keeper
            .order(
                &proposal(&keeper, &theirs, &other_secret, &theirs_secret),
                &clock,
            )
            .unwrap();

        // A key recovery inside the day goes through. The host belongs to a
        // person, so the person approves it (an admin may not, D520, #951).
        let (fresh, recovered) = machine(vec![]);
        let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
            installation_id: w.host.installation_id,
            identity_key: fresh.identity_key,
            wireguard_key: fresh.wireguard_key,
        });
        let proof = prove_possession(&w.fx.deployment, &op, &recovered).unwrap();
        let recovery = propose_as_person(&keeper.view(), op, &w.person, Some(proof)).unwrap();
        keeper.order(&recovery.to_bytes(), &clock).unwrap();
        let bytes = proposal(&keeper, &second, &recovered, &second_secret);
        assert!(matches!(
            keeper.order(&bytes, &clock),
            Err(KeeperError::RotationTooSoon { .. })
        ));

        let day = T0 + ROTATION_MIN_INTERVAL_SECS;
        clock.0.set(Some(day));
        let (third, third_secret) = w.rotation(day);
        keeper
            .order(
                &proposal(&keeper, &third, &recovered, &third_secret),
                &clock,
            )
            .unwrap();
    }

    /// A keeper restart does not reset the limit: the previous rotation
    /// comes back from the committed chain.
    #[test]
    fn a_keeper_restart_keeps_the_rotation_limit() {
        let w = World::new();
        let (mut keeper, dir) = keeper_for(&w);
        let clock = TestClock(Cell::new(Some(T0)));
        let (first, first_secret) = w.rotation(T0);
        keeper
            .order(&proposal(&keeper, &first, &w.secret, &first_secret), &clock)
            .unwrap();
        drop(keeper);

        let mut reopened = Keeper::open(dir.path().join("k")).unwrap();
        common::confirm_restart(&mut reopened);
        let later = T0 + 3_600;
        clock.0.set(Some(later));
        let (second, second_secret) = w.rotation(later);
        let bytes = proposal(&reopened, &second, &first_secret, &second_secret);
        assert!(matches!(
            reopened.order(&bytes, &clock),
            Err(KeeperError::RotationTooSoon { .. })
        ));
    }
}
