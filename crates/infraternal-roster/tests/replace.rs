//! Replacing a host's key while it keeps its installation ID (#580, kayg F2
//! "Keep the ID", 2026-12-09, D496).
//!
//! After a reinstall or disk loss a host comes back with new keys. The
//! owner (or an admin), after checking the words the host shows (D496),
//! approves one `ReplaceMachineKey` change. The host keeps its ID, owner,
//! kind, mode, tags and mesh addresses, so its name and access rules carry
//! over. The old identity and `WireGuard` keys are retired for good. The new
//! key proves possession of itself, as on any add.

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, machine, order, plain_change};
use infraternal_roster::object::{
    Approver, MachineKeyReplacement, contexts, possession_context, possession_statement,
};
use infraternal_roster::{
    AccountId, AdminSigner, CompositeKey, LocalPersonKey, MachineRecord, Offer, Operation,
    PersonSigner, RosterError, RosterState, Verifier, propose, propose_as_person, prove_possession,
};

/// Add `person`'s key to the roster, proved by the key itself and approved by
/// the fixture's admin.
fn add_person(fx: &Fixture, verifier: &mut Verifier, person: &LocalPersonKey) {
    let op = Operation::AddPerson(person.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof = PersonSigner::sign(person, contexts::PERSON_POSSESSION, &statement.0).unwrap();
    let change = order(
        propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
}

/// The person adds a fresh host to their own account, as a person adds any
/// device: no tags and no mesh addresses. Returns the record and its secret.
fn person_adds_host(
    fx: &Fixture,
    verifier: &mut Verifier,
    person: &LocalPersonKey,
) -> (MachineRecord, infraternal_sig::SecretKey) {
    let (mut host, secret) = machine(vec![]);
    host.owner = person.account_id();
    host.mesh_v4 = None;
    host.mesh_v6 = None;
    let op = Operation::AddMachine(host.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let change = order(
        propose_as_person(&verifier.view(), op, person, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    (host, secret)
}

/// Fresh replacement keys for `host`: a new identity key and `WireGuard`
/// key, with the new identity secret.
fn new_keys(host: &MachineRecord) -> (MachineKeyReplacement, infraternal_sig::SecretKey) {
    let (fresh, secret) = machine(vec![]);
    (
        MachineKeyReplacement {
            installation_id: host.installation_id,
            identity_key: fresh.identity_key,
            wireguard_key: fresh.wireguard_key,
        },
        secret,
    )
}

/// The ordered admin-approved replacement of `host`'s keys.
fn admin_replace(
    fx: &Fixture,
    state: &RosterState,
    replacement: &MachineKeyReplacement,
    secret: &infraternal_sig::SecretKey,
) -> Vec<u8> {
    let op = Operation::ReplaceMachineKey(replacement.clone());
    let proof = prove_possession(&fx.deployment, &op, secret).unwrap();
    order(
        propose(state, op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    )
}

/// A roster holding one host; returns the verifier, the host and its
/// identity secret.
fn with_host(fx: &Fixture) -> (Verifier, MachineRecord, infraternal_sig::SecretKey) {
    let mut verifier = fx.verifier();
    let (record, secret) = machine(vec![infraternal_roster::TagId([3; 16])]);
    let change = add_machine_change(fx, &verifier.view(), &record, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    (verifier, record, secret)
}

/// The host keeps its ID and every attribute; only the keys change, and the
/// new identity key authorizes where the old one no longer does.
#[test]
fn a_replaced_host_keeps_its_id_and_attributes() {
    let fx = Fixture::new();
    let (mut verifier, old, _) = with_host(&fx);
    let (replacement, secret) = new_keys(&old);
    let change = admin_replace(&fx, &verifier.view(), &replacement, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    let view = verifier.view();
    let now = view.machine(&old.installation_id).unwrap();
    assert_eq!(now.identity_key, replacement.identity_key);
    assert_eq!(now.wireguard_key, replacement.wireguard_key);
    assert_eq!(
        MachineRecord {
            identity_key: old.identity_key.clone(),
            wireguard_key: old.wireguard_key,
            ..now.clone()
        },
        old
    );
    assert!(view.authorizes(&old.installation_id, &replacement.identity_key));
    assert!(!view.authorizes(&old.installation_id, &old.identity_key));
    assert!(
        view.machine_by_identity(&old.identity_key.ed25519_half())
            .is_none()
    );
    assert_eq!(
        view.machine_by_wireguard(&replacement.wireguard_key.unwrap())
            .unwrap()
            .installation_id,
        old.installation_id
    );
    assert!(
        view.machine_by_wireguard(&old.wireguard_key.unwrap())
            .is_none()
    );
    assert!(!view.is_retired(&old.installation_id));
    assert_eq!(view.machine_count(), 1);
}

/// The old keys are retired: neither can come back, not as this host's key
/// again, nor as another host's, and that holds after a checkpoint reload.
#[test]
fn the_old_keys_never_return() {
    let fx = Fixture::new();
    let (mut verifier, old, old_secret) = with_host(&fx);
    let (replacement, secret) = new_keys(&old);
    verifier
        .offer(&admin_replace(&fx, &verifier.view(), &replacement, &secret))
        .unwrap();

    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    for view in [verifier.view(), reloaded.view()] {
        // Back to the old identity key on the same host, properly proved.
        let back = MachineKeyReplacement {
            installation_id: old.installation_id,
            identity_key: old.identity_key.clone(),
            wireguard_key: None,
        };
        let op = Operation::ReplaceMachineKey(back);
        let proof = prove_possession(&fx.deployment, &op, &old_secret).unwrap();
        assert!(matches!(
            propose(&view, op, &fx.admin, Some(proof)),
            Err(RosterError::Refused(_))
        ));
        // The old identity key on a brand-new host.
        let (mut other, _) = machine(vec![]);
        other.identity_key = old.identity_key.clone();
        other.wireguard_key = None;
        let op = Operation::AddMachine(other);
        let proof = prove_possession(&fx.deployment, &op, &old_secret).unwrap();
        assert!(matches!(
            propose(&view, op, &fx.admin, Some(proof)),
            Err(RosterError::Refused(_))
        ));
        // The old WireGuard key on a brand-new host.
        let (mut other, other_secret) = machine(vec![]);
        other.wireguard_key = old.wireguard_key;
        let op = Operation::AddMachine(other);
        let proof = prove_possession(&fx.deployment, &op, &other_secret).unwrap();
        assert!(matches!(
            propose(&view, op, &fx.admin, Some(proof)),
            Err(RosterError::Refused(_))
        ));
    }
}

/// The new key must prove possession of itself, and may not be any key the
/// roster already holds or once held.
#[test]
fn the_new_key_proves_itself_and_is_unused() {
    let fx = Fixture::new();
    let (mut verifier, old, _) = with_host(&fx);
    let (replacement, _secret) = new_keys(&old);
    let op = Operation::ReplaceMachineKey(replacement);
    assert!(matches!(
        propose(
            &verifier.view(),
            op,
            &fx.admin,
            Some(common::junk_signature())
        ),
        Err(RosterError::Signature(_))
    ));

    // A second host's live identity key.
    let (second, second_secret) = machine(vec![]);
    verifier
        .offer(&add_machine_change(
            &fx,
            &verifier.view(),
            &second,
            &second_secret,
        ))
        .unwrap();
    let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
        installation_id: old.installation_id,
        identity_key: second.identity_key.clone(),
        wireguard_key: None,
    });
    let proof = prove_possession(&fx.deployment, &op, &second_secret).unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));

    // The admin's own key.
    let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
        installation_id: old.installation_id,
        identity_key: infraternal_roster::AdminSigner::public_key(&fx.admin),
        wireguard_key: None,
    });
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof = infraternal_roster::AdminSigner::sign(
        &fx.admin,
        possession_context(&op).unwrap(),
        &statement.0,
    )
    .unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));
}

/// A proof made for one host's replacement never admits the same key for
/// another host: the statement binds the installation ID.
#[test]
fn a_replacement_proof_is_bound_to_its_host() {
    let fx = Fixture::new();
    let (mut verifier, old, _) = with_host(&fx);
    let (second, second_secret) = machine(vec![]);
    verifier
        .offer(&add_machine_change(
            &fx,
            &verifier.view(),
            &second,
            &second_secret,
        ))
        .unwrap();
    let (replacement, secret) = new_keys(&old);
    let proof = prove_possession(
        &fx.deployment,
        &Operation::ReplaceMachineKey(replacement.clone()),
        &secret,
    )
    .unwrap();
    let moved = MachineKeyReplacement {
        installation_id: second.installation_id,
        ..replacement
    };
    assert!(matches!(
        propose(
            &verifier.view(),
            Operation::ReplaceMachineKey(moved),
            &fx.admin,
            Some(proof)
        ),
        Err(RosterError::Signature(_))
    ));
}

/// Replacing the key of a host that is not live (never added, or removed)
/// is refused: a removed ID never comes back, even through a replacement.
#[test]
fn only_a_live_host_can_be_replaced() {
    let fx = Fixture::new();
    let (mut verifier, old, _) = with_host(&fx);
    let (stranger, _) = machine(vec![]);
    let (replacement, secret) = new_keys(&stranger);
    let op = Operation::ReplaceMachineKey(replacement);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));

    let change = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveMachine(old.installation_id),
    );
    verifier.offer(&change).unwrap();
    let (replacement, secret) = new_keys(&old);
    let op = Operation::ReplaceMachineKey(replacement);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));
}

/// The owner replaces their own host's key with their person key; another
/// person cannot replace it.
#[test]
fn the_owner_replaces_their_hosts_key_and_nobody_else_can() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let owner = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    let stranger = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    // The person enrols first and adds their own host: an admin neither adds
    // a person's device (D520) nor gives a person key to an account that
    // already owns one (#976).
    for person in [&owner, &stranger] {
        add_person(&fx, &mut verifier, person);
    }
    let (host, _) = person_adds_host(&fx, &mut verifier, &owner);

    let (replacement, secret) = new_keys(&host);
    let op = Operation::ReplaceMachineKey(replacement.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose_as_person(&verifier.view(), op.clone(), &stranger, Some(proof.clone())),
        Err(RosterError::Refused(_))
    ));
    let change = order(
        propose_as_person(&verifier.view(), op, &owner, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(
        verifier
            .view()
            .authorizes(&host.installation_id, &replacement.identity_key)
    );
    assert!(Operation::ReplaceMachineKey(replacement).person_may_sign());
}

/// A replacement may drop the `WireGuard` key (a host leaving the mesh) and
/// may never set an all-zero one.
#[test]
fn a_replacement_may_drop_but_not_zero_the_wireguard_key() {
    let fx = Fixture::new();
    let (mut verifier, old, _) = with_host(&fx);
    let (mut replacement, secret) = new_keys(&old);
    replacement.wireguard_key = Some([0; 32]);
    let op = Operation::ReplaceMachineKey(replacement.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));
    replacement.wireguard_key = None;
    let change = admin_replace(&fx, &verifier.view(), &replacement, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    let view = verifier.view();
    assert_eq!(
        view.machine(&old.installation_id).unwrap().wireguard_key,
        None
    );
    assert!(
        view.machine_by_wireguard(&old.wireguard_key.unwrap())
            .is_none()
    );
}

/// The replaced keys are kept in the checkpoint, so a peer that starts from
/// one refuses them exactly like a peer that replayed the change.
#[test]
fn replaced_keys_survive_a_checkpoint_byte_for_byte() {
    let fx = Fixture::new();
    let (mut verifier, old, _) = with_host(&fx);
    let (replacement, secret) = new_keys(&old);
    verifier
        .offer(&admin_replace(&fx, &verifier.view(), &replacement, &secret))
        .unwrap();
    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    let (again, again_pin) = reloaded.checkpoint();
    assert_eq!(bytes, again);
    assert_eq!(pin, again_pin);
    let old_key: &CompositeKey = &old.identity_key;
    assert!(
        reloaded
            .view()
            .machine_by_identity(&old_key.ed25519_half())
            .is_none()
    );
}

/// A `WireGuard` key and a signing key are different kinds of key: a host
/// whose `WireGuard` key happens to equal half of the admin's signing key
/// can be added, replaced and removed, and the roster still reloads from a
/// checkpoint. Mixing the kinds in one retired set let any host owner make
/// every later checkpoint fail its own checks (review of a4855b5c7f).
#[test]
fn key_kinds_never_collide_across_a_checkpoint() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let admin_key = infraternal_roster::AdminSigner::public_key(&fx.admin);
    let [ed25519, rho] = admin_key.halves();
    for borrowed in [ed25519, rho] {
        let (mut record, secret) = machine(vec![]);
        record.wireguard_key = Some(borrowed);
        verifier
            .offer(&add_machine_change(&fx, &verifier.view(), &record, &secret))
            .unwrap();
        let (replacement, new_secret) = new_keys(&record);
        verifier
            .offer(&admin_replace(
                &fx,
                &verifier.view(),
                &replacement,
                &new_secret,
            ))
            .unwrap();
        let removal = plain_change(
            &fx,
            &verifier.view(),
            Operation::RemoveMachine(record.installation_id),
        );
        verifier.offer(&removal).unwrap();
    }
    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    assert_eq!(reloaded.view().generation(), verifier.view().generation());
}

/// A replacement never takes the `WireGuard` key of another live host, nor
/// one a removed host or an earlier replacement held.
#[test]
fn a_replacement_never_takes_a_used_wireguard_key() {
    let fx = Fixture::new();
    let (mut verifier, old, _) = with_host(&fx);
    let (other, other_secret) = machine(vec![]);
    verifier
        .offer(&add_machine_change(
            &fx,
            &verifier.view(),
            &other,
            &other_secret,
        ))
        .unwrap();
    let (gone, gone_secret) = machine(vec![]);
    verifier
        .offer(&add_machine_change(
            &fx,
            &verifier.view(),
            &gone,
            &gone_secret,
        ))
        .unwrap();
    verifier
        .offer(&plain_change(
            &fx,
            &verifier.view(),
            Operation::RemoveMachine(gone.installation_id),
        ))
        .unwrap();
    for used in [other.wireguard_key, gone.wireguard_key] {
        let (mut replacement, secret) = new_keys(&old);
        replacement.wireguard_key = used;
        let op = Operation::ReplaceMachineKey(replacement);
        let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
        assert!(matches!(
            propose(&verifier.view(), op, &fx.admin, Some(proof)),
            Err(RosterError::Refused(_))
        ));
    }
}

/// A host replaced twice and then removed leaves all three identity keys
/// retired, in any order of their halves, and the checkpoint round-trips.
#[test]
fn a_host_replaced_twice_then_removed_round_trips() {
    let fx = Fixture::new();
    let (mut verifier, first, first_secret) = with_host(&fx);
    let (second, second_secret) = new_keys(&first);
    verifier
        .offer(&admin_replace(
            &fx,
            &verifier.view(),
            &second,
            &second_secret,
        ))
        .unwrap();
    let (third, third_secret) = new_keys(&first);
    verifier
        .offer(&admin_replace(&fx, &verifier.view(), &third, &third_secret))
        .unwrap();
    verifier
        .offer(&plain_change(
            &fx,
            &verifier.view(),
            Operation::RemoveMachine(first.installation_id),
        ))
        .unwrap();
    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    assert_eq!(reloaded.checkpoint().0, bytes);
    for (key, secret) in [
        (first.identity_key.clone(), &first_secret),
        (second.identity_key.clone(), &second_secret),
        (third.identity_key.clone(), &third_secret),
    ] {
        let (mut record, _) = machine(vec![]);
        record.identity_key = key;
        record.wireguard_key = None;
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&fx.deployment, &op, secret).unwrap();
        assert!(matches!(
            propose(&reloaded.view(), op, &fx.admin, Some(proof)),
            Err(RosterError::Refused(_))
        ));
    }
}

/// D520 (#951 A6a): an admin never adds or re-keys a person's own device.
/// The person does, and admins may still remove it. A device whose account
/// has no live person key stays under admin control, and so does the admin's
/// own account. A removed person's kept device moves to the removing admin
/// (D531), who then re-keys it as their own.
#[test]
fn an_admin_never_adds_or_rekeys_a_persons_own_device() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let mira = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    // Mira enrols, then adds two hosts of her own.
    add_person(&fx, &mut verifier, &mira);
    let hosts = [
        person_adds_host(&fx, &mut verifier, &mira).0,
        person_adds_host(&fx, &mut verifier, &mira).0,
    ];

    // The admin can neither replace the key of Mira's host nor add a new
    // device for her. Each change carries a valid possession proof; signed by
    // the admin and ordered by the keeper without the builder, the verifier
    // refuses it on its own (#951, P2), and the builder refuses it too.
    let (replacement, secret) = new_keys(&hosts[0]);
    let op = Operation::ReplaceMachineKey(replacement.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let (mut extra, extra_secret) = machine(vec![]);
    extra.owner = mira.account_id();
    let add = Operation::AddMachine(extra);
    let add_proof = prove_possession(&fx.deployment, &add, &extra_secret).unwrap();
    for (forbidden, forbidden_proof) in [(&op, &proof), (&add, &add_proof)] {
        let forged = common::hand_signed_by(
            &fx,
            &verifier.view(),
            forbidden.clone(),
            Some(forbidden_proof.clone()),
            Approver::Admin(fx.admin.admin_id()),
            |context, digest| AdminSigner::sign(&fx.admin, context, digest).unwrap(),
        );
        assert!(matches!(
            verifier.clone().offer(&forged),
            Err(RosterError::Refused(_))
        ));
        assert!(matches!(
            propose(
                &verifier.view(),
                forbidden.clone(),
                &fx.admin,
                Some(forbidden_proof.clone())
            ),
            Err(RosterError::Refused(_))
        ));
    }
    assert!(verifier.halted().is_none());

    // Mira replaces her own host's key.
    let change = order(
        propose_as_person(&verifier.view(), op, &mira, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(
        verifier
            .view()
            .authorizes(&hosts[0].installation_id, &replacement.identity_key)
    );

    // Removal only takes access away, so the admin may still remove it.
    let removal = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveMachine(hosts[0].installation_id),
    );
    assert_eq!(verifier.offer(&removal).unwrap(), Offer::Applied);

    // The admin's own account: a person key there does not lock the admin out.
    let admin_account = fx.admin.record().account_id;
    let own = LocalPersonKey::generate(admin_account).unwrap();
    add_person(&fx, &mut verifier, &own);
    let (mut mine, mine_secret) = machine(vec![]);
    mine.owner = admin_account;
    let change = add_machine_change(&fx, &verifier.view(), &mine, &mine_secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    // Once Mira's account is removed, her kept device moves to the removing
    // admin (D531). Her person key alone is not removed: that would leave the
    // device under an account with no key.
    assert!(matches!(
        propose(
            &verifier.view(),
            Operation::RemovePerson(mira.account_id()),
            &fx.admin,
            None
        ),
        Err(RosterError::Refused(_))
    ));
    let removed = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveAccount(mira.account_id()),
    );
    assert_eq!(verifier.offer(&removed).unwrap(), Offer::Applied);
    let (kept, kept_secret) = new_keys(&hosts[1]);
    let change = admin_replace(&fx, &verifier.view(), &kept, &kept_secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
}
