//! Owner-scoped roster records (#580, #763, R1-N (b), D496): every host names
//! the account that owns it, and every person who may sign for their own
//! hosts has one signing key in the roster.
//!
//! Admins add and remove person keys. A person key signs only changes to
//! the hosts its account owns: adding one, removing one (kayg F1,
//! 2026-12-09) and, in a later commit, replacing its key.

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, junk_signature, machine, order, plain_change};
use infraternal_roster::object::{Approver, MachineKeyReplacement, contexts, possession_statement};
use infraternal_roster::{
    AccountId, Checkpoint, DecodeError, Delta, LocalAdminKey, LocalPersonKey, Offer, Operation,
    PersonSigner, RosterError, RosterState, Verifier, propose, propose_as_person, prove_possession,
};

/// An ordered `AddPerson` change for `person`, proved by the person's own key.
fn add_person_change(fx: &Fixture, state: &RosterState, person: &LocalPersonKey) -> Vec<u8> {
    let op = Operation::AddPerson(person.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof = PersonSigner::sign(person, contexts::PERSON_POSSESSION, &statement.0).unwrap();
    order(
        propose(state, op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    )
}

/// A host's owner travels with it through a change and a checkpoint.
#[test]
fn a_host_keeps_its_owner_through_a_change_and_a_checkpoint() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let owner = AccountId::random().unwrap();
    let (mut record, secret) = machine(vec![]);
    record.owner = owner;
    let change = add_machine_change(&fx, &verifier.view(), &record, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert_eq!(
        verifier
            .view()
            .machine(&record.installation_id)
            .unwrap()
            .owner,
        owner
    );

    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    assert_eq!(
        reloaded
            .view()
            .machine(&record.installation_id)
            .unwrap()
            .owner,
        owner
    );
}

/// An admin adds a person's key with the key's own possession proof; the
/// key then shows in the roster and survives a checkpoint.
#[test]
fn an_admin_adds_a_person_key_that_proves_itself() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let account = AccountId::random().unwrap();
    let person = LocalPersonKey::generate(account).unwrap();
    let change = add_person_change(&fx, &verifier.view(), &person);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert_eq!(
        verifier.view().person(&account).unwrap().key,
        PersonSigner::public_key(&person)
    );

    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    assert_eq!(
        reloaded.view().person(&account),
        verifier.view().person(&account)
    );
    assert_eq!(reloaded.view().people().count(), 1);
}

/// A person key whose possession proof does not verify is refused.
#[test]
fn a_person_key_without_its_own_proof_is_refused() {
    let fx = Fixture::new();
    let verifier = fx.verifier();
    let person = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    let result = propose(
        &verifier.view(),
        Operation::AddPerson(person.record()),
        &fx.admin,
        Some(junk_signature()),
    );
    assert!(matches!(result, Err(RosterError::Signature(_))));
}

/// One key per person, and a person key may not share a half with any other
/// live key (here the admin's).
#[test]
fn one_key_per_person_and_no_shared_keys() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let account = AccountId::random().unwrap();
    let person = LocalPersonKey::generate(account).unwrap();
    let change = add_person_change(&fx, &verifier.view(), &person);
    verifier.offer(&change).unwrap();

    let second = LocalPersonKey::generate(account).unwrap();
    let op = Operation::AddPerson(second.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof = PersonSigner::sign(&second, contexts::PERSON_POSSESSION, &statement.0).unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));

    // The admin's own key, offered as a person key for another account.
    let mut borrowed = second.record();
    borrowed.account_id = AccountId::random().unwrap();
    borrowed.key = infraternal_roster::AdminSigner::public_key(&fx.admin);
    let op = Operation::AddPerson(borrowed);
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof =
        infraternal_roster::AdminSigner::sign(&fx.admin, contexts::PERSON_POSSESSION, &statement.0)
            .unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));
}

/// Removing a person retires their key for good; the account may come back
/// later only with a new key.
#[test]
fn a_removed_person_key_never_returns() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let account = AccountId::random().unwrap();
    let person = LocalPersonKey::generate(account).unwrap();
    verifier
        .offer(&add_person_change(&fx, &verifier.view(), &person))
        .unwrap();
    let change = plain_change(&fx, &verifier.view(), Operation::RemovePerson(account));
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(verifier.view().person(&account).is_none());

    let op = Operation::AddPerson(person.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof = PersonSigner::sign(&person, contexts::PERSON_POSSESSION, &statement.0).unwrap();
    assert!(matches!(
        propose(&verifier.view(), op, &fx.admin, Some(proof)),
        Err(RosterError::Refused(_))
    ));

    // The retired key stays retired after a checkpoint reload.
    let (bytes, pin) = verifier.checkpoint();
    let mut reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    let op = Operation::AddPerson(person.record());
    let proof = PersonSigner::sign(
        &person,
        contexts::PERSON_POSSESSION,
        &possession_statement(&fx.deployment, &op).unwrap().0,
    )
    .unwrap();
    assert!(propose(&reloaded.view(), op, &fx.admin, Some(proof)).is_err());

    let fresh = LocalPersonKey::generate(account).unwrap();
    let change = add_person_change(&fx, &reloaded.view(), &fresh);
    assert_eq!(reloaded.offer(&change).unwrap(), Offer::Applied);

    // Removing a person who is not in the roster is refused.
    assert!(matches!(
        propose(
            &reloaded.view(),
            Operation::RemovePerson(AccountId::random().unwrap()),
            &fx.admin,
            None
        ),
        Err(RosterError::Refused(_))
    ));
}

/// Removing an account removes its person key along with its admin keys,
/// and an account with neither is refused.
#[test]
fn removing_an_account_removes_its_person_key() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let account = AccountId::random().unwrap();
    let person = LocalPersonKey::generate(account).unwrap();
    verifier
        .offer(&add_person_change(&fx, &verifier.view(), &person))
        .unwrap();
    let change = plain_change(&fx, &verifier.view(), Operation::RemoveAccount(account));
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(verifier.view().person(&account).is_none());

    assert!(matches!(
        propose(
            &verifier.view(),
            Operation::RemoveAccount(account),
            &fx.admin,
            None
        ),
        Err(RosterError::Refused(_))
    ));
}

/// Objects of the previous roster format are refused outright: there is no
/// compatibility path (D433).
#[test]
fn the_previous_format_is_refused() {
    let fx = Fixture::new();
    let mut old = fx.genesis.clone();
    old[..4].copy_from_slice(b"IFR1");
    assert!(matches!(
        Verifier::from_genesis(&old, &fx.pin),
        Err(RosterError::Decode(DecodeError::WrongFormat))
    ));
    let (bytes, pin) = fx.verifier().checkpoint();
    let mut old = bytes.clone();
    old[..4].copy_from_slice(b"IFR1");
    assert!(Checkpoint::verify(&old, &pin).is_err());
}

/// A second admin's account can also hold a person key: the two key kinds
/// are separate records, and the person key is not the admin key.
#[test]
fn an_admin_account_can_also_have_a_person_key() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let admin_account = fx.admin.record().account_id;
    let person = LocalPersonKey::generate(admin_account).unwrap();
    verifier
        .offer(&add_person_change(&fx, &verifier.view(), &person))
        .unwrap();
    assert!(verifier.view().person(&admin_account).is_some());
    let other_admin = LocalAdminKey::generate(admin_account).unwrap();
    assert_ne!(
        verifier.view().person(&admin_account).unwrap().key,
        infraternal_roster::AdminSigner::public_key(&other_admin)
    );
}

/// A host record for `owner` with fresh keys, and its secret. Like any host
/// a person adds, it has no tags and no mesh addresses: only an admin
/// assigns those.
fn host_of(
    owner: AccountId,
) -> (
    infraternal_roster::MachineRecord,
    infraternal_sig::SecretKey,
) {
    let (mut record, secret) = machine(vec![]);
    record.owner = owner;
    record.mesh_v4 = None;
    record.mesh_v6 = None;
    (record, secret)
}

/// A roster with one person key for a fresh account, and that key.
fn with_person(fx: &Fixture) -> (Verifier, LocalPersonKey) {
    let mut verifier = fx.verifier();
    let person = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    let change = add_person_change(fx, &verifier.view(), &person);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    (verifier, person)
}

/// A person adds a host to their own account and removes it again, with no
/// admin involved; the keeper still orders both changes.
#[test]
fn a_person_adds_and_removes_their_own_host() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    let (record, secret) = host_of(person.account_id());
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let proposal = propose_as_person(&verifier.view(), op, &person, Some(proof)).unwrap();
    assert_eq!(
        proposal.approver,
        Some(Approver::Person(person.account_id()))
    );
    assert_eq!(
        verifier.offer(&order(proposal, &fx.keeper)).unwrap(),
        Offer::Applied
    );
    assert!(verifier.view().machine(&record.installation_id).is_some());

    let remove = Operation::RemoveMachine(record.installation_id);
    let proposal = propose_as_person(&verifier.view(), remove, &person, None).unwrap();
    assert_eq!(
        verifier.offer(&order(proposal, &fx.keeper)).unwrap(),
        Offer::Applied
    );
    assert!(verifier.view().is_retired(&record.installation_id));
}

/// A person can neither add a host for another account nor remove a host
/// that another account owns, even one an admin added.
#[test]
fn a_person_never_signs_for_another_accounts_host() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    let (theirs, secret) = host_of(AccountId::random().unwrap());
    let op = Operation::AddMachine(theirs.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(matches!(
        propose_as_person(&verifier.view(), op, &person, Some(proof)),
        Err(RosterError::Refused(_))
    ));

    let change = add_machine_change(&fx, &verifier.view(), &theirs, &secret);
    verifier.offer(&change).unwrap();
    assert!(matches!(
        propose_as_person(
            &verifier.view(),
            Operation::RemoveMachine(theirs.installation_id),
            &person,
            None
        ),
        Err(RosterError::Refused(_))
    ));
}

/// Only an admin adds or removes people, admins, delegations or join keys:
/// a person key never widens who may sign.
#[test]
fn a_person_signs_nothing_but_their_own_hosts() {
    let fx = Fixture::new();
    let (verifier, person) = with_person(&fx);
    let view = verifier.view();
    let other = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    for op in [
        Operation::AddPerson(other.record()),
        Operation::RemovePerson(person.account_id()),
        Operation::RemoveAccount(person.account_id()),
        Operation::AddAdmin(
            LocalAdminKey::generate(person.account_id())
                .unwrap()
                .record(),
        ),
        Operation::RemoveAdmin(fx.admin.record().admin_id),
    ] {
        assert!(op.needs_approver());
        assert!(!op.person_may_sign(), "{op:?}");
        assert!(matches!(
            propose_as_person(&view, op, &person, Some(junk_signature())),
            Err(RosterError::Refused(_))
        ));
    }
}

/// A verifier refuses a hand-built change where a person approves an
/// admin-only operation, even with a valid person signature: the rule lives
/// in the shared check, not only in `propose_as_person`.
#[test]
fn a_verifier_refuses_a_person_signature_on_an_admin_operation() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    let view = verifier.view();
    let mut delta = propose(
        &view,
        Operation::RemovePerson(person.account_id()),
        &fx.admin,
        None,
    )
    .unwrap();
    delta.approver = Some(Approver::Person(person.account_id()));
    let digest = delta.digest();
    delta.approver_sig =
        Some(PersonSigner::sign(&person, contexts::PERSON_CHANGE, &digest.0).unwrap());
    assert!(matches!(
        verifier.offer(&order(delta, &fx.keeper)),
        Err(RosterError::Refused(_))
    ));
}

/// Person and admin approvals use separate signature contexts: a person's
/// signature made under the admin context, or an admin's under the person
/// context, never verifies.
#[test]
fn person_and_admin_approvals_never_cross() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    let (record, secret) = host_of(person.account_id());
    let op = Operation::AddMachine(record);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let mut delta =
        propose_as_person(&verifier.view(), op.clone(), &person, Some(proof.clone())).unwrap();
    let digest = delta.digest();
    delta.approver_sig = Some(PersonSigner::sign(&person, contexts::CHANGE, &digest.0).unwrap());
    assert!(matches!(
        verifier.offer(&order(delta, &fx.keeper)),
        Err(RosterError::Signature(_))
    ));

    // The admin half uses a host of an account with no person key, which an
    // admin may add (D520 keeps admins off a person's own devices).
    let (record, secret) = host_of(AccountId::random().unwrap());
    let op = Operation::AddMachine(record);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let mut delta = propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap();
    let digest = delta.digest();
    delta.approver_sig = Some(
        infraternal_roster::AdminSigner::sign(&fx.admin, contexts::PERSON_CHANGE, &digest.0)
            .unwrap(),
    );
    assert!(matches!(
        verifier.offer(&order(delta, &fx.keeper)),
        Err(RosterError::Signature(_))
    ));
}

/// Once an admin removes a person, that person's signature approves nothing,
/// and the same holds after their account is removed.
#[test]
fn a_removed_person_approves_nothing() {
    for removal in [Operation::RemovePerson, Operation::RemoveAccount] {
        let fx = Fixture::new();
        let (mut verifier, person) = with_person(&fx);
        let (record, secret) = host_of(person.account_id());
        let op = Operation::AddMachine(record);
        let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
        let change = plain_change(&fx, &verifier.view(), removal(person.account_id()));
        verifier.offer(&change).unwrap();

        assert!(matches!(
            propose_as_person(&verifier.view(), op.clone(), &person, Some(proof.clone())),
            Err(RosterError::Signature(_))
        ));
        // Built by hand on the new head with the old key: still refused.
        let mut delta = propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap();
        delta.approver = Some(Approver::Person(person.account_id()));
        let digest = delta.digest();
        delta.approver_sig =
            Some(PersonSigner::sign(&person, contexts::PERSON_CHANGE, &digest.0).unwrap());
        assert!(matches!(
            verifier.offer(&order(delta, &fx.keeper)),
            Err(RosterError::Signature(_))
        ));
    }
}

/// An approver is part of the generation ID: swapping a person approver for
/// another account's changes the digest, so a signature never moves between
/// approvers.
#[test]
fn the_approver_is_bound_into_the_change_id() {
    let fx = Fixture::new();
    let (verifier, person) = with_person(&fx);
    let (record, secret) = host_of(person.account_id());
    let op = Operation::AddMachine(record);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let delta = propose_as_person(&verifier.view(), op, &person, Some(proof)).unwrap();
    let mut moved = delta.clone();
    moved.approver = Some(Approver::Person(AccountId::random().unwrap()));
    assert_ne!(delta.digest(), moved.digest());
    let mut as_admin = delta.clone();
    as_admin.approver = Some(Approver::Admin(fx.admin.record().admin_id));
    assert_ne!(delta.digest(), as_admin.digest());
    // And the encoding round-trips the person approver.
    let bytes = order(delta.clone(), &fx.keeper);
    assert_eq!(
        Delta::from_bytes(&bytes).unwrap().approver,
        Some(Approver::Person(person.account_id()))
    );
}

/// Tags are access rules, and D491 Q4 has only an admin device sign rule and
/// tag changes; mesh addresses are assigned, never chosen by the host. So a
/// person may add their own host only with neither (review of a4855b5c7f).
#[test]
fn a_person_never_sets_tags_or_mesh_addresses() {
    let fx = Fixture::new();
    let (verifier, person) = with_person(&fx);
    let tagged = |record: &mut infraternal_roster::MachineRecord| {
        record.tags = vec![infraternal_roster::TagId([7; 16])];
    };
    let v4 = |record: &mut infraternal_roster::MachineRecord| {
        record.mesh_v4 = Some([100, 80, 0, 1]);
    };
    let v6 = |record: &mut infraternal_roster::MachineRecord| {
        record.mesh_v6 = Some([0xfd; 16]);
    };
    for change in [
        &tagged as &dyn Fn(&mut infraternal_roster::MachineRecord),
        &v4,
        &v6,
    ] {
        let (mut record, secret) = host_of(person.account_id());
        change(&mut record);
        let op = Operation::AddMachine(record.clone());
        let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
        assert!(matches!(
            propose_as_person(&verifier.view(), op.clone(), &person, Some(proof.clone())),
            Err(RosterError::Refused(_))
        ));
        // Nor may an admin add it for the person: their device needs their
        // own approval (D520, #951).
        assert!(matches!(
            propose(&verifier.view(), op, &fx.admin, Some(proof)),
            Err(RosterError::Refused(_))
        ));
    }
}

/// A person key that counts its signatures, to prove a refused proposal is
/// never put in front of the person (a passkey prompt) at all.
struct CountingPerson {
    /// The real key.
    inner: LocalPersonKey,
    /// Signatures asked for.
    asked: std::cell::Cell<u32>,
}

impl PersonSigner for CountingPerson {
    fn account_id(&self) -> AccountId {
        self.inner.account_id()
    }

    fn public_key(&self) -> infraternal_roster::CompositeKey {
        self.inner.public_key()
    }

    fn sign(
        &self,
        context: &str,
        message: &[u8],
    ) -> Result<infraternal_roster::object::RawSignature, infraternal_roster::SignError> {
        self.asked.set(self.asked.get() + 1);
        PersonSigner::sign(&self.inner, context, message)
    }
}

/// A proposal the roster would refuse is never signed: not for another
/// account's host, not with tags, not with a retired key.
#[test]
fn a_refused_proposal_is_never_signed() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    let counting = CountingPerson {
        inner: person,
        asked: std::cell::Cell::new(0),
    };
    let (theirs, secret) = host_of(AccountId::random().unwrap());
    let op = Operation::AddMachine(theirs);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(propose_as_person(&verifier.view(), op, &counting, Some(proof)).is_err());

    let (mut tagged, secret) = host_of(counting.account_id());
    tagged.tags = vec![infraternal_roster::TagId([7; 16])];
    let op = Operation::AddMachine(tagged);
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    assert!(propose_as_person(&verifier.view(), op, &counting, Some(proof)).is_err());

    // A host key that was removed, offered again.
    let (record, secret) = host_of(counting.account_id());
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let change = order(
        propose_as_person(&verifier.view(), op.clone(), &counting, Some(proof.clone())).unwrap(),
        &fx.keeper,
    );
    verifier.offer(&change).unwrap();
    let removal = propose_as_person(
        &verifier.view(),
        Operation::RemoveMachine(record.installation_id),
        &counting,
        None,
    )
    .unwrap();
    verifier.offer(&order(removal, &fx.keeper)).unwrap();
    let before = counting.asked.get();
    assert!(propose_as_person(&verifier.view(), op, &counting, Some(proof)).is_err());
    assert_eq!(counting.asked.get(), before);
    assert_eq!(before, 2);
}

/// Each change a person approves is counted against that person, in the
/// roster itself, so every peer refuses the same change at the limit. An
/// admin's changes to the same host are not counted.
#[test]
fn a_persons_changes_are_counted_and_survive_a_checkpoint() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    let account = person.account_id();
    assert_eq!(verifier.view().person_changes(&account), Some(0));
    let (record, secret) = host_of(account);
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let change = order(
        propose_as_person(&verifier.view(), op, &person, Some(proof)).unwrap(),
        &fx.keeper,
    );
    verifier.offer(&change).unwrap();
    assert_eq!(verifier.view().person_changes(&account), Some(1));
    let removal = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveMachine(record.installation_id),
    );
    verifier.offer(&removal).unwrap();
    assert_eq!(verifier.view().person_changes(&account), Some(1));
    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    assert_eq!(reloaded.view().person_changes(&account), Some(1));
    const { assert!(infraternal_roster::limits::MAX_PERSON_HOST_CHANGES >= 256) };
}

// ---------------------------------------------------------------------------
// An admin never takes over another account (#976, #951 A4′)

/// An admin-approved `AddPerson` for `person`, proved by the person's key:
/// the proposal, or the builder's refusal.
fn propose_add_person(
    fx: &Fixture,
    state: &RosterState,
    person: &LocalPersonKey,
) -> Result<Delta, RosterError> {
    let op = Operation::AddPerson(person.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof = PersonSigner::sign(person, contexts::PERSON_POSSESSION, &statement.0).unwrap();
    propose(state, op, &fx.admin, Some(proof))
}

/// An admin-approved `AddAdmin` of a fresh admin key on `account`, proved by
/// that key: the proposal, or the builder's refusal.
fn propose_add_admin(
    fx: &Fixture,
    state: &RosterState,
    account: AccountId,
) -> Result<Delta, RosterError> {
    let key = LocalAdminKey::generate(account).unwrap();
    let op = Operation::AddAdmin(key.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof =
        infraternal_roster::AdminSigner::sign(&key, contexts::ADMIN_POSSESSION, &statement.0)
            .unwrap();
    propose(state, op, &fx.admin, Some(proof))
}

/// The admin adds a device for `owner` (an account with no person key) and
/// returns its record.
fn admin_adds_device(
    fx: &Fixture,
    verifier: &mut Verifier,
    owner: AccountId,
) -> infraternal_roster::MachineRecord {
    let (mut record, secret) = machine(vec![]);
    record.owner = owner;
    let change = add_machine_change(fx, &verifier.view(), &record, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    record
}

/// The person adds a device of their own and returns its record.
fn person_adds_device(
    fx: &Fixture,
    verifier: &mut Verifier,
    person: &LocalPersonKey,
) -> infraternal_roster::MachineRecord {
    let (record, secret) = host_of(person.account_id());
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let change = order(
        propose_as_person(&verifier.view(), op, person, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    record
}

/// Remove `id` with an admin's approval (removal stays open to admins).
fn admin_removes(fx: &Fixture, verifier: &mut Verifier, id: infraternal_roster::InstallationId) {
    let change = plain_change(fx, &verifier.view(), Operation::RemoveMachine(id));
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
}

/// An ordered change of `op` on `state`'s head, signed by `admin` and the
/// keeper without asking the builder, which would refuse it first; see
/// [`common::hand_signed_by`].
fn hand_signed(
    fx: &Fixture,
    state: &RosterState,
    op: Operation,
    subject_sig: Option<infraternal_roster::object::RawSignature>,
    admin: &LocalAdminKey,
) -> Vec<u8> {
    use infraternal_roster::AdminSigner as _;
    common::hand_signed_by(
        fx,
        state,
        op,
        subject_sig,
        Approver::Admin(admin.admin_id()),
        |context, digest| admin.sign(context, digest).unwrap(),
    )
}

/// The possession proof `key` gives for adding itself as an admin key.
fn admin_proof(fx: &Fixture, key: &LocalAdminKey) -> infraternal_roster::object::RawSignature {
    let op = Operation::AddAdmin(key.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    infraternal_roster::AdminSigner::sign(key, contexts::ADMIN_POSSESSION, &statement.0).unwrap()
}

/// The possession proof `key` gives for adding itself as a person key.
fn person_proof(fx: &Fixture, key: &LocalPersonKey) -> infraternal_roster::object::RawSignature {
    let op = Operation::AddPerson(key.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    PersonSigner::sign(key, contexts::PERSON_POSSESSION, &statement.0).unwrap()
}

/// `approver` adds a fresh admin key on a fresh account and returns it.
fn add_admin_account(
    fx: &Fixture,
    verifier: &mut Verifier,
    approver: &LocalAdminKey,
) -> LocalAdminKey {
    let key = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let op = Operation::AddAdmin(key.record());
    let proof = admin_proof(fx, &key);
    let change = order(
        propose(&verifier.view(), op, approver, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    key
}

/// `admin` adds a device to its own account and returns its record.
fn admin_adds_own_device(
    fx: &Fixture,
    verifier: &mut Verifier,
    admin: &LocalAdminKey,
) -> infraternal_roster::MachineRecord {
    let (mut record, secret) = machine(vec![]);
    record.owner = admin.record().account_id;
    let op = Operation::AddMachine(record.clone());
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let change = order(
        propose(&verifier.view(), op, admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    record
}

/// Whether `admin` may re-key `device` on `verifier`'s head: asked of the
/// builder, and offered hand-signed to a clone of the verifier. The two
/// must agree.
fn may_rekey(
    fx: &Fixture,
    verifier: &Verifier,
    admin: &LocalAdminKey,
    device: &infraternal_roster::MachineRecord,
) -> bool {
    let (fresh, secret) = machine(vec![]);
    let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
        installation_id: device.installation_id,
        identity_key: fresh.identity_key,
        wireguard_key: fresh.wireguard_key,
    });
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let built = propose(&verifier.view(), op.clone(), admin, Some(proof.clone())).is_ok();
    let forged = hand_signed(fx, &verifier.view(), op, Some(proof), admin);
    let offered = verifier.clone().offer(&forged).is_ok();
    assert_eq!(built, offered, "builder and verifier disagree");
    offered
}

/// The takeover #976 describes cannot happen. The admin removes Mira's
/// account and her kept devices move to the removing admin (D531). Adding her
/// account back under a key the admin holds is allowed, but that key owns
/// nothing: not her old devices, and no right to re-key them.
#[test]
fn a_removed_person_comes_back_with_none_of_their_old_devices() {
    let fx = Fixture::new();
    let (mut verifier, mira) = with_person(&fx);
    let kept = person_adds_device(&fx, &mut verifier, &mira);
    let change = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveAccount(mira.account_id()),
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    let impostor = LocalPersonKey::generate(mira.account_id()).unwrap();
    let change = order(
        propose_add_person(&fx, &verifier.view(), &impostor).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    let (fresh, secret) = machine(vec![]);
    let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
        installation_id: kept.installation_id,
        identity_key: fresh.identity_key,
        wireguard_key: fresh.wireguard_key,
    });
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    // The impostor signs the re-key by hand, with a valid possession proof
    // and the keeper's order: the verifier refuses it on its own (#951, P1),
    // and the builder agrees.
    let forged = common::hand_signed_by(
        &fx,
        &verifier.view(),
        op.clone(),
        Some(proof.clone()),
        Approver::Person(impostor.account_id()),
        |context, digest| PersonSigner::sign(&impostor, context, digest).unwrap(),
    );
    assert!(matches!(
        verifier.clone().offer(&forged),
        Err(RosterError::Refused(_))
    ));
    assert!(matches!(
        propose_as_person(&verifier.view(), op, &impostor, Some(proof)),
        Err(RosterError::Refused(_))
    ));
    assert!(verifier.halted().is_none());
    assert!(
        verifier
            .view()
            .machines()
            .all(|machine| machine.owner != mira.account_id())
    );
}

/// Edge cases of the `AddPerson` rule, each on its own roster:
/// - only retired devices: allowed, since a retired device can never return;
/// - devices removed just before: refused on the parent that still has the
///   device, allowed on the next one. Each change carries one operation, so
///   there is no batch where both could land together, and a proposal built
///   on the older parent is not ordered after the removal;
/// - the admin's own account: allowed even when it owns devices (the
///   deployment's own hosts belong to the owner).
#[test]
fn add_person_edge_cases() {
    // Only retired devices.
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let account = AccountId::random().unwrap();
    let device = admin_adds_device(&fx, &mut verifier, account);
    admin_removes(&fx, &mut verifier, device.installation_id);
    assert!(verifier.view().is_retired(&device.installation_id));
    let person = LocalPersonKey::generate(account).unwrap();
    let change = order(
        propose_add_person(&fx, &verifier.view(), &person).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    // Devices removed in the very next change.
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let account = AccountId::random().unwrap();
    let device = admin_adds_device(&fx, &mut verifier, account);
    let person = LocalPersonKey::generate(account).unwrap();
    assert!(matches!(
        propose_add_person(&fx, &verifier.view(), &person),
        Err(RosterError::Refused(_))
    ));
    // A hand-built change with the admin's signature is refused by the
    // verifier too, not only by the builder.
    let mut forged = propose_add_person(&fx, &fx.verifier().view(), &person).unwrap();
    forged.header.parent = verifier.view().head();
    forged.header.generation = verifier.view().generation() + 1;
    let digest = forged.digest();
    forged.approver_sig = Some(
        infraternal_roster::AdminSigner::sign(&fx.admin, contexts::CHANGE, &digest.0).unwrap(),
    );
    assert!(matches!(
        verifier.offer(&order(forged, &fx.keeper)),
        Err(RosterError::Refused(_))
    ));
    let before = verifier.view();
    admin_removes(&fx, &mut verifier, device.installation_id);
    // A change signed on the parent that still had the device is stale. It
    // is a second ordered child of that parent, so a verifier records it
    // as fork evidence and halts for good. Offer it to a copy, so the real
    // verifier can still take the next change.
    let mut stale = propose_add_person(&fx, &verifier.view(), &person).unwrap();
    stale.header.parent = before.head();
    stale.header.generation = before.generation() + 1;
    let digest = stale.digest();
    stale.approver_sig = Some(
        infraternal_roster::AdminSigner::sign(&fx.admin, contexts::CHANGE, &digest.0).unwrap(),
    );
    let mut copy = verifier.clone();
    assert!(copy.offer(&order(stale, &fx.keeper)).is_err());
    assert!(verifier.halted().is_none());
    let change = order(
        propose_add_person(&fx, &verifier.view(), &person).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    // The admin's own account, which owns a device.
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let own = fx.admin.record().account_id;
    admin_adds_device(&fx, &mut verifier, own);
    let person = LocalPersonKey::generate(own).unwrap();
    let change = order(
        propose_add_person(&fx, &verifier.view(), &person).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
}

/// An admin key never lands on another person's account. That covers an
/// account with a person key and no devices, and an account with devices
/// and no person key. A fresh account, and a second key on the admin's own
/// account, stay allowed.
#[test]
fn add_admin_edge_cases() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    assert!(
        verifier
            .view()
            .machines()
            .all(|machine| machine.owner != person.account_id())
    );
    assert!(matches!(
        propose_add_admin(&fx, &verifier.view(), person.account_id()),
        Err(RosterError::Refused(_))
    ));

    let devices_only = AccountId::random().unwrap();
    admin_adds_device(&fx, &mut verifier, devices_only);
    assert!(verifier.view().person(&devices_only).is_none());
    assert!(matches!(
        propose_add_admin(&fx, &verifier.view(), devices_only),
        Err(RosterError::Refused(_))
    ));

    for account in [AccountId::random().unwrap(), fx.admin.record().account_id] {
        let change = order(
            propose_add_admin(&fx, &verifier.view(), account).unwrap(),
            &fx.keeper,
        );
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    }
}

/// The verifier, not only the builder, refuses an admin key on another
/// person's account: one with a person key, and one that owns devices but
/// has no person key. Either key would make the admin that account's own
/// admin, free to add and re-key its devices without the person (#951, P1).
/// Each change is signed by hand with a valid possession proof and the
/// keeper's order, and the same hand-signed key on a fresh account verifies,
/// so the refusals come from the rule and not from a bad signature.
#[test]
fn a_hand_signed_admin_key_on_another_persons_account_is_refused() {
    let fx = Fixture::new();
    let (mut verifier, person) = with_person(&fx);
    let devices_only = AccountId::random().unwrap();
    admin_adds_device(&fx, &mut verifier, devices_only);
    assert!(verifier.view().person(&devices_only).is_none());
    assert!(
        verifier
            .view()
            .machines()
            .all(|machine| machine.owner != person.account_id())
    );

    for account in [person.account_id(), devices_only] {
        let planted = LocalAdminKey::generate(account).unwrap();
        let op = Operation::AddAdmin(planted.record());
        let proof = admin_proof(&fx, &planted);
        let forged = hand_signed(
            &fx,
            &verifier.view(),
            op.clone(),
            Some(proof.clone()),
            &fx.admin,
        );
        assert!(matches!(
            verifier.clone().offer(&forged),
            Err(RosterError::Refused(_))
        ));
        assert!(matches!(
            propose(&verifier.view(), op, &fx.admin, Some(proof)),
            Err(RosterError::Refused(_))
        ));
    }
    assert!(verifier.halted().is_none());

    let fresh = LocalAdminKey::generate(AccountId::random().unwrap()).unwrap();
    let op = Operation::AddAdmin(fresh.record());
    let proof = admin_proof(&fx, &fresh);
    let forged = hand_signed(&fx, &verifier.view(), op, Some(proof), &fx.admin);
    assert_eq!(verifier.offer(&forged).unwrap(), Offer::Applied);
}

// ---------------------------------------------------------------------------
// Kept devices go to the removing admin (D531, #951 A4″)

/// When an admin removes a person's account, the person's live devices move
/// to that admin's account. Retired devices and other accounts' devices keep
/// their owner, the move survives a checkpoint, and the new owner may re-key
/// a moved device as its own.
#[test]
fn kept_devices_go_to_the_removing_admin() {
    let fx = Fixture::new();
    let admin_account = fx.admin.record().account_id;
    let (mut verifier, mira) = with_person(&fx);
    let live = person_adds_device(&fx, &mut verifier, &mira);
    let gone = person_adds_device(&fx, &mut verifier, &mira);
    admin_removes(&fx, &mut verifier, gone.installation_id);
    let stranger = AccountId::random().unwrap();
    let other = admin_adds_device(&fx, &mut verifier, stranger);

    let change = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveAccount(mira.account_id()),
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    let (bytes, pin) = verifier.checkpoint();
    let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
    for view in [verifier.view(), reloaded.view()] {
        assert_eq!(
            view.machine(&live.installation_id).unwrap().owner,
            admin_account
        );
        assert_eq!(
            view.machine(&other.installation_id).unwrap().owner,
            stranger
        );
        assert!(view.machine(&gone.installation_id).is_none());
        assert!(view.is_retired(&gone.installation_id));
    }

    let (fresh, secret) = machine(vec![]);
    let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
        installation_id: live.installation_id,
        identity_key: fresh.identity_key.clone(),
        wireguard_key: fresh.wireguard_key,
    });
    let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
    let change = order(
        propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(
        verifier
            .view()
            .authorizes(&live.installation_id, &fresh.identity_key)
    );
}

/// An admin removing their own person key moves nothing: the devices stay
/// with that account, which keeps its admin key. Removing their own whole
/// account is refused while it owns devices, since there is no one to hand
/// them to (#951), and allowed once they are gone.
#[test]
fn removing_your_own_account_moves_nothing() {
    // The admin's own person key.
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let own = fx.admin.record().account_id;
    let me = LocalPersonKey::generate(own).unwrap();
    verifier
        .offer(&add_person_change(&fx, &verifier.view(), &me))
        .unwrap();
    let device = person_adds_device(&fx, &mut verifier, &me);
    let change = plain_change(&fx, &verifier.view(), Operation::RemovePerson(own));
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert_eq!(
        verifier
            .view()
            .machine(&device.installation_id)
            .unwrap()
            .owner,
        own
    );

    // The admin's whole account, with a second admin left to run the roster.
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let own = fx.admin.record().account_id;
    let device = admin_adds_device(&fx, &mut verifier, own);
    let change = order(
        propose_add_admin(&fx, &verifier.view(), AccountId::random().unwrap()).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    assert!(matches!(
        propose(
            &verifier.view(),
            Operation::RemoveAccount(own),
            &fx.admin,
            None
        ),
        Err(RosterError::Refused(_))
    ));
    let forged = hand_signed(
        &fx,
        &verifier.view(),
        Operation::RemoveAccount(own),
        None,
        &fx.admin,
    );
    assert!(matches!(
        verifier.clone().offer(&forged),
        Err(RosterError::Refused(_))
    ));
    admin_removes(&fx, &mut verifier, device.installation_id);
    let change = plain_change(&fx, &verifier.view(), Operation::RemoveAccount(own));
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
}

// ---------------------------------------------------------------------------
// Only the owning account re-keys an admin's devices (optional, for kayg)

/// A device owned by an account with a live admin key is added and re-keyed
/// only by an admin of that account. Another admin may still remove it.
#[test]
fn only_the_owning_admin_adds_or_rekeys_an_admins_device() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let yara_account = AccountId::random().unwrap();
    let yara = LocalAdminKey::generate(yara_account).unwrap();
    let op = Operation::AddAdmin(yara.record());
    let statement = possession_statement(&fx.deployment, &op).unwrap();
    let proof =
        infraternal_roster::AdminSigner::sign(&yara, contexts::ADMIN_POSSESSION, &statement.0)
            .unwrap();
    let change = order(
        propose(&verifier.view(), op, &fx.admin, Some(proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    // The fixture's admin cannot add a device to Yara's account; Yara can.
    let (mut device, secret) = machine(vec![]);
    device.owner = yara_account;
    let add = Operation::AddMachine(device.clone());
    let add_proof = prove_possession(&fx.deployment, &add, &secret).unwrap();
    assert!(matches!(
        propose(
            &verifier.view(),
            add.clone(),
            &fx.admin,
            Some(add_proof.clone())
        ),
        Err(RosterError::Refused(_))
    ));
    let change = order(
        propose(&verifier.view(), add, &yara, Some(add_proof)).unwrap(),
        &fx.keeper,
    );
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

    // Each admin re-keys only their own account's devices.
    let own = admin_adds_device(&fx, &mut verifier, fx.admin.record().account_id);
    for (target, stranger, owner) in [(&device, &fx.admin, &yara), (&own, &yara, &fx.admin)] {
        let (fresh, secret) = machine(vec![]);
        let op = Operation::ReplaceMachineKey(MachineKeyReplacement {
            installation_id: target.installation_id,
            identity_key: fresh.identity_key,
            wireguard_key: fresh.wireguard_key,
        });
        let proof = prove_possession(&fx.deployment, &op, &secret).unwrap();
        assert!(matches!(
            propose(&verifier.view(), op.clone(), stranger, Some(proof.clone())),
            Err(RosterError::Refused(_))
        ));
        let change = order(
            propose(&verifier.view(), op, owner, Some(proof)).unwrap(),
            &fx.keeper,
        );
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    }

    // Removal stays open to any admin.
    admin_removes(&fx, &mut verifier, device.installation_id);
}

// ---------------------------------------------------------------------------
// No admin takes over another admin's account (#951)

/// An admin never plants a key on another admin's account, even one with no
/// devices and no person key yet. A planted key would act as that account
/// once it enrols or keeps a device. The account's own admin adds both kinds
/// of key there. Each refusal holds at the verifier, not only in the builder.
#[test]
fn no_admin_plants_a_key_on_another_admins_account() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let bea = add_admin_account(&fx, &mut verifier, &fx.admin);
    let account = bea.record().account_id;
    assert!(verifier.view().machines().all(|m| m.owner != account));
    assert!(verifier.view().person(&account).is_none());

    let planted_admin = LocalAdminKey::generate(account).unwrap();
    let planted_person = LocalPersonKey::generate(account).unwrap();
    let plants = [
        (
            Operation::AddAdmin(planted_admin.record()),
            admin_proof(&fx, &planted_admin),
        ),
        (
            Operation::AddPerson(planted_person.record()),
            person_proof(&fx, &planted_person),
        ),
    ];
    for (op, proof) in &plants {
        assert!(matches!(
            propose(&verifier.view(), op.clone(), &fx.admin, Some(proof.clone())),
            Err(RosterError::Refused(_))
        ));
        let forged = hand_signed(
            &fx,
            &verifier.view(),
            op.clone(),
            Some(proof.clone()),
            &fx.admin,
        );
        assert!(matches!(
            verifier.clone().offer(&forged),
            Err(RosterError::Refused(_))
        ));
    }
    assert!(verifier.halted().is_none());

    // The account's own admin adds them.
    for (op, proof) in plants {
        let change = order(
            propose(&verifier.view(), op, &bea, Some(proof)).unwrap(),
            &fx.keeper,
        );
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    }
}

/// Removing one key of an account whose other key stays moves none of its
/// devices. Bea holds an admin key and a person key; another admin removes
/// either one, and Bea's devices stay hers, out of reach of every other
/// admin's re-key, while Bea can still re-key them.
#[test]
fn removing_one_key_of_an_account_moves_none_of_its_devices() {
    for remove_person in [true, false] {
        let fx = Fixture::new();
        let mut verifier = fx.verifier();
        let bea = add_admin_account(&fx, &mut verifier, &fx.admin);
        let cleo = add_admin_account(&fx, &mut verifier, &fx.admin);
        let account = bea.record().account_id;
        let person = LocalPersonKey::generate(account).unwrap();
        let change = order(
            propose(
                &verifier.view(),
                Operation::AddPerson(person.record()),
                &bea,
                Some(person_proof(&fx, &person)),
            )
            .unwrap(),
            &fx.keeper,
        );
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
        let device = admin_adds_own_device(&fx, &mut verifier, &bea);

        let removal = if remove_person {
            Operation::RemovePerson(account)
        } else {
            Operation::RemoveAdmin(bea.record().admin_id)
        };
        let change = plain_change(&fx, &verifier.view(), removal);
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);

        let (bytes, pin) = verifier.checkpoint();
        let reloaded = Verifier::from_checkpoint(&bytes, &pin).unwrap();
        for view in [verifier.view(), reloaded.view()] {
            assert_eq!(
                view.machine(&device.installation_id).unwrap().owner,
                account
            );
        }
        assert!(!may_rekey(&fx, &verifier, &fx.admin, &device));
        assert!(!may_rekey(&fx, &verifier, &cleo, &device));
        if remove_person {
            assert!(may_rekey(&fx, &verifier, &bea, &device));
        }
    }
}

/// No removal leaves live devices under an account with no key, where any
/// admin could re-key them. With three admins and Bea's devices on an
/// account whose only key is her admin key:
/// - another admin removing that key alone is refused;
/// - Bea removing her own key or her own account is refused;
/// - a person-only account's person key alone is refused the same way;
/// - removing Bea's whole account hands her devices to the removing admin
///   (D531), and the third admin still cannot re-key them.
#[test]
fn no_removal_leaves_devices_with_no_key() {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let bea = add_admin_account(&fx, &mut verifier, &fx.admin);
    let cleo = add_admin_account(&fx, &mut verifier, &fx.admin);
    let account = bea.record().account_id;
    let device = admin_adds_own_device(&fx, &mut verifier, &bea);
    let mira = LocalPersonKey::generate(AccountId::random().unwrap()).unwrap();
    let change = add_person_change(&fx, &verifier.view(), &mira);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    let miras = person_adds_device(&fx, &mut verifier, &mira);

    let refused = [
        (Operation::RemoveAdmin(bea.record().admin_id), &fx.admin),
        (Operation::RemoveAdmin(bea.record().admin_id), &bea),
        (Operation::RemoveAccount(account), &bea),
        (Operation::RemovePerson(mira.account_id()), &fx.admin),
    ];
    for (op, admin) in refused {
        assert!(matches!(
            propose(&verifier.view(), op.clone(), admin, None),
            Err(RosterError::Refused(_))
        ));
        let forged = hand_signed(&fx, &verifier.view(), op, None, admin);
        assert!(matches!(
            verifier.clone().offer(&forged),
            Err(RosterError::Refused(_))
        ));
    }
    assert!(verifier.halted().is_none());

    for removed in [account, mira.account_id()] {
        let change = plain_change(&fx, &verifier.view(), Operation::RemoveAccount(removed));
        assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    }
    let own = fx.admin.record().account_id;
    for kept in [&device, &miras] {
        assert_eq!(
            verifier
                .view()
                .machine(&kept.installation_id)
                .unwrap()
                .owner,
            own
        );
        assert!(!may_rekey(&fx, &verifier, &cleo, kept));
        assert!(may_rekey(&fx, &verifier, &fx.admin, kept));
    }
}

/// A checkpoint pinned under the rules before A4″ never loads: the same
/// signed head now yields a different state (kept devices change owner on
/// removal, a setup claim carries no `WireGuard` key), so the checkpoint
/// digest is versioned and an old pin no longer matches (#951). The
/// checkpoint bytes are the same encoding as before, so
/// a v1 pin over them is exactly what an older peer saved. A trusted replay
/// from genesis rebuilds the state at the same head.
#[test]
fn a_checkpoint_pinned_under_older_rules_is_refused() {
    let fx = Fixture::new();
    let (mut verifier, mira) = with_person(&fx);
    person_adds_device(&fx, &mut verifier, &mira);
    let removal = plain_change(
        &fx,
        &verifier.view(),
        Operation::RemoveAccount(mira.account_id()),
    );
    assert_eq!(verifier.offer(&removal).unwrap(), Offer::Applied);

    let (bytes, pin) = verifier.checkpoint();
    let v1 = infraternal_roster::Pin {
        state_digest: infraternal_roster::Digest::of(
            b"infraternal roster checkpoint digest v1",
            &[&bytes],
        ),
        ..pin
    };
    assert_ne!(v1.state_digest, pin.state_digest);
    assert!(matches!(
        Verifier::from_checkpoint(&bytes, &v1),
        Err(RosterError::PinMismatch)
    ));
    assert!(Verifier::from_checkpoint(&bytes, &pin).is_ok());

    let mut replayed = fx.verifier();
    for change in verifier.changes_for_peer(&replayed.view().head_tuple()) {
        assert_eq!(replayed.offer(&change).unwrap(), Offer::Applied);
    }
    assert_eq!(replayed.view().head(), verifier.view().head());
    assert_eq!(replayed.checkpoint().1, pin);
}
