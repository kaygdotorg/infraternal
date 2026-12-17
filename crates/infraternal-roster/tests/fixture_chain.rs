//! Positive controls for the `test_support` fixtures (#1134 S0-a): the chain helper gives the
//! same roster as the existing primitives used by hand, and the raw state encoder writes a valid
//! state byte for byte the way the builder and the verifier do.
//!
//! Later bad-input tests trust both tools to change only the field they set, so these tests pin
//! that the tools themselves add nothing and drop nothing.

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, machine};
use infraternal_roster::test_support::{
    RawState, genesis_then_machines, raw_checkpoint, raw_state,
};
use infraternal_roster::{
    AccountId, Checkpoint, Delta, GenesisBuilder, HostRole, LocalAdminKey, Role, TagId, Verifier,
};

/// The helper's generation N equals the one a test builds by hand with `GenesisBuilder`,
/// `add_machine_change` and the verifier: the same genesis pin, the same change digest at every
/// generation, and the same checkpoint bytes and pin at the head. Its genesis holds no machine,
/// and every change adds exactly the next record.
#[test]
fn genesis_then_machines_matches_a_hand_built_state() {
    let fx = Fixture::new();
    // On the heap: three records with their secret keys are over 16 KiB.
    let machines = vec![
        machine(vec![]),
        machine(vec![HostRole::Relay.tag()]),
        machine(vec![TagId([1; 16]), TagId([2; 16])]),
    ];

    let chain = genesis_then_machines(
        fx.deployment,
        &fx.admin,
        &fx.keeper,
        machines
            .iter()
            .map(|(record, secret)| (record.clone(), secret)),
    )
    .unwrap();

    let mut hand = fx.verifier();
    let mut hand_changes = Vec::new();
    for (record, secret) in &machines {
        let change = add_machine_change(&fx, &hand.view(), record, secret);
        hand.offer(&change).unwrap();
        hand_changes.push(change);
    }

    assert_eq!(chain.pin, fx.pin, "the same empty genesis");
    let genesis = Verifier::from_genesis(&chain.genesis, &chain.pin).unwrap();
    assert_eq!(
        genesis.view().machine_count(),
        0,
        "generation zero holds no machine"
    );
    assert_eq!(chain.changes.len(), machines.len());
    for (n, (ours, theirs)) in chain.changes.iter().zip(&hand_changes).enumerate() {
        let ours = Delta::from_bytes(ours).unwrap();
        let theirs = Delta::from_bytes(theirs).unwrap();
        assert_eq!(ours.header.generation, u64::try_from(n).unwrap() + 1);
        assert_eq!(ours.digest(), theirs.digest(), "change {n}");
    }
    assert_eq!(chain.verifier.head(), hand.head());
    assert_eq!(chain.verifier.checkpoint(), hand.checkpoint());
    for (record, _) in &machines {
        assert_eq!(chain.state().machine(&record.installation_id), Some(record));
    }

    // The changes alone, offered to a fresh verifier from the genesis, reach the same head:
    // the suffix a host admits with is complete.
    let mut replay = Verifier::from_genesis(&chain.genesis, &chain.pin).unwrap();
    for change in chain.change_slices() {
        replay.offer(change).unwrap();
    }
    assert_eq!(replay.checkpoint(), hand.checkpoint());
}

/// A valid generation zero encoded field by field verifies exactly like the builder's: the same
/// pin, the same signed bytes and the same state. Two admins check that every admin signs, in
/// the order the fields list them. Then the fields are written out by hand, not copied from a
/// state, and give the same bytes again.
#[test]
fn raw_state_round_trips_a_valid_genesis() {
    let fx = Fixture::new();
    let second = LocalAdminKey::generate(AccountId([0x0b; 16])).unwrap();
    let builder = GenesisBuilder::new(fx.deployment)
        .admin(fx.admin.record())
        .admin(second.record())
        .delegation(fx.keeper.delegation(Role::Keeper, 1));
    let pin = builder.pin().unwrap();
    let built = builder.sign(&[&fx.admin, &second], &fx.keeper).unwrap();
    let built = built.to_bytes();
    let verified = Verifier::from_genesis(&built, &pin).unwrap();

    let fields = RawState::from_state(&verified.view());
    let (raw, raw_pin) = raw_state(&fields, &[&fx.admin, &second], &fx.keeper).unwrap();
    assert_eq!(raw_pin, pin);
    assert_eq!(raw.len(), built.len());
    let signed = built.len() - 3 * infraternal_sig::SIGNATURE_BYTES;
    assert_eq!(raw[..signed], built[..signed], "the same signed part");
    let decoded = Verifier::from_genesis(&raw, &raw_pin).unwrap();
    assert_eq!(decoded.head(), verified.head());
    assert_eq!(decoded.checkpoint(), verified.checkpoint());

    let mut admins = vec![fx.admin.record(), second.record()];
    admins.sort_by_key(|admin| admin.admin_id);
    let by_hand = RawState {
        deployment: fx.deployment,
        last_accepted_at: 0,
        admins,
        delegations: vec![fx.keeper.delegation(Role::Keeper, 1)],
        people: Vec::new(),
        machines: Vec::new(),
        policies: Vec::new(),
        offline_admissions: Vec::new(),
        retired_machines: Vec::new(),
        replaced_machine_keys: Vec::new(),
        retired_policies: Vec::new(),
        retired_admins: Vec::new(),
        retired_delegations: Vec::new(),
        retired_signing_keys: Vec::new(),
    };
    let (raw, raw_pin) = raw_state(&by_hand, &[&second, &fx.admin], &fx.keeper).unwrap();
    assert_eq!(raw_pin, pin);
    assert_eq!(raw[..signed], built[..signed]);
    let decoded = Verifier::from_genesis(&raw, &raw_pin).unwrap();
    assert_eq!(decoded.checkpoint(), verified.checkpoint());
}

/// A valid later state with machines, encoded field by field as a checkpoint, gives exactly the
/// verifier's own checkpoint bytes and pin, and loads to the same state.
#[test]
fn raw_checkpoint_round_trips_a_state_with_machines() {
    let fx = Fixture::new();
    let machines = [machine(vec![]), machine(vec![HostRole::Relay.tag()])];
    let chain = genesis_then_machines(
        fx.deployment,
        &fx.admin,
        &fx.keeper,
        machines
            .iter()
            .map(|(record, secret)| (record.clone(), secret)),
    )
    .unwrap();
    let state = chain.state();

    let fields = RawState::from_state(&state);
    assert_eq!(fields.machines.len(), machines.len());
    let (raw, raw_pin) = raw_checkpoint(&fields, state.generation(), state.head());
    let (expected, expected_pin) = Checkpoint::encode(&state);
    assert_eq!(raw, expected);
    assert_eq!(raw_pin, expected_pin);
    let loaded = Verifier::from_checkpoint(&raw, &raw_pin).unwrap();
    assert_eq!(loaded.head(), chain.verifier.head());
    assert_eq!(loaded.checkpoint(), chain.verifier.checkpoint());
}
