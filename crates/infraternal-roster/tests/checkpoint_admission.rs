//! Host-side checkpoint admission (join link §7 step 4.2, D498, #801): a
//! host joining by link starts from a checkpoint and the pin a valid tag
//! covers, not from genesis.

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, machine};
use infraternal_roster::{Offer, Verifier};

/// A roster with one live host added through the normal change path.
fn with_live_host(fx: &Fixture) -> Verifier {
    let mut verifier = fx.verifier();
    let (record, secret) = machine(vec![]);
    let change = add_machine_change(fx, &verifier.view(), &record, &secret);
    assert_eq!(verifier.offer(&change).unwrap(), Offer::Applied);
    verifier
}

/// A host admits its starting state from a checkpoint and its pin (§7 step
/// 4.2): the store reloads it after a restart and takes the next change,
/// and a checkpoint that does not match the pin leaves the store empty.
#[test]
fn the_pin_store_admits_a_checkpoint() {
    let fx = Fixture::new();
    let mut approver = with_live_host(&fx);
    let (checkpoint, pin) = approver.checkpoint();

    let dir = tempfile::tempdir().unwrap();
    let mut store = infraternal_roster::PinStore::open(dir.path()).unwrap();
    let mut tampered = checkpoint.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(store.admit_checkpoint(&tampered, &pin).is_err());
    let mut other_pin = pin;
    other_pin.generation += 1;
    assert!(store.admit_checkpoint(&checkpoint, &other_pin).is_err());
    assert!(matches!(
        store.load(),
        Err(infraternal_roster::store::StoreError::Empty)
    ));

    let mut admitted = store.admit_checkpoint(&checkpoint, &pin).unwrap();
    assert_eq!(admitted.head(), approver.head());
    let reloaded = store.load().unwrap();
    assert_eq!(reloaded.head(), approver.head());

    let (record, secret) = machine(vec![]);
    let change = add_machine_change(&fx, &approver.view(), &record, &secret);
    assert_eq!(approver.offer(&change).unwrap(), Offer::Applied);
    assert_eq!(store.offer(&mut admitted, &change).unwrap(), Offer::Applied);
    assert_eq!(store.load().unwrap().head(), approver.head());
}
