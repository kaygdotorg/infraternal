//! The first-anchor record against a real pin store (#897 FA2, contract
//! first-anchor §2): the zero `state_digest` rule holds for the head pins a
//! peer really writes, and an approver that builds its record from its
//! verified head never sends a checkpoint pin by mistake.

#![allow(clippy::unwrap_used)]

/// Shared fixtures: a one-admin genesis, machine keys and keeper signing.
mod common;

use common::{Fixture, add_machine_change, machine};
use infraternal_roster::anchor_record::{AnchorRecord, Refusal};
use infraternal_roster::{Digest, Pin, PinStore};

/// The head pin the store last wrote, read from its file as a peer reloads
/// it: the first [`Pin::BYTES`] of `pin.bin`.
fn stored_head_pin(dir: &std::path::Path) -> Pin {
    let bytes = std::fs::read(dir.join("pin.bin")).unwrap();
    Pin::from_bytes(&bytes[..Pin::BYTES]).unwrap()
}

/// After `record`, the stored head pin has a zero state digest and makes a
/// valid record. After `initialize` or `compact` the stored head pin is the
/// checkpoint pin, whose state digest is not zero: a record from it is
/// refused, and the record from the verifier's head is the right one.
#[test]
fn records_from_real_head_pins_carry_no_state_digest() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let roster = dir.path().join("roster");
    let mut verifier = fx.verifier();
    let mut store = PinStore::open(&roster).unwrap();
    store.initialize(&verifier).unwrap();

    // Right after initialize: the head pin is the checkpoint pin.
    let checkpoint_pin = stored_head_pin(&roster);
    assert_ne!(checkpoint_pin.state_digest, Digest::ZERO);
    assert_eq!(
        AnchorRecord::new(checkpoint_pin, fx.pin.digest),
        Err(Refusal::StateDigestNonzero)
    );
    let from_head = AnchorRecord::from_head(&verifier.head(), fx.pin.digest);
    assert_eq!(from_head.pin().generation, checkpoint_pin.generation);
    assert_eq!(from_head.pin().head, checkpoint_pin.head);
    assert_eq!(from_head.pin().state_digest, Digest::ZERO);

    // Each recorded change writes a head pin with Digest::ZERO.
    for _ in 0..2 {
        let (record, secret) = machine(vec![]);
        let change = add_machine_change(&fx, &verifier.view(), &record, &secret);
        verifier.offer(&change).unwrap();
        store.record(&verifier, &change).unwrap();
        let head_pin = stored_head_pin(&roster);
        assert_eq!(head_pin.state_digest, Digest::ZERO);
        let stored = AnchorRecord::new(head_pin, fx.pin.digest).unwrap();
        assert_eq!(
            stored,
            AnchorRecord::from_head(&verifier.head(), fx.pin.digest)
        );
        assert_eq!(AnchorRecord::from_bytes(&stored.to_bytes()), Ok(stored));
    }

    // Compacting writes the checkpoint pin as the head pin again.
    store.compact(&verifier).unwrap();
    assert_ne!(stored_head_pin(&roster).state_digest, Digest::ZERO);
    assert_eq!(
        AnchorRecord::new(stored_head_pin(&roster), fx.pin.digest),
        Err(Refusal::StateDigestNonzero)
    );
}
