//! A sign-in has a stable id that does not reveal its hash, and the server
//! remembers only the nodes that hold a live permission under it.
use super::*;

/// The id is stable, distinct for distinct sign-ins, and not the hash's bytes.
#[test]
fn a_sign_in_has_a_stable_id_that_is_not_its_hash() {
    let hash = "0123456789abcdef-stored-hash";
    let id = sign_in_id(hash);
    assert_eq!(id, sign_in_id(hash));
    assert_ne!(id, sign_in_id("hash-b"));
    assert_ne!(id.as_bytes(), &hash.as_bytes()[..16]);
}

/// A sign-in's nodes are returned once, and ended permissions are forgotten.
#[test]
fn the_nodes_of_a_sign_in_are_returned_once_and_ended_ones_are_forgotten() {
    let permits = NodePermits::default();
    let (sign_in, first, second, gone) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    permits.record(sign_in, gone, 50, 0);
    permits.record(sign_in, first, 1_000, 100);
    permits.record(sign_in, second, 1_000, 100);
    permits.record(sign_in, first, 2_000, 100);
    let mut nodes = permits.take(sign_in);
    nodes.sort();
    let mut expected = vec![first, second];
    expected.sort();
    assert_eq!(nodes, expected, "the expired node is forgotten");
    assert!(permits.take(sign_in).is_empty(), "returned once");
    assert_eq!(permits.take(Uuid::new_v4()), Vec::<Uuid>::new());
}

/// One sign-in cannot make the server remember more than the bound.
#[test]
fn one_sign_in_is_remembered_for_a_bounded_number_of_nodes() {
    let permits = NodePermits::default();
    let sign_in = Uuid::new_v4();
    for _ in 0..MAX_NODES * 2 {
        permits.record(sign_in, Uuid::new_v4(), 1_000, 0);
    }
    assert_eq!(permits.take(sign_in).len(), MAX_NODES);
}
