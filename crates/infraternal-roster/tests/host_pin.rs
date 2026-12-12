//! A host's own verified roster (U5 S3, #801): admission from an anchor,
//! restart from its store, moving forward on newer changes, and refusing what
//! a hostile server could hand it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// Shared roster fixtures: keys, records and deployments.
mod common;

use common::{Fixture, add_machine_change, junk_signature, machine, plain_change};
use infraternal_roster::object::Delta;
use infraternal_roster::roles::HostRole;
use infraternal_roster::{HostPin, HostPinError, Next, Operation};

/// A private scratch folder, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    /// Make a new private scratch folder for a pin store.
    fn new() -> Self {
        let mut name = [0u8; 8];
        getrandom::fill(&mut name).unwrap();
        let path = std::env::temp_dir().join(format!("host-pin-{}", u64::from_le_bytes(name)));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A deployment where `host` was admitted with the relay role, plus one other
/// host: the genesis, the two ordered changes and the host's record.
struct Admitted {
    fx: Fixture,
    changes: Vec<Vec<u8>>,
    host: infraternal_roster::MachineRecord,
    other: infraternal_roster::MachineRecord,
}

/// A deployment that added two hosts (`host` with the relay tag, and `other`), with the two
/// changes that added them.
fn admitted() -> Admitted {
    let fx = Fixture::new();
    let mut verifier = fx.verifier();
    let (host, host_secret) = machine(vec![HostRole::Relay.tag()]);
    let (other, other_secret) = machine(Vec::new());
    let first = add_machine_change(&fx, &verifier.view(), &host, &host_secret);
    verifier.offer(&first).unwrap();
    let second = add_machine_change(&fx, &verifier.view(), &other, &other_secret);
    verifier.offer(&second).unwrap();
    Admitted {
        fx,
        changes: vec![first, second],
        host,
        other,
    }
}

/// Borrow each change as a byte slice, as `HostPin` takes them.
fn refs(changes: &[Vec<u8>]) -> Vec<&[u8]> {
    changes.iter().map(Vec::as_slice).collect()
}

/// Admission verifies from the anchor, and the view answers the questions the
/// other U5 lanes ask: own record, own roles, peers by `WireGuard` key.
#[test]
fn admission_verifies_from_the_anchor_and_reads_back() {
    let a = admitted();
    let dir = Scratch::new();
    let pin = HostPin::admit(
        &dir.0,
        a.host.installation_id,
        &a.host.identity_key,
        &a.fx.pin,
        1,
        &a.fx.genesis,
        &refs(&a.changes),
    )
    .unwrap();
    let view = pin.view();
    assert_eq!(view.generation(), 2);
    assert_eq!(view.own_record().unwrap().identity_key, a.host.identity_key);
    assert_eq!(view.own_roles().collect::<Vec<_>>(), [HostRole::Relay]);
    let wg = a.other.wireguard_key.unwrap();
    assert_eq!(
        view.peer_by_wireguard(&wg).unwrap().installation_id,
        a.other.installation_id
    );
    assert!(view.peer_by_wireguard(&[0x77; 32]).is_none());
}

/// A roster that does not list this host with its own key, one below the
/// floor, and one from another genesis are all refused at admission, and
/// nothing is stored.
#[test]
fn admission_refuses_what_a_server_could_substitute() {
    let a = admitted();
    let dir = Scratch::new();
    let (stranger, _) = machine(Vec::new());
    let refused = HostPin::admit(
        &dir.0,
        stranger.installation_id,
        &stranger.identity_key,
        &a.fx.pin,
        0,
        &a.fx.genesis,
        &refs(&a.changes),
    );
    assert!(matches!(refused, Err(HostPinError::NotAMember)));
    // Right ID, someone else's key.
    let refused = HostPin::admit(
        &dir.0,
        a.host.installation_id,
        &stranger.identity_key,
        &a.fx.pin,
        0,
        &a.fx.genesis,
        &refs(&a.changes),
    );
    assert!(matches!(refused, Err(HostPinError::NotAMember)));
    // The server withholds the second change, but the anchor says 2.
    let refused = HostPin::admit(
        &dir.0,
        a.host.installation_id,
        &a.host.identity_key,
        &a.fx.pin,
        2,
        &a.fx.genesis,
        &refs(&a.changes[..1]),
    );
    assert!(matches!(
        refused,
        Err(HostPinError::Rollback { floor: 2, got: 1 })
    ));
    // A genesis the server made itself does not match the anchor.
    let forged = Fixture::new();
    let refused = HostPin::admit(
        &dir.0,
        a.host.installation_id,
        &a.host.identity_key,
        &a.fx.pin,
        0,
        &forged.genesis,
        &[],
    );
    assert!(matches!(refused, Err(HostPinError::Roster(_))));
    assert!(HostPin::load(&dir.0, a.host.installation_id, &a.fx.pin).is_err());
}

/// After a restart the host reads its pin back from disk; a stored roster of
/// another deployment is refused.
#[test]
fn a_restart_reloads_the_same_pin() {
    let a = admitted();
    let dir = Scratch::new();
    let head = HostPin::admit(
        &dir.0,
        a.host.installation_id,
        &a.host.identity_key,
        &a.fx.pin,
        0,
        &a.fx.genesis,
        &refs(&a.changes),
    )
    .unwrap()
    .head();
    let reloaded = HostPin::load(&dir.0, a.host.installation_id, &a.fx.pin).unwrap();
    assert_eq!(reloaded.head(), head);
    let other = Fixture::new();
    assert!(matches!(
        HostPin::load(&dir.0, a.host.installation_id, &other.pin),
        Err(HostPinError::WrongDeployment)
    ));
}

/// Equal heads: nothing to do. A newer generation is verified, stored and
/// published; a removed host leaves the view even though a server may still
/// list it; a change that does not verify moves nothing.
#[test]
fn reconnects_move_forward_only_through_verified_changes() {
    let a = admitted();
    let dir = Scratch::new();
    let mut pin = HostPin::admit(
        &dir.0,
        a.host.installation_id,
        &a.host.identity_key,
        &a.fx.pin,
        0,
        &a.fx.genesis,
        &refs(&a.changes),
    )
    .unwrap();
    assert_eq!(pin.next(&pin.head()), Next::InSync);
    assert!(!pin.apply(&[]).unwrap());
    // Changes the host already has are skipped by digest, not verified again.
    assert!(!pin.apply(&refs(&a.changes)).unwrap());

    let state = pin.view().state.clone();
    let removal = plain_change(
        &a.fx,
        &state,
        Operation::RemoveMachine(a.other.installation_id),
    );
    let mut tampered = Delta::from_bytes(&removal).unwrap();
    tampered.approver_sig = Some(junk_signature());
    assert!(pin.apply(&[&tampered.to_bytes()]).is_err());
    assert_eq!(pin.view().generation(), 2);

    let server_head = {
        let mut verifier =
            infraternal_roster::Verifier::from_genesis(&a.fx.genesis, &a.fx.pin).unwrap();
        for change in &a.changes {
            verifier.offer(change).unwrap();
        }
        verifier.offer(&removal).unwrap();
        verifier.head()
    };
    assert_eq!(pin.next(&server_head), Next::RequestSuffix { after: 2 });
    assert!(pin.apply(&[&removal]).unwrap());
    assert_eq!(pin.head(), server_head);
    let wg = a.other.wireguard_key.unwrap();
    assert!(pin.view().peer_by_wireguard(&wg).is_none());
    // The new generation was stored before it was published.
    let reloaded = HostPin::load(&dir.0, a.host.installation_id, &a.fx.pin).unwrap();
    assert_eq!(reloaded.head(), server_head);
}
