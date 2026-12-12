//! The production genesis ceremony (#801 U5, lane h): the server offers an
//! inventory and its keeper delegation, the admin's device plans and signs,
//! and the server's keeper countersigns. The server never signs for the
//! admin, and a genesis it alters is refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// Shared roster fixtures for the genesis signing tests.
mod common;

use common::{Fixture, machine};
use infraternal_roster::ceremony::{GenesisOffer, countersign_genesis, sign_offer};
use infraternal_roster::cutover::{GenesisRoles, InventoryEntry, SetAside, prove_for_cutover};
use infraternal_roster::roles::HostRole;
use infraternal_roster::{
    AccountId, LocalAdminKey, MachineKind, MachineRecord, Role, RoleKey, RosterError, Verifier,
};

/// An inventory entry with a valid possession proof for `record`.
fn proven(
    fx: &Fixture,
    record: &MachineRecord,
    secret: &infraternal_sig::SecretKey,
) -> InventoryEntry {
    InventoryEntry {
        proof: Some(prove_for_cutover(&fx.deployment, record, secret).unwrap()),
        record: record.clone(),
        legacy_fingerprint: None,
    }
}

/// An offer with one proven server host (hinted `secrets` and `relay`), one
/// proxy host, and one offline host without a proof.
fn offer(fx: &Fixture, keeper: &RoleKey) -> (GenesisOffer, [MachineRecord; 3]) {
    let (server, server_secret) = machine(Vec::new());
    let (proxy, proxy_secret) = machine(Vec::new());
    let (offline, _) = machine(Vec::new());
    let mut roles = GenesisRoles {
        server_host: Some(server.installation_id),
        ..GenesisRoles::default()
    };
    // The hint reader already lists `secrets` for the server host (K1); the
    // genesis must still give it exactly once.
    assert_eq!(
        roles.carry_named(server.installation_id, ["secrets", "relay"]),
        [] as [&str; 0]
    );
    assert_eq!(
        roles.carry_named(proxy.installation_id, ["credential-proxy"]),
        [] as [&str; 0]
    );
    let offer = GenesisOffer {
        deployment: fx.deployment,
        keeper: keeper.delegation(Role::Keeper, 1),
        inventory: vec![
            proven(fx, &server, &server_secret),
            proven(fx, &proxy, &proxy_secret),
            InventoryEntry {
                record: offline.clone(),
                proof: None,
                legacy_fingerprint: None,
            },
        ],
        roles,
    };
    (offer, [server, proxy, offline])
}

/// The offer survives its wire encoding exactly, and a decoded offer refuses
/// trailing bytes and unknown role tags.
#[test]
fn an_offer_round_trips_and_refuses_junk() {
    let fx = Fixture::new();
    let keeper = RoleKey::generate().unwrap();
    let (offer, _) = offer(&fx, &keeper);
    let bytes = offer.to_bytes();
    let back = GenesisOffer::from_bytes(&bytes).unwrap();
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(back.deployment, offer.deployment);
    assert_eq!(back.inventory.len(), 3);
    assert_eq!(back.roles.server_host, offer.roles.server_host);
    assert_eq!(back.roles.carried, offer.roles.carried);

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(GenesisOffer::from_bytes(&trailing).is_err());
    assert!(GenesisOffer::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(GenesisOffer::from_bytes(b"IGO0").is_err());
}

/// The full ceremony: the device signs the offer it verified, the keeper
/// countersigns, and every verifier accepts the result with the server host
/// holding `secrets` once and its carried roles. The proven remote host and
/// the offline one are both left out (join link §9): remote hosts re-join by
/// link.
#[test]
fn device_signs_and_keeper_countersigns_a_genesis_peers_accept() {
    let fx = Fixture::new();
    let keeper = RoleKey::generate().unwrap();
    let (offer, [server, proxy, offline]) = offer(&fx, &keeper);
    let account = AccountId([7; 16]);
    let admin = LocalAdminKey::generate(account).unwrap();

    let signed = sign_offer(
        GenesisOffer::from_bytes(&offer.to_bytes()).unwrap(),
        &admin,
        admin.record(),
    )
    .unwrap();
    assert_eq!(
        signed.set_aside,
        [
            (proxy.installation_id, SetAside::RemoteHost),
            (offline.installation_id, SetAside::RemoteHost),
        ]
    );
    assert_eq!(signed.roles_left_out, []);

    let countersigned = countersign_genesis(&signed.bytes, &keeper).unwrap();
    assert_eq!(countersigned.pin.digest, signed.pin.digest);
    assert_eq!(countersigned.pin.deployment, fx.deployment);
    let admins: Vec<_> = countersigned.state.admins().collect();
    assert_eq!(admins.len(), 1);
    assert_eq!(admins[0].account_id, account);

    let view = Verifier::from_genesis(&countersigned.genesis, &countersigned.pin)
        .unwrap()
        .view();
    let server_tags = &view.machine(&server.installation_id).unwrap().tags;
    let mut expected = vec![HostRole::Relay.tag(), HostRole::Secrets.tag()];
    expected.sort();
    assert_eq!(server_tags, &expected);
    assert!(view.machine(&proxy.installation_id).is_none());
    assert!(view.machine(&offline.installation_id).is_none());
    assert_eq!(view.machines().count(), 1);
}

/// Join link §9: whatever the server offers, the genesis holds only the
/// server's own host. A proven remote host and a proven `Device` entry are
/// both left out, and neither gets its carried roles.
#[test]
fn genesis_leaves_out_a_remote_host_and_a_device_entry() {
    let fx = Fixture::new();
    let keeper = RoleKey::generate().unwrap();
    let (mut offer, [server, proxy, _]) = offer(&fx, &keeper);
    let (mut device, device_secret) = machine(Vec::new());
    device.kind = MachineKind::Device;
    offer.inventory.truncate(2);
    offer.inventory.push(proven(&fx, &device, &device_secret));
    assert_eq!(
        offer.roles.carry_named(device.installation_id, ["relay"]),
        [] as [&str; 0]
    );
    let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();

    let signed = sign_offer(offer, &admin, admin.record()).unwrap();
    assert_eq!(
        signed.set_aside,
        [
            (proxy.installation_id, SetAside::RemoteHost),
            (device.installation_id, SetAside::NotAHost),
        ]
    );
    let countersigned = countersign_genesis(&signed.bytes, &keeper).unwrap();
    let view = Verifier::from_genesis(&countersigned.genesis, &countersigned.pin)
        .unwrap()
        .view();
    assert!(view.machine(&server.installation_id).is_some());
    assert!(view.machine(&proxy.installation_id).is_none());
    assert!(view.machine(&device.installation_id).is_none());
    assert_eq!(view.machines().count(), 1);
}

/// An offer that names a `Device` entry as the server's host is refused (K1):
/// only a host can be the server's host.
#[test]
fn device_refuses_a_device_entry_named_as_the_server_host() {
    let fx = Fixture::new();
    let keeper = RoleKey::generate().unwrap();
    let (mut device, device_secret) = machine(Vec::new());
    device.kind = MachineKind::Device;
    let offer = GenesisOffer {
        deployment: fx.deployment,
        keeper: keeper.delegation(Role::Keeper, 1),
        inventory: vec![proven(&fx, &device, &device_secret)],
        roles: GenesisRoles {
            server_host: Some(device.installation_id),
            ..GenesisRoles::default()
        },
    };
    let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();
    assert!(matches!(
        sign_offer(offer, &admin, admin.record()),
        Err(RosterError::Refused(_))
    ));
}

/// The keeper countersigns only a genesis naming its own key, with every admin
/// signature valid; a flipped byte anywhere is refused.
#[test]
fn keeper_refuses_another_keeper_and_altered_bytes() {
    let fx = Fixture::new();
    let keeper = RoleKey::generate().unwrap();
    let (offer, _) = offer(&fx, &keeper);
    let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();
    let signed = sign_offer(offer, &admin, admin.record()).unwrap();

    let other = RoleKey::generate().unwrap();
    assert!(matches!(
        countersign_genesis(&signed.bytes, &other),
        Err(RosterError::Signature(_))
    ));

    for at in [10, signed.bytes.len() / 2, signed.bytes.len() - 1] {
        let mut altered = signed.bytes.clone();
        altered[at] ^= 1;
        assert!(countersign_genesis(&altered, &keeper).is_err(), "byte {at}");
    }
    assert!(countersign_genesis(&signed.bytes[..100], &keeper).is_err());
}

/// The device refuses to sign when its admin record is not the signer's key,
/// so a confused caller cannot produce a genesis its own key does not back.
#[test]
fn device_refuses_an_admin_record_of_another_key() {
    let fx = Fixture::new();
    let keeper = RoleKey::generate().unwrap();
    let (offer, _) = offer(&fx, &keeper);
    let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();
    let other = LocalAdminKey::generate(AccountId([7; 16])).unwrap();
    assert!(sign_offer(offer, &admin, other.record()).is_err());
}

/// The server's own host must be in genesis (K1: it is the default Secrets host). An offer whose
/// server host has no valid proof is refused on the device instead of signing a genesis without
/// it, and so is an offer that names no server host at all.
#[test]
fn device_refuses_a_genesis_without_the_server_host() {
    let fx = Fixture::new();
    let keeper = RoleKey::generate().unwrap();
    let admin = LocalAdminKey::generate(AccountId([7; 16])).unwrap();

    let (mut without_proof, _) = offer(&fx, &keeper);
    without_proof.inventory[0].proof = None;
    assert!(matches!(
        sign_offer(without_proof, &admin, admin.record()),
        Err(RosterError::Refused(_))
    ));

    let (mut without_server, _) = offer(&fx, &keeper);
    without_server.roles.server_host = None;
    assert!(matches!(
        sign_offer(without_server, &admin, admin.record()),
        Err(RosterError::Refused(_))
    ));
}
