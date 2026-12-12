//! Role tags at the production genesis (#801 U5 §6): the server host's own
//! infraternal agent gets `secrets` (owner K1, #830), today's roles move over
//! silently (owner G6), and the result is a genesis every verifier accepts.

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// Shared roster fixtures: keys, records and deployments.
mod common;

use common::{Fixture, machine};
use infraternal_roster::cutover::{
    GenesisRoles, InventoryEntry, SetAside, plan_genesis_with_roles, prove_for_cutover,
};
use infraternal_roster::roles::HostRole;
use infraternal_roster::{MachineRecord, Role, TagId, Verifier};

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

/// The roles a verified record carries, in tag order.
fn roles_of(record: &MachineRecord) -> Vec<HostRole> {
    record.tags.iter().filter_map(HostRole::from_tag).collect()
}

/// The server host gets `secrets` beside the roles it already had; a carried
/// role lands on its host; a host set aside gets nothing; and the signed
/// genesis verifies from its pin with those tags.
#[test]
fn genesis_gives_the_server_host_secrets_and_carries_todays_roles() {
    let fx = Fixture::new();
    // The server's host asked for relay itself and is listed as a relay today.
    let (server, server_secret) = machine(vec![HostRole::Relay.tag()]);
    let (proxy, proxy_secret) = machine(Vec::new());
    let (untagged, untagged_secret) = machine(Vec::new());
    let (offline, _) = machine(Vec::new());

    let mut roles = GenesisRoles {
        server_host: Some(server.installation_id),
        ..GenesisRoles::default()
    };
    assert_eq!(
        roles.carry_named(server.installation_id, ["relay"]),
        [] as [&str; 0]
    );
    assert_eq!(
        roles.carry_named(proxy.installation_id, ["credential-proxy", "not-a-role"]),
        ["not-a-role"]
    );
    assert_eq!(
        roles.carry_named(offline.installation_id, ["relay"]),
        [] as [&str; 0]
    );

    let inventory = vec![
        proven(&fx, &server, &server_secret),
        proven(&fx, &proxy, &proxy_secret),
        proven(&fx, &untagged, &untagged_secret),
        InventoryEntry {
            record: offline.clone(),
            proof: None,
            legacy_fingerprint: None,
        },
    ];
    let plan = plan_genesis_with_roles(fx.deployment, inventory, &roles);
    assert_eq!(plan.roles_left_out, []);
    assert_eq!(plan.set_aside.len(), 1);
    assert_eq!(plan.set_aside[0].1, SetAside::NoProof);

    let builder = plan
        .builder
        .admin(fx.admin.record())
        .delegation(fx.keeper.delegation(Role::Keeper, 1));
    let pin = builder.pin().unwrap();
    let genesis = builder.sign(&[&fx.admin], &fx.keeper).unwrap().to_bytes();
    let view = Verifier::from_genesis(&genesis, &pin).unwrap().view();

    let server_record = view.machine(&server.installation_id).unwrap();
    let mut expected = vec![HostRole::Relay, HostRole::Secrets];
    expected.sort_by_key(|role| role.tag());
    assert_eq!(roles_of(server_record), expected);
    assert_eq!(server_record.identity_key, server.identity_key);
    assert!(server_record.tags.contains(&TagId(
        *b"\x04\x5e\xef\x37\x48\xcf\xfc\x42\x98\xde\x7c\x42\xba\x00\x0a\xf7"
    )));
    assert_eq!(
        roles_of(view.machine(&proxy.installation_id).unwrap()),
        [HostRole::CredentialProxy]
    );
    assert_eq!(view.machine(&untagged.installation_id).unwrap().tags, []);
    assert!(view.machine(&offline.installation_id).is_none());
}

/// K1 can arrive twice: as the server host and in today's roles (the hint reader lists
/// `secrets` for the server host too). The tag still appears exactly once.
#[test]
fn secrets_for_the_server_host_is_given_once() {
    let fx = Fixture::new();
    let (server, secret) = machine(vec![HostRole::Secrets.tag()]);
    let mut roles = GenesisRoles {
        server_host: Some(server.installation_id),
        ..GenesisRoles::default()
    };
    assert_eq!(
        roles.carry_named(server.installation_id, ["secrets", "relay", "secrets"]),
        [] as [&str; 0]
    );
    let plan = plan_genesis_with_roles(fx.deployment, vec![proven(&fx, &server, &secret)], &roles);
    let tags = &plan.admitted[0].tags;
    let secrets = HostRole::Secrets.tag();
    assert_eq!(tags.iter().filter(|tag| **tag == secrets).count(), 1);
    assert_eq!(tags.len(), 2);
}

/// A record already at the tag limit is admitted unchanged, and the role that
/// did not fit is listed for the owner instead of failing the genesis.
#[test]
fn a_role_that_would_pass_the_tag_limit_is_listed_not_forced() {
    let fx = Fixture::new();
    let full: Vec<TagId> = (0..64u8).map(|i| TagId([i; 16])).collect();
    let (server, secret) = machine(full.clone());
    let roles = GenesisRoles {
        server_host: Some(server.installation_id),
        ..GenesisRoles::default()
    };
    let plan = plan_genesis_with_roles(fx.deployment, vec![proven(&fx, &server, &secret)], &roles);
    assert_eq!(plan.admitted.len(), 1);
    assert_eq!(plan.admitted[0].tags, full);
    assert_eq!(
        plan.roles_left_out,
        [(server.installation_id, HostRole::Secrets)]
    );
}
