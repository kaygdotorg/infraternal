//! Role tags at the production genesis (#801 U5 §6): today's roles move over
//! silently (owner G6), genesis never gives `secrets` (D537 Q3, #1134), and the
//! result is a genesis every verifier accepts.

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

/// The server host keeps the roles it already had and gets no `secrets`; a
/// carried role lands on its host; a host set aside gets nothing; and the
/// signed genesis verifies from its pin with those tags.
#[test]
fn genesis_carries_todays_roles_and_gives_the_server_host_no_secrets() {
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
    assert_eq!(roles_of(server_record), [HostRole::Relay]);
    assert_eq!(server_record.identity_key, server.identity_key);
    // The `secrets` role tag, written out so a change to the role tag scheme
    // cannot make this check pass by accident.
    assert!(!server_record.tags.contains(&TagId(
        *b"\x04\x5e\xef\x37\x48\xcf\xfc\x42\x98\xde\x7c\x42\xba\x00\x0a\xf7"
    )));
    assert_eq!(
        roles_of(view.machine(&proxy.installation_id).unwrap()),
        [HostRole::CredentialProxy]
    );
    assert_eq!(view.machine(&untagged.installation_id).unwrap().tags, []);
    assert!(view.machine(&offline.installation_id).is_none());
}

/// A carried `secrets` for the server host (a stale hint) is left out of a
/// clean record, with relay off and with relay carried, and listed for the
/// owner exactly once. Checked on the plan itself, before anything is signed.
#[test]
fn carried_secrets_for_the_server_host_are_left_out() {
    let fx = Fixture::new();
    let cases: [(&[&str], &[HostRole]); 2] = [
        (&["secrets", "secrets"], &[]),
        (&["secrets", "relay"], &[HostRole::Relay]),
    ];
    for (carried, expected) in cases {
        let (server, secret) = machine(Vec::new());
        let mut roles = GenesisRoles {
            server_host: Some(server.installation_id),
            ..GenesisRoles::default()
        };
        assert_eq!(
            roles.carry_named(server.installation_id, carried.iter().copied()),
            [] as [&str; 0]
        );
        let plan =
            plan_genesis_with_roles(fx.deployment, vec![proven(&fx, &server, &secret)], &roles);
        let left: Vec<SetAside> = plan.set_aside.iter().map(|(_, why)| *why).collect();
        assert_eq!(left, [] as [SetAside; 0], "{carried:?}");
        assert_eq!(plan.admitted.len(), 1, "{carried:?}");
        assert_eq!(roles_of(&plan.admitted[0]), expected, "{carried:?}");
        assert_eq!(
            plan.roles_left_out,
            [(server.installation_id, HostRole::Secrets)],
            "{carried:?}"
        );
    }
}

/// A server host whose own proven record already holds `secrets` is set aside,
/// with relay off and with relay carried, and its record is left exactly as
/// proven: genesis never strips a tag the possession proof covers.
#[test]
fn a_record_that_holds_secrets_is_set_aside_not_edited() {
    let fx = Fixture::new();
    let cases: [&[&str]; 2] = [&[], &["relay"]];
    for carried in cases {
        let (server, secret) = machine(vec![HostRole::Secrets.tag()]);
        let mut roles = GenesisRoles {
            server_host: Some(server.installation_id),
            ..GenesisRoles::default()
        };
        assert_eq!(
            roles.carry_named(server.installation_id, carried.iter().copied()),
            [] as [&str; 0]
        );
        let plan =
            plan_genesis_with_roles(fx.deployment, vec![proven(&fx, &server, &secret)], &roles);
        assert_eq!(plan.admitted, [] as [MachineRecord; 0], "{carried:?}");
        assert_eq!(plan.set_aside.len(), 1, "{carried:?}");
        assert_eq!(plan.set_aside[0].1, SetAside::HoldsSecrets, "{carried:?}");
        assert_eq!(
            plan.set_aside[0].0.record, server,
            "{carried:?}: not edited"
        );
        assert_eq!(plan.roles_left_out, [], "{carried:?}");
    }
}

/// Conflict counting still comes first: a clean record and a copy of it that
/// holds `secrets`, both proven for the same installation ID, are both set
/// aside as a conflict in either order. Setting the tagged copy aside first
/// would let the clean copy through alone.
#[test]
fn a_tagged_copy_still_conflicts_with_a_clean_copy() {
    let fx = Fixture::new();
    let (clean, secret) = machine(Vec::new());
    let tagged = MachineRecord {
        tags: vec![HostRole::Secrets.tag()],
        ..clean.clone()
    };
    let roles = GenesisRoles {
        server_host: Some(clean.installation_id),
        ..GenesisRoles::default()
    };
    for (first, second) in [(&clean, &tagged), (&tagged, &clean)] {
        let inventory = vec![proven(&fx, first, &secret), proven(&fx, second, &secret)];
        let plan = plan_genesis_with_roles(fx.deployment, inventory, &roles);
        assert_eq!(plan.admitted, [] as [MachineRecord; 0]);
        let reasons: Vec<SetAside> = plan.set_aside.iter().map(|(_, why)| *why).collect();
        assert_eq!(reasons, [SetAside::Conflict, SetAside::Conflict]);
    }
}

/// A record already at the tag limit is admitted unchanged, and the role that
/// did not fit is listed for the owner instead of failing the genesis.
#[test]
fn a_role_that_would_pass_the_tag_limit_is_listed_not_forced() {
    let fx = Fixture::new();
    let full: Vec<TagId> = (0..64u8).map(|i| TagId([i; 16])).collect();
    let (server, secret) = machine(full.clone());
    let mut roles = GenesisRoles {
        server_host: Some(server.installation_id),
        ..GenesisRoles::default()
    };
    assert_eq!(
        roles.carry_named(server.installation_id, ["relay"]),
        [] as [&str; 0]
    );
    let plan = plan_genesis_with_roles(fx.deployment, vec![proven(&fx, &server, &secret)], &roles);
    assert_eq!(plan.admitted.len(), 1);
    assert_eq!(plan.admitted[0].tags, full);
    assert_eq!(
        plan.roles_left_out,
        [(server.installation_id, HostRole::Relay)]
    );
}
