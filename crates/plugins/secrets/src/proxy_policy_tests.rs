//! Tests for the credential proxy authorization boundary.

use super::*;

/// A selected endpoint must satisfy the grant and the proxy's local review list.
#[test]
fn requires_both_destination_and_method_approval() {
    let grant = test_grant(Some(300));
    let authority = Authority::new();
    let caller = test_program();
    let credential = renew(&authority, &grant, 100).unwrap();
    let reviewed = [Destination {
        method: "GET".into(),
        url: "https://api.example.com/status".into(),
    }];
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &credential,
            &reviewed,
            &reviewed[0],
            101
        ),
        Ok("release")
    );
    let other_host = Destination {
        url: "https://other.example.com/status".into(),
        ..reviewed[0].clone()
    };
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &credential,
            std::slice::from_ref(&other_host),
            &other_host,
            101
        ),
        Err(Refusal::Destination)
    );
    let write = Destination {
        method: "POST".into(),
        ..reviewed[0].clone()
    };
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &credential,
            std::slice::from_ref(&write),
            &write,
            101
        ),
        Err(Refusal::Destination)
    );
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &credential,
            &[],
            &reviewed[0],
            101
        ),
        Err(Refusal::Destination)
    );
}

/// A token can be used only from the authenticated mesh node where it was issued.
#[test]
fn refuses_wrong_node_and_same_node() {
    let grant = test_grant(None);
    let authority = Authority::new();
    let caller = test_program();
    let credential = renew(&authority, &grant, 100).unwrap();
    let reviewed = grant.scope.destinations.clone();
    for node in [grant.scope.proxy_node, 3] {
        assert_eq!(
            authority.authorize(
                &grant,
                peer(node),
                &credential,
                &reviewed,
                &reviewed[0],
                101
            ),
            Err(Refusal::Identity)
        );
    }
    let local_program = Program {
        node: grant.scope.proxy_node,
        ..caller
    };
    let local_grant = Grant {
        scope: GrantScope {
            program: local_program,
            ..grant.scope
        },
        revoked: grant.revoked,
    };
    assert!(matches!(
        authority.renew(&local_grant, peer(local_program.node), &test_key(), 100),
        Err(Refusal::Identity)
    ));
}

/// A different program on the same node cannot renew a grant with its own proof.
#[test]
fn renewal_requires_the_approved_program_key() {
    let authority = Authority::new();
    let enrollment = RenewalKey::generate();
    let wrong_proof = RenewalKey::generate();
    let mut grant = test_grant(None);
    grant.scope.renewal_verifier = enrollment.verifier();
    let caller = peer(test_program().node);
    assert!(matches!(
        authority.renew(&grant, caller, &wrong_proof, 100),
        Err(Refusal::Identity)
    ));
    assert!(authority.renew(&grant, caller, &enrollment, 100).is_ok());
}

/// A second credential proxy node may neither renew nor use a program grant.
#[test]
fn refuses_a_program_node_that_holds_the_proxy_role() {
    let grant = test_grant(None);
    let authority = Authority::new();
    let node = test_program().node;
    let credential = renew(&authority, &grant, 100).unwrap();
    let own_role = MeshPeer {
        node,
        credential_proxy: true,
    };
    assert!(matches!(
        authority.renew(&grant, own_role, &test_key(), 101),
        Err(Refusal::Identity)
    ));
    assert_eq!(
        authority.authorize(
            &grant,
            own_role,
            &credential,
            &grant.scope.destinations,
            &grant.scope.destinations[0],
            101
        ),
        Err(Refusal::Identity)
    );
}

/// An open-ended grant renews short credentials without extending a short grant.
#[test]
fn standing_grants_renew_and_finite_grants_expire() {
    let authority = Authority::new();
    let caller = test_program();
    let mut grant = test_grant(None);
    let reviewed = grant.scope.destinations.clone();
    let first = renew(&authority, &grant, 100).unwrap();
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &first,
            &reviewed,
            &reviewed[0],
            100 + CREDENTIAL_TTL_SECS
        ),
        Err(Refusal::Expired)
    );
    let next = authority
        .renew(&grant, caller, 100 + CREDENTIAL_TTL_SECS)
        .unwrap();
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &next,
            &reviewed,
            &reviewed[0],
            101 + CREDENTIAL_TTL_SECS
        ),
        Ok("release")
    );
    grant.scope.expires_at = Some(120);
    let finite = renew(&authority, &grant, 100).unwrap();
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &finite,
            &reviewed,
            &reviewed[0],
            120
        ),
        Err(Refusal::Expired)
    );
    assert!(matches!(
        renew(&authority, &grant, 120),
        Err(Refusal::Expired)
    ));
}

/// Revocation stops current credentials as well as later renewals.
#[test]
fn revocation_stops_use_and_renewal() {
    let grant = test_grant(None);
    let authority = Authority::new();
    let caller = test_program();
    let reviewed = grant.scope.destinations.clone();
    let credential = renew(&authority, &grant, 100).unwrap();
    grant.revoke();
    assert_eq!(
        authority.authorize(
            &grant,
            peer(caller.node),
            &credential,
            &reviewed,
            &reviewed[0],
            101
        ),
        Err(Refusal::Revoked)
    );
    assert!(matches!(
        renew(&authority, &grant, 101),
        Err(Refusal::Revoked)
    ));
}

/// A credential for one grant cannot open a separate grant with the same program and key.
#[test]
fn credential_cannot_be_reused_on_a_replacement_grant() {
    let grant = test_grant(None);
    let authority = Authority::new();
    let caller = test_program();
    let credential = renew(&authority, &grant, 100).unwrap();
    let replacement = Grant {
        scope: GrantScope {
            id: [3; 16],
            ..grant.scope
        },
        revoked: grant.revoked,
    };
    let reviewed = replacement.scope.destinations.clone();
    assert_eq!(
        authority.authorize(
            &replacement,
            peer(caller.node),
            &credential,
            &reviewed,
            &reviewed[0],
            101
        ),
        Err(Refusal::Credential)
    );
}

/// Build a program identity from a synthetic mesh node and program identifier.
fn test_program() -> Program {
    Program {
        node: 1,
        uid: [1; 16],
    }
}

/// Build a peer that does not hold the credential proxy role.
fn peer(node: u64) -> MeshPeer {
    MeshPeer {
        node,
        credential_proxy: false,
    }
}

/// A fixture-only enrollment key, distinct from any upstream credential.
fn test_key() -> RenewalKey {
    RenewalKey::from_bytes([4; 32])
}

/// Request a credential through the same program proof checked in production.
fn renew(authority: &Authority, grant: &Grant, now: i64) -> Result<Credential, Refusal> {
    authority.renew(grant, peer(test_program().node), &test_key(), now)
}

/// Build a grant for one exact HTTPS URL and method.
fn test_grant(expires_at: Option<i64>) -> Grant {
    Grant::from_approval(GrantScope {
        id: [2; 16],
        proxy_node: 2,
        program: test_program(),
        key_name: "release".into(),
        destinations: vec![Destination {
            method: "GET".into(),
            url: "https://api.example.com/status".into(),
        }],
        expires_at,
        renewal_verifier: test_key().verifier(),
        host_approval: None,
    })
    .unwrap()
}

/// A credential received over the mesh must carry a valid tag and deadline.
#[test]
fn wire_credential_cannot_change_its_authenticated_deadline() {
    let authority = Authority::new();
    let grant = test_grant(None);
    let allowed = &grant.scope.destinations;
    let caller = peer(test_program().node);
    let issued = renew(&authority, &grant, 100).unwrap();
    let wire = issued.encode();
    let decoded = Credential::decode(&wire).unwrap();
    assert_eq!(
        authority.authorize(&grant, caller, &decoded, allowed, &allowed[0], 101),
        Ok("release")
    );

    let changed = Credential {
        expires_at: decoded.expires_at + 1,
        tag: decoded.tag,
    };
    let decoded = Credential::decode(&changed.encode()).unwrap();
    assert_eq!(
        authority.authorize(&grant, caller, &decoded, allowed, &allowed[0], 101),
        Err(Refusal::Credential)
    );
    assert!(matches!(Credential::decode(""), Err(Refusal::Credential)));
}
