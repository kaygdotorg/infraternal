//! Tests for the credential proxy account and grant boundary.

use super::*;

/// A late report or cleanup from an older worker cannot change its replacement's receipt.
#[test]
fn replaced_proxy_worker_cannot_republish_or_clear_readiness() {
    let id = uuid::Uuid::from_bytes([20; 16]);
    let node = u64::MAX;
    let mut previous = ProxyReceipts::default();
    previous.applied(node, 1, Vec::new(), vec![id]);
    assert_eq!(grant_activation(node, id), GrantActivation::Rejected);
    let mut current = ProxyReceipts::default();
    current.applied(node, 1, vec![id], Vec::new());
    previous.applied(node, 2, Vec::new(), vec![id]);
    drop(previous);
    assert_eq!(grant_activation(node, id), GrantActivation::Active);
    drop(current);
    assert_eq!(grant_activation(node, id), GrantActivation::Pending);
}

/// The live grant resolves only the app-approved key.
#[test]
fn credential_resolves_one_key_for_the_named_program() {
    let grant = test_grant(None);
    let authority = Authority::new().unwrap();
    let caller = peer(1);
    let credential = authority.renew(&grant, caller, &test_key(), 100).unwrap();
    assert_eq!(
        authority.authorize(&grant, caller, &credential, 101),
        Ok("release")
    );
    assert_eq!(grant.account().name, "ci-bot");
}

/// A account label must fit safely in the CLI and audit output.
#[test]
fn an_invalid_account_name_cannot_be_approved() {
    let mut scope = test_grant(None).scope;
    scope.account.name = "ci\nbot".to_owned();
    assert!(matches!(
        Grant::from_approval(scope),
        Err(Refusal::Destination)
    ));
}

/// A token can be used only from the authenticated mesh node where it was issued.
#[test]
fn refuses_wrong_node_and_same_node() {
    let grant = test_grant(None);
    let authority = Authority::new().unwrap();
    let credential = authority.renew(&grant, peer(1), &test_key(), 100).unwrap();
    for node in [2, 3] {
        assert_eq!(
            authority.authorize(&grant, peer(node), &credential, 101),
            Err(Refusal::Identity)
        );
    }
    let mut scope = grant.scope;
    scope.account.node = scope.proxy_node;
    assert!(matches!(
        Grant::from_approval(scope),
        Err(Refusal::Identity)
    ));
}

/// A different account on the same node cannot renew a grant with its own proof.
#[test]
fn renewal_requires_the_approved_program_key() {
    let authority = Authority::new().unwrap();
    let enrollment = RenewalKey::generate().unwrap();
    let wrong_proof = RenewalKey::generate().unwrap();
    let mut grant = test_grant(None);
    grant.scope.renewal_verifier = enrollment.verifier();
    let caller = peer(1);
    assert!(matches!(
        authority.renew(&grant, caller, &wrong_proof, 100),
        Err(Refusal::Identity)
    ));
    assert!(authority.renew(&grant, caller, &enrollment, 100).is_ok());
}

/// A second credential proxy node may neither renew nor use a account grant.
#[test]
fn refuses_a_program_node_that_holds_the_proxy_role() {
    let grant = test_grant(None);
    let authority = Authority::new().unwrap();
    let credential = authority.renew(&grant, peer(1), &test_key(), 100).unwrap();
    let own_role = MeshPeer {
        node: 1,
        credential_proxy: true,
    };
    assert!(matches!(
        authority.renew(&grant, own_role, &test_key(), 101),
        Err(Refusal::Identity)
    ));
    assert_eq!(
        authority.authorize(&grant, own_role, &credential, 101),
        Err(Refusal::Identity)
    );
}

/// An open-ended grant renews short credentials without extending a finite grant.
#[test]
fn standing_grants_renew_and_finite_grants_expire() {
    let authority = Authority::new().unwrap();
    let caller = peer(1);
    let grant = test_grant(None);
    let first = authority.renew(&grant, caller, &test_key(), 100).unwrap();
    assert_eq!(
        authority.authorize(&grant, caller, &first, 100 + CREDENTIAL_TTL_SECS),
        Err(Refusal::Expired)
    );
    let next = authority
        .renew(&grant, caller, &test_key(), 100 + CREDENTIAL_TTL_SECS)
        .unwrap();
    assert_eq!(
        authority.authorize(&grant, caller, &next, 101 + CREDENTIAL_TTL_SECS),
        Ok("release")
    );

    let finite_grant = test_grant(Some(120));
    let finite = authority
        .renew(&finite_grant, caller, &test_key(), 100)
        .unwrap();
    assert_eq!(
        authority.authorize(&finite_grant, caller, &finite, 120),
        Err(Refusal::Expired)
    );
    assert!(matches!(
        authority.renew(&finite_grant, caller, &test_key(), 120),
        Err(Refusal::Expired)
    ));
}

/// Revocation stops current credentials as well as later renewals.
#[test]
fn revocation_stops_use_and_renewal() {
    let grant = test_grant(None);
    let authority = Authority::new().unwrap();
    let caller = peer(1);
    let credential = authority.renew(&grant, caller, &test_key(), 100).unwrap();
    grant.revoke();
    assert_eq!(
        authority.authorize(&grant, caller, &credential, 101),
        Err(Refusal::Revoked)
    );
    assert!(matches!(
        authority.renew(&grant, caller, &test_key(), 101),
        Err(Refusal::Revoked)
    ));
}

/// A credential cannot open a replacement grant or a different key.
#[test]
fn credential_cannot_be_reused_on_a_replacement_grant() {
    let grant = test_grant(None);
    let authority = Authority::new().unwrap();
    let caller = peer(1);
    let credential = authority.renew(&grant, caller, &test_key(), 100).unwrap();
    for scope in [
        GrantScope {
            id: [3; 16],
            ..test_grant(None).scope
        },
        GrantScope {
            key_name: "other".into(),
            ..test_grant(None).scope
        },
    ] {
        let replacement = Grant::from_approval(scope).unwrap();
        assert_eq!(
            authority.authorize(&replacement, caller, &credential, 101),
            Err(Refusal::Credential)
        );
    }
}

/// A credential received over the mesh must carry a valid tag and deadline.
#[test]
fn wire_credential_cannot_change_its_authenticated_deadline() {
    let authority = Authority::new().unwrap();
    let grant = test_grant(None);
    let caller = peer(1);
    let issued = authority.renew(&grant, caller, &test_key(), 100).unwrap();
    let wire = issued.encode();
    let decoded = Credential::decode(&wire).unwrap();
    assert_eq!(
        authority.authorize(&grant, caller, &decoded, 101),
        Ok("release")
    );

    let changed = Credential {
        expires_at: decoded.expires_at + 1,
        tag: decoded.tag,
    };
    let decoded = Credential::decode(&changed.encode()).unwrap();
    assert_eq!(
        authority.authorize(&grant, caller, &decoded, 101),
        Err(Refusal::Credential)
    );
    assert!(matches!(Credential::decode(""), Err(Refusal::Credential)));
}

/// Build an authenticated mesh peer without the proxy role.
fn peer(node: u64) -> MeshPeer {
    MeshPeer {
        node,
        credential_proxy: false,
    }
}

/// A fixture-only enrollment key, distinct from an upstream credential.
fn test_key() -> RenewalKey {
    RenewalKey::from_bytes(&[4; 32])
}

/// Build a grant for one named account and key.
fn test_grant(expires_at: Option<i64>) -> Grant {
    Grant::from_approval(GrantScope {
        id: [2; 16],
        proxy_node: 2,
        account: Account {
            node: 1,
            uid: 1,
            name: "ci-bot".into(),
            node_name: "build-01".into(),
        },
        key_name: "release".into(),
        expires_at,
        renewal_verifier: test_key().verifier(),
        host_approval: None,
        host_decision: None,
        proxy_identity: None,
        device_approval: None,
    })
    .unwrap()
}

/// The proxy checks a device's original scope before activating a grant.
#[test]
fn device_approval_cannot_be_reused_for_another_user_or_key() {
    use crate::proxy_approval::{CONTEXT, DeviceApproval, DeviceVerifier, approval_bytes};

    /// Compare approved bytes using synthetic test data.
    struct Witness(Vec<u8>);
    impl DeviceVerifier for Witness {
        /// The local fixture trusts only the original device and payload.
        fn verify(&self, context: &str, approved: &[u8], proof: &DeviceApproval) -> bool {
            context == CONTEXT && approved == self.0 && proof.device == "fixture-device"
        }
    }

    let mut scope = test_grant(None).scope;
    let witness = Witness(approval_bytes(&scope).unwrap());
    assert!(matches!(
        Grant::from_device_approval(test_grant(None).scope, &witness),
        Err(Refusal::Approval)
    ));
    scope.device_approval = Some(DeviceApproval {
        device: "fixture-device".into(),
        signature: "fixture-proof".into(),
    });
    let mut scope = Grant::from_device_approval(scope, &witness).unwrap().scope;
    scope.account.uid += 1;
    assert!(matches!(
        Grant::from_device_approval(scope, &witness),
        Err(Refusal::Approval)
    ));

    let mut scope = test_grant(None).scope;
    scope.host_approval = Some(HostApproval {
        origin: "https://api.example.com:443".into(),
        choice: HostChoice::Once,
    });
    let stamp = HostDecisionStamp {
        generation: 5,
        once_until: 100,
    };
    scope.host_decision = Some(stamp);
    let witness = Witness(approval_bytes(&scope).unwrap());
    scope.device_approval = Some(DeviceApproval {
        device: "fixture-device".into(),
        signature: "fixture-proof".into(),
    });
    let scope = Grant::from_device_approval(scope, &witness).unwrap().scope;
    for changed in [
        HostDecisionStamp {
            generation: 6,
            ..stamp
        },
        HostDecisionStamp {
            once_until: 101,
            ..stamp
        },
    ] {
        let mut changed_scope: GrantScope =
            serde_json::from_slice(&serde_json::to_vec(&scope).unwrap()).unwrap();
        changed_scope.host_decision = Some(changed);
        assert!(matches!(
            Grant::from_device_approval(changed_scope, &witness),
            Err(Refusal::Approval)
        ));
    }
}

/// Each composite proof fits its own frame. Interrupted and mixed revisions never apply.
#[test]
fn assignment_transfer_requires_a_complete_ordered_revision() {
    use crate::proxy_approval::DeviceApproval;

    let chunk = |offset, generation| {
        let mut scope = test_grant(None).scope;
        scope.id[0] = u8::try_from(offset).unwrap();
        scope.device_approval = Some(DeviceApproval {
            device: "fixture-device".into(),
            signature: "a".repeat(4608),
        });
        AssignmentChunk {
            offset,
            total: 2,
            assignment: Assignment {
                node: scope.proxy_node,
                generation,
                assigned: true,
                grants: vec![scope],
            },
        }
    };
    let mut transfer = AssignmentTransfer::default();
    let first = chunk(0, 1);
    assert!(serde_json::to_vec(&first).unwrap().len() <= infraternal_plugin_api::MAX_ACTION_BYTES);
    assert!(transfer.receive(first).unwrap().is_none());
    assert!(matches!(
        transfer.receive(chunk(1, 2)),
        Err(Refusal::Approval)
    ));
    assert!(matches!(
        transfer.receive(chunk(1, 1)),
        Err(Refusal::Approval)
    ));
    assert!(transfer.receive(chunk(0, 2)).unwrap().is_none());
    let applied = transfer.receive(chunk(1, 2)).unwrap().unwrap();
    assert_eq!(applied.generation, 2);
    assert_eq!(applied.grants.len(), 2);
}

/// A borrowed proof stays live in its caller and erases the constructed key on drop.
#[test]
fn borrowed_renewal_proof_is_erased_on_drop() {
    RENEWAL_ERASED.with(|probe| {
        let input = [17; 32];
        probe.set(Some(false));
        let key = RenewalKey::from_bytes(&input);
        assert_eq!(key.as_bytes(), &input);
        drop(key);
        assert_eq!(probe.replace(None), Some(true));
    });
}
