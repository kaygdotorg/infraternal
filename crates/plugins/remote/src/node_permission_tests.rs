//! A node admits only a current grant key's signature, for itself, in time, from
//! the holder of the permitted client key (contracts/node-service.md).
use super::*;
use crate::{
    node_fixtures::{self, now, root},
    remote_tls::{Identity, tests},
};

/// A leaf of `ca` with the given URI names and grant key usage.
fn leaf(ca: &Identity, uris: &[&str], start: i64, end: i64) -> Identity {
    node_fixtures::leaf(ca, GRANT_KEY_USAGE_OID, uris, start, end)
}

/// `permission` signed with `signer`'s certificate and key.
fn signed_by(permission: &Permission, signer: &Identity) -> Vec<u8> {
    sign(permission, &signer.certificate, &signer.key).unwrap()
}

/// A CA, its current grant key and a client key.
struct Fixture {
    ca: Identity,
    grant: Identity,
    client: PKey<Private>,
}

impl Fixture {
    /// A CA, its current grant key and a fresh client key.
    fn new() -> Self {
        let ca = root();
        let grant = node_fixtures::grant_key(&ca);
        Self {
            ca,
            grant,
            client: PKey::generate_ed25519().unwrap(),
        }
    }

    /// The public half of the fixture's client key.
    fn client_key(&self) -> [u8; 32] {
        self.client.raw_public_key().unwrap().try_into().unwrap()
    }

    /// A permission for `host` that opens a shell and lasts as long as the contract allows.
    fn permission(&self, host: Uuid) -> Permission {
        let now = now();
        Permission::new(
            Subject::Person(Uuid::new_v4()),
            host,
            Grant::TerminalOpen {
                session: Uuid::new_v4(),
                account: Some("deploy".into()),
                login: LoginGrant::default(),
            },
            vec![Scope::Read, Scope::Write],
            self.client_key(),
            now,
            now + MAX_LIFETIME,
        )
    }

    /// Check `bytes` as the node `host` does at Unix second `at`, trusting the fixture's CA.
    fn verify(&self, bytes: &[u8], host: Uuid, at: u64) -> Result<Permission, Refused> {
        verify(bytes, std::slice::from_ref(&self.ca.certificate), host, at)
    }
}

/// A current grant key admits its own node in time.
#[test]
fn a_current_grant_key_admits_its_own_node_in_time() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let permission = fixture.permission(host);
    let bytes = signed_by(&permission, &fixture.grant);
    assert_eq!(fixture.verify(&bytes, host, now()), Ok(permission));
}

/// A renewal and a permission are signed in separate domains: each verifies only as
/// itself, so neither can be replayed as the other.
#[test]
fn a_renewal_and_a_permission_never_verify_as_each_other() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let permission = fixture.permission(host);
    let roots = [fixture.ca.certificate.clone()];
    let permit = signed_by(&permission, &fixture.grant);
    let renewal =
        sign_renewal(&permission, &fixture.grant.certificate, &fixture.grant.key).unwrap();
    assert_eq!(verify(&permit, &roots, host, now()), Ok(permission.clone()));
    assert_eq!(
        verify_renewal(&renewal, &roots, host, now()),
        Ok(permission)
    );
    assert_eq!(
        verify_renewal(&permit, &roots, host, now()),
        Err(Refused::Signature)
    );
    assert_eq!(
        verify(&renewal, &roots, host, now()),
        Err(Refused::Signature)
    );
}

/// Another node refuses the permission.
#[test]
fn another_node_refuses_the_permission() {
    let fixture = Fixture::new();
    let bytes = signed_by(&fixture.permission(Uuid::new_v4()), &fixture.grant);
    assert_eq!(
        fixture.verify(&bytes, Uuid::new_v4(), now()),
        Err(Refused::Node)
    );
}

/// Times allow only the clock difference and the contract lifetime.
#[test]
fn times_allow_only_the_clock_difference_and_the_contract_lifetime() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let permission = fixture.permission(host);
    let bytes = signed_by(&permission, &fixture.grant);
    let late = permission.expires_at + CLOCK_SKEW;
    assert_eq!(fixture.verify(&bytes, host, late), Err(Refused::Time));
    assert!(fixture.verify(&bytes, host, late - 1).is_ok());
    let early = permission.issued_at - CLOCK_SKEW;
    assert!(fixture.verify(&bytes, host, early).is_ok());
    assert_eq!(fixture.verify(&bytes, host, early - 1), Err(Refused::Time));

    let mut long = permission.clone();
    long.expires_at = long.issued_at + MAX_LIFETIME + 1;
    let bytes = signed_by(&long, &fixture.grant);
    assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Time));

    let mut inverted = permission;
    inverted.expires_at = inverted.issued_at - 1;
    let bytes = signed_by(&inverted, &fixture.grant);
    assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Time));
}

/// The decisive one: a node holds a CA-certified key too. It must never be able
/// to sign itself, or another node's, permission.
#[test]
fn other_certificates_of_the_same_ca_never_sign_a_permission() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let permission = fixture.permission(host);
    let host_uri = format!("urn:infraternal:host:{host}");
    let signers = [
        // A server leaf: DNS name, server purpose.
        tests::leaf(&fixture.ca, true),
        // A client leaf without the grant name.
        tests::leaf(&fixture.ca, false),
        // A host leaf, as the CA issues it to a node.
        node_fixtures::host(&fixture.ca, host),
        // A relay-shaped leaf.
        leaf(&fixture.ca, &["urn:infraternal:relay:x"], 0, 86_400),
        // The grant name next to another name.
        leaf(&fixture.ca, &[GRANT_KEY_URI, &host_uri], 0, 86_400),
        // A grant key of another CA.
        leaf(&root(), &[GRANT_KEY_URI], 0, 86_400),
        // The CA itself.
        Identity {
            certificate: fixture.ca.certificate.clone(),
            key: fixture.ca.key.clone(),
        },
    ];
    for signer in &signers {
        let bytes = signed_by(&permission, signer);
        assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::GrantKey));
    }
}

/// A certificate whose constraints differ from the contract's is not a grant key,
/// even when its name, key type and chain are right: it must not be a CA, and its
/// only extended key usage must be document signing, so that no key the CA
/// issues for TLS or for issuing can ever sign a permission (contracts/node-service.md §1).
#[test]
fn a_certificate_with_other_constraints_is_not_a_grant_key() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let permission = fixture.permission(host);
    let signing = GRANT_KEY_USAGE_OID;
    let shapes: [(&str, node_fixtures::Shape<'_>); 11] = [
        (
            "a CA",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: true,
                usages: &[signing],
            },
        ),
        (
            "no extended key usage",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: false,
                usages: &[],
            },
        ),
        (
            "server authentication added",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: false,
                usages: &[signing, "serverAuth"],
            },
        ),
        (
            "client authentication added",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: false,
                usages: &[signing, "clientAuth"],
            },
        ),
        (
            "any usage added",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: false,
                usages: &[signing, "anyExtendedKeyUsage"],
            },
        ),
        (
            "another unknown usage added",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: false,
                usages: &[signing, "1.3.6.1.4.1.99999.1"],
            },
        ),
        (
            "server authentication only",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: false,
                usages: &["serverAuth"],
            },
        ),
        (
            "another unknown usage only",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Signature,
                ca: false,
                usages: &["1.3.6.1.4.1.99999.1"],
            },
        ),
        (
            "no key usage",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::Missing,
                ca: false,
                usages: &[signing],
            },
        ),
        (
            "key usage not critical",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::NotCritical,
                ca: false,
                usages: &[signing],
            },
        ),
        (
            "certificate signing added",
            node_fixtures::Shape {
                key_usage: node_fixtures::KeyUsageShape::WithCertSign,
                ca: false,
                usages: &[signing],
            },
        ),
    ];
    for (what, shape) in shapes {
        let signer = node_fixtures::shaped_leaf(&fixture.ca, shape, &[GRANT_KEY_URI], -60, 86_400);
        let bytes = signed_by(&permission, &signer);
        assert_eq!(
            fixture.verify(&bytes, host, now()),
            Err(Refused::GrantKey),
            "{what}"
        );
        assert_eq!(
            verify_grant_key(
                &signer.certificate,
                std::slice::from_ref(&fixture.ca.certificate),
                now()
            ),
            Err(Refused::GrantKey),
            "{what}"
        );
    }
    // The shape the contract describes is admitted.
    let signer = node_fixtures::grant_key(&fixture.ca);
    verify_grant_key(
        &signer.certificate,
        std::slice::from_ref(&fixture.ca.certificate),
        now(),
    )
    .unwrap();
}

/// An expired or not-yet-valid grant key is refused.
#[test]
fn an_expired_or_not_yet_valid_grant_key_is_refused() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let permission = fixture.permission(host);
    for signer in [
        leaf(&fixture.ca, &[GRANT_KEY_URI], -200, -100),
        leaf(&fixture.ca, &[GRANT_KEY_URI], 3_600, 7_200),
    ] {
        let bytes = signed_by(&permission, &signer);
        assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::GrantKey));
    }
}

/// Changed bytes are refused before they are read.
#[test]
fn changed_bytes_are_refused_before_they_are_read() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let mut bytes = signed_by(&fixture.permission(host), &fixture.grant);
    let last = bytes.len() - 2;
    bytes[last] ^= 1;
    assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Signature));
    // Every truncation is a refusal, never a panic.
    for length in 0..bytes.len() {
        assert!(fixture.verify(&bytes[..length], host, now()).is_err());
    }
    assert_eq!(
        fixture.verify(&vec![0xff; MAX_PERMISSION + 1], host, now()),
        Err(Refused::Malformed)
    );
}

/// A payload of exactly the largest size signs and verifies; one byte more is
/// refused by the signer and by the node, so the encoded permission never
/// passes [`MAX_PERMISSION`], the bound the node's first frame is sized for.
#[test]
fn the_largest_payload_is_admitted_and_one_byte_more_is_not() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let mut permission = fixture.permission(host);
    let with_account = |permission: &mut Permission, length: usize| {
        permission.grant = Grant::TerminalOpen {
            session: Uuid::new_v4(),
            account: Some("a".repeat(length)),
            login: LoginGrant::default(),
        };
        serde_json::to_vec(&*permission).unwrap().len()
    };
    let base = with_account(&mut permission, 0);
    assert_eq!(
        with_account(&mut permission, MAX_PAYLOAD - base),
        MAX_PAYLOAD
    );
    let bytes = signed_by(&permission, &fixture.grant);
    assert!(bytes.len() <= MAX_PERMISSION);
    assert_eq!(fixture.verify(&bytes, host, now()).unwrap(), permission);
    with_account(&mut permission, MAX_PAYLOAD - base + 1);
    assert_eq!(
        sign(&permission, &fixture.grant.certificate, &fixture.grant.key),
        Err(Refused::Malformed)
    );
    // A node refuses the same payload a careless signer put together.
    let mut forged = bytes.clone();
    forged.push(b' ');
    assert_eq!(
        fixture.verify(&forged, host, now()),
        Err(Refused::Malformed)
    );
}

/// A permission that expires the moment it is issued is refused, as the signer
/// refuses to issue one: the clock skew must not give it a life.
#[test]
fn a_permission_with_no_lifetime_is_refused() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let mut permission = fixture.permission(host);
    permission.expires_at = permission.issued_at;
    let bytes = signed_by(&permission, &fixture.grant);
    assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Time));
}

/// A signed payload with unknown content, or without a scope, is refused.
#[test]
fn a_signed_payload_with_unknown_content_or_without_a_scope_is_refused() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let mut permission = fixture.permission(host);
    permission.scopes = Vec::new();
    let bytes = signed_by(&permission, &fixture.grant);
    assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Scope));

    // Sign a payload with a field this node does not know.
    let permission = fixture.permission(host);
    let signed = signed_by(&permission, &fixture.grant);
    let payload_at = signed.len() - serde_json::to_vec(&permission).unwrap().len();
    let mut value = serde_json::to_value(&permission).unwrap();
    value["more"] = serde_json::json!(true);
    let payload = serde_json::to_vec(&value).unwrap();
    let signature = Signer::new_without_digest(&fixture.grant.key)
        .unwrap()
        .sign_oneshot_to_vec(&signed_message(PERMISSION_DOMAIN, &payload))
        .unwrap();
    let mut bytes = signed[..payload_at - SIGNATURE].to_vec();
    bytes.extend_from_slice(&signature);
    bytes.extend_from_slice(&payload);
    assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Malformed));

    // A grant kind this node does not serve at all is refused the same way.
    let mut value = serde_json::to_value(&permission).unwrap();
    value["grant"] = serde_json::json!({"future_service": {}});
    let payload = serde_json::to_vec(&value).unwrap();
    let signature = Signer::new_without_digest(&fixture.grant.key)
        .unwrap()
        .sign_oneshot_to_vec(&signed_message(PERMISSION_DOMAIN, &payload))
        .unwrap();
    let mut bytes = signed[..payload_at - SIGNATURE].to_vec();
    bytes.extend_from_slice(&signature);
    bytes.extend_from_slice(&payload);
    assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Malformed));
}

/// Only the permitted key on this connection proves possession.
#[test]
fn only_the_permitted_key_on_this_connection_proves_possession() {
    let fixture = Fixture::new();
    let bytes = signed_by(&fixture.permission(Uuid::new_v4()), &fixture.grant);
    let exporter = [7; 32];
    let proof = prove(&fixture.client, &exporter, &bytes).unwrap();
    let key = fixture.client_key();
    assert_eq!(verify_proof(&key, &exporter, &bytes, &proof), Ok(()));
    let other = PKey::generate_ed25519().unwrap();
    let stolen = prove(&other, &exporter, &bytes).unwrap();
    for refused in [
        verify_proof(&key, &exporter, &bytes, &stolen),
        verify_proof(&key, &[8; 32], &bytes, &proof),
        verify_proof(&key, &exporter, &bytes[1..], &proof),
        verify_proof(&key, &exporter, &bytes, &[]),
    ] {
        assert_eq!(refused, Err(Refused::Proof));
    }
}

/// The wire shape is part of the contract: clients and nodes of different
/// builds read it.
#[test]
fn the_payload_shape_is_the_contract() {
    let permission = Permission {
        v: 1,
        id: Uuid::from_bytes([1; 16]),
        subject: Subject::Person(Uuid::from_bytes([2; 16])),
        host: Uuid::from_bytes([3; 16]),
        grant: Grant::TerminalAttach {
            session: Uuid::from_bytes([4; 16]),
        },
        scopes: vec![Scope::Read],
        client_key: [0xab; 32],
        issued_at: 10,
        expires_at: 20,
        sign_in: None,
        generation: 0,
        stream_until: 30,
    };
    // The generation is part of the signed payload only when the coordinator set one.
    assert!(
        serde_json::to_value(&permission)
            .unwrap()
            .get("generation")
            .is_none()
    );
    assert_eq!(
        serde_json::to_value(permission.clone().at_generation(3)).unwrap()["generation"],
        3
    );
    let signed_in = permission.clone().under_sign_in(Uuid::from_bytes([5; 16]));
    assert_eq!(
        serde_json::to_value(&signed_in).unwrap()["sign_in"],
        "05050505-0505-0505-0505-050505050505"
    );
    assert_eq!(
        serde_json::to_value(&permission).unwrap(),
        serde_json::json!({
            "v": 1,
            "id": "01010101-0101-0101-0101-010101010101",
            "subject": {"person": "02020202-0202-0202-0202-020202020202"},
            "host": "03030303-0303-0303-0303-030303030303",
            "grant": {"terminal_attach": {"session": "04040404-0404-0404-0404-040404040404"}},
            "scopes": ["read"],
            "client_key": "ab".repeat(32),
            "issued_at": 10,
            "expires_at": 20,
            "stream_until": 30,
        })
    );
}

/// The connection bound is signed and mandatory: a payload without it is not a
/// permission, one above seven days from issue or below the permission's own
/// expiry is refused, and the certificate's end is read from the signed bytes.
#[test]
fn the_stream_bound_is_mandatory_and_bounded() {
    let fixture = Fixture::new();
    let host = Uuid::new_v4();
    let good = fixture.permission(host);
    let bytes = signed_by(&good, &fixture.grant);
    assert!(fixture.verify(&bytes, host, now()).is_ok());
    assert!(grant_key_end(&bytes).unwrap() > now());
    // Left out of the signed payload: refused as malformed.
    let mut value = serde_json::to_value(&good).unwrap();
    value.as_object_mut().unwrap().remove("stream_until");
    let payload = serde_json::to_vec(&value).unwrap();
    let signature = Signer::new_without_digest(&fixture.grant.key)
        .unwrap()
        .sign_oneshot_to_vec(&signed_message(PERMISSION_DOMAIN, &payload))
        .unwrap();
    let certificate = fixture.grant.certificate.to_der().unwrap();
    let mut bare = u16::try_from(certificate.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    bare.extend_from_slice(&certificate);
    bare.extend_from_slice(&signature);
    bare.extend_from_slice(&payload);
    assert_eq!(fixture.verify(&bare, host, now()), Err(Refused::Malformed));
    for until in [good.issued_at + MAX_STREAM + 1, good.expires_at - 1] {
        let bytes = signed_by(&good.clone().with_stream_until(until), &fixture.grant);
        assert_eq!(fixture.verify(&bytes, host, now()), Err(Refused::Time));
    }
    let seven_days = good.clone().with_stream_until(good.issued_at + MAX_STREAM);
    assert!(
        fixture
            .verify(&signed_by(&seven_days, &fixture.grant), host, now())
            .is_ok()
    );
}
