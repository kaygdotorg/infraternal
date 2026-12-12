//! The frozen U5 contract (#801, `contracts/u5-roles.md`): role tags, the
//! tag and rotation operations, and the statements a host signs.
//!
//! The expected bytes come from `contracts/vectors/u5/vectors.txt`, written
//! by an independent Python implementation of the contract
//! (`generate.py`). A change here that moves one byte is a contract change.

#![allow(clippy::unwrap_used)]

use infraternal_roster::codec::{Reader, Writer};
use infraternal_roster::host_statement::{
    Body, Capability, Reason, RoleState, SaveReceipt, Statement, VaultKey, signed_digest,
};
use infraternal_roster::roles::{HostKeyRotation, HostRole, SetHostTags, role_tag};
use infraternal_roster::{
    CompositeKey, DecodeError, DeploymentId, Digest, InstallationId, RosterError, TagId,
};

/// The vector file, `name hex` per line.
const VECTORS: &str = include_str!("../../../contracts/vectors/u5/vectors.txt");

/// The bytes of one named vector.
fn vector(name: &str) -> Vec<u8> {
    let hex = VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no vector {name}"));
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

/// The fixed composite key bytes of the vectors (not a valid key).
fn pattern_key() -> CompositeKey {
    CompositeKey(vector("key").into_boxed_slice().try_into().unwrap())
}

/// A statement with the vectors' fixed head.
fn statement(body: Body) -> Statement {
    Statement {
        deployment: DeploymentId([0x11; 32]),
        host: InstallationId([0x22; 16]),
        roster_generation: Digest([0x33; 64]),
        issued_at: 1_765_400_000,
        body,
    }
}

/// SHA-256 of a short label, as the vectors use for stand-in digests.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// The vectors' receipt.
fn receipt() -> SaveReceipt {
    SaveReceipt {
        vault: VaultKey::parse("vault_00112233445566778899aabbccddeeff").unwrap(),
        expected_generation: 6,
        generation: 7,
        write_digest: sha256(b"write message"),
        write_key: pattern_key().sha256(),
        ciphertext_sha256: sha256(b"ciphertext"),
    }
}

/// Every statement kind of the vectors, by vector name.
fn statements() -> Vec<(&'static str, Statement)> {
    let mut lines: Vec<Capability> = HostRole::ALL
        .iter()
        .map(|role| Capability {
            role: role.tag(),
            refusal: match role {
                HostRole::Relay => Some(Reason::NotInMesh),
                HostRole::Ui => Some(Reason::PlatformUnsupported),
                _ => None,
            },
        })
        .collect();
    lines.sort_by_key(|line| line.role);
    vec![
        ("statement.capability", statement(Body::Capability(lines))),
        (
            "statement.status_applied",
            statement(Body::RoleStatus {
                role: HostRole::Secrets.tag(),
                state: RoleState::Applied,
            }),
        ),
        (
            "statement.status_refused",
            statement(Body::RoleStatus {
                role: HostRole::Relay.tag(),
                state: RoleState::Refused(Reason::NotInMesh),
            }),
        ),
        (
            "statement.status_released",
            statement(Body::RoleStatus {
                role: HostRole::Backup.tag(),
                state: RoleState::Released,
            }),
        ),
        (
            "statement.save_receipt",
            statement(Body::SaveReceipt(receipt())),
        ),
    ]
}

/// Role tags and the key short form match the independent vectors.
#[test]
fn role_tags_and_key_hash_match_the_vectors() {
    for role in HostRole::ALL {
        assert_eq!(
            role.tag().0.to_vec(),
            vector(&format!("role_tag.{}", role.name())),
            "{}",
            role.name()
        );
    }
    assert_eq!(role_tag("secrets"), HostRole::Secrets.tag());
    assert_eq!(pattern_key().sha256().to_vec(), vector("key_sha256"));
}

/// Each statement kind encodes to its vector and decodes to the same value.
#[test]
fn statements_encode_to_the_vectors_and_read_back() {
    for (name, statement) in statements() {
        let bytes = statement.to_bytes();
        assert_eq!(bytes, vector(name), "{name}");
        assert_eq!(Statement::from_bytes(&bytes).unwrap(), statement, "{name}");
    }
}

/// Each kind verifies under the signing host's key and no other, and any
/// changed or missing byte is refused.
#[test]
fn every_statement_kind_signs_and_verifies_under_its_own_key_only() {
    let key = infraternal_sig::SecretKey::generate().unwrap();
    let other = infraternal_sig::SecretKey::generate().unwrap();
    let public = CompositeKey::from_public(key.public_key());
    let other_public = CompositeKey::from_public(other.public_key());
    for (name, statement) in statements() {
        let signed = statement.sign(&key).unwrap();
        assert_eq!(signed.len(), statement.to_bytes().len() + 3_373, "{name}");
        assert_eq!(
            Statement::verify(&signed, &public).unwrap(),
            statement,
            "{name}"
        );
        assert!(
            matches!(
                Statement::verify(&signed, &other_public),
                Err(RosterError::Signature(_))
            ),
            "{name}: another host's key"
        );
        let mut tampered = signed.clone();
        tampered[200] ^= 1;
        assert!(
            Statement::verify(&tampered, &public).is_err(),
            "{name}: tampered"
        );
        assert!(
            Statement::verify(&signed[..signed.len() - 1], &public).is_err(),
            "{name}: cut"
        );
    }
}

/// A signature made for one kind never verifies as another, even when the
/// body bytes are rewritten to the other kind's marker.
#[test]
fn a_signature_never_moves_to_another_kind() {
    let key = infraternal_sig::SecretKey::generate().unwrap();
    let public = CompositeKey::from_public(key.public_key());
    let applied = statement(Body::RoleStatus {
        role: HostRole::Secrets.tag(),
        state: RoleState::Applied,
    });
    let signed = applied.sign(&key).unwrap();
    let body_len = applied.to_bytes().len();
    let signature = &signed[body_len..];
    // Sign the same role-status bytes under the receipt context by hand and
    // check that the role-status verifier refuses it.
    let wrong = key
        .sign(
            infraternal_roster::host_statement::contexts::SAVE_RECEIPT,
            &signed[..body_len],
        )
        .unwrap();
    let mut moved = signed[..body_len].to_vec();
    moved.extend_from_slice(wrong.as_bytes());
    assert!(matches!(
        Statement::verify(&moved, &public),
        Err(RosterError::Signature(_))
    ));
    assert_ne!(signature, wrong.as_bytes());
}

/// Non-canonical statements are refused at decode, before any signature
/// check.
#[test]
fn malformed_statements_are_refused() {
    let applied = vector("statement.status_applied");
    // A refused status needs a reason; applied and released never carry one.
    let mut refused_without_reason = applied.clone();
    refused_without_reason[124 + 16] = 2;
    let mut applied_with_reason = applied.clone();
    *applied_with_reason.last_mut().unwrap() = 5;
    let mut unknown_state = applied.clone();
    unknown_state[124 + 16] = 4;
    let mut unknown_reason = vector("statement.status_refused");
    *unknown_reason.last_mut().unwrap() = 0xff;
    for bytes in [
        refused_without_reason,
        applied_with_reason,
        unknown_state,
        unknown_reason,
    ] {
        assert!(matches!(
            Statement::from_bytes(&bytes),
            Err(DecodeError::InvalidValue(_))
        ));
    }

    let mut trailing = applied.clone();
    trailing.push(0);
    assert_eq!(
        Statement::from_bytes(&trailing),
        Err(DecodeError::TrailingBytes)
    );
    let mut marker = applied;
    marker[3] = b'9';
    assert_eq!(
        Statement::from_bytes(&marker),
        Err(DecodeError::WrongFormat)
    );

    // A receipt must move the vault forward.
    let mut backwards = receipt();
    backwards.generation = backwards.expected_generation;
    let bytes = statement(Body::SaveReceipt(backwards)).to_bytes();
    assert!(matches!(
        Statement::from_bytes(&bytes),
        Err(DecodeError::InvalidValue(_))
    ));

    // Capability lines are strictly ascending by tag.
    let tag = HostRole::Secrets.tag();
    let twice = vec![
        Capability {
            role: tag,
            refusal: None
        };
        2
    ];
    let bytes = statement(Body::Capability(twice)).to_bytes();
    assert!(matches!(
        Statement::from_bytes(&bytes),
        Err(DecodeError::Unsorted(_))
    ));
}

/// Only `vault_` plus 32 lowercase hex digits names a vault.
#[test]
fn vault_keys_parse_only_the_canonical_text_form() {
    assert_eq!(
        VaultKey::parse("vault_00112233445566778899aabbccddeeff")
            .unwrap()
            .0,
        [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ]
    );
    for bad in [
        "vault_00112233445566778899AABBCCDDEEFF",
        "vault_00112233445566778899aabbccddeef",
        "vault_00112233445566778899aabbccddeeff0",
        "safe_00112233445566778899aabbccddeeff",
        "vault_0011223344556677889-aabbccddeeff",
    ] {
        assert_eq!(VaultKey::parse(bad), None, "{bad}");
    }
}

/// The tag and rotation payloads, and the rotation possession statement,
/// match the vectors and read back.
#[test]
fn operations_encode_to_the_vectors_and_read_back() {
    let host = InstallationId([0x22; 16]);
    let mut tags = vec![HostRole::Secrets.tag(), TagId([0x44; 16])];
    tags.sort_unstable();
    let cases = [
        (
            "op.set_host_tags",
            SetHostTags {
                installation_id: host,
                tags,
                capability_report: Some(sha256(b"report")),
            },
        ),
        (
            "op.set_host_tags_plain",
            SetHostTags {
                installation_id: host,
                tags: vec![TagId([0x44; 16])],
                capability_report: None,
            },
        ),
    ];
    for (name, op) in cases {
        let mut w = Writer::default();
        op.write(&mut w);
        assert_eq!(w.as_slice(), vector(name).as_slice(), "{name}");
        let bytes = w.into_bytes();
        let mut r = Reader::new(&bytes);
        assert_eq!(SetHostTags::read(&mut r).unwrap(), op);
        r.finish().unwrap();
    }

    let rotation = HostKeyRotation {
        installation_id: host,
        identity_key: pattern_key(),
        wireguard_key: Some([0x55; 32]),
        accepted_at: 1_765_400_000,
    };
    let mut w = Writer::default();
    rotation.write(&mut w);
    assert_eq!(w.as_slice(), vector("op.rotate_host_key").as_slice());
    let bytes = w.into_bytes();
    let mut r = Reader::new(&bytes);
    assert_eq!(HostKeyRotation::read(&mut r).unwrap(), rotation);
    r.finish().unwrap();
    assert_eq!(
        rotation
            .possession_statement(&DeploymentId([0x11; 32]))
            .0
            .to_vec(),
        vector("op.rotate_host_key.possession")
    );
}

/// Unsorted tags in a tag change are refused at decode, like on a record.
#[test]
fn a_tag_change_with_unsorted_tags_is_refused() {
    let mut bytes = vector("op.set_host_tags");
    // Swap the two 16-byte tags after the ID and count.
    let (first, second) = (18..34, 34..50);
    let a = bytes[first.clone()].to_vec();
    let b = bytes[second.clone()].to_vec();
    bytes[first].copy_from_slice(&b);
    bytes[second].copy_from_slice(&a);
    assert!(SetHostTags::read(&mut Reader::new(&bytes)).is_err());
}

/// A tag change names a report by the SHA-256 of its signed bytes.
#[test]
fn a_report_is_named_by_the_hash_of_its_signed_form() {
    let signed = b"any signed bytes";
    assert_eq!(signed_digest(signed), sha256(signed));
}
