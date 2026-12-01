//! Disposable certificates for node service tests: a machine CA, a node's host
//! certificate and a grant key, shaped as the coordinator issues them (#580).
use crate::{
    node_permission::{GRANT_KEY_URI, GRANT_KEY_USAGE_OID},
    remote_tls::Identity,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
    },
};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Unix seconds now.
///
/// # Panics
/// Panics if the host clock is before 1970.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A certificate time `offset` seconds from now.
fn at(offset: i64) -> Asn1Time {
    Asn1Time::from_unix(i64::try_from(now()).unwrap() + offset).unwrap()
}

/// A CA that has been valid for an hour, so a check can run a little in the past.
///
/// # Panics
/// Panics if the certificate or its key cannot be constructed.
#[must_use]
pub fn root() -> Identity {
    let key = PKey::generate_ed25519().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "node fixture CA").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&at(-3_600)).unwrap();
    cert.set_not_after(&at(8 * 86_400)).unwrap();
    cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::null()).unwrap();
    Identity {
        certificate: cert.build(),
        key,
    }
}

/// An Ed25519 leaf of `ca` with extended key usage `usage` and the given URI
/// names, valid from `start` to `end` seconds relative to now.
///
/// # Panics
/// Panics if the certificate or its key cannot be constructed.
#[must_use]
pub fn leaf(ca: &Identity, usage: &str, uris: &[&str], start: i64, end: i64) -> Identity {
    let key = PKey::generate_ed25519().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "node fixture leaf")
        .unwrap();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&BigNum::from_u32(9).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name.build()).unwrap();
    cert.set_issuer_name(ca.certificate.subject_name()).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&at(start)).unwrap();
    cert.set_not_after(&at(end)).unwrap();
    cert.append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    cert.append_extension(
        KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .unwrap(),
    )
    .unwrap();
    cert.append_extension(ExtendedKeyUsage::new().other(usage).build().unwrap())
        .unwrap();
    let mut names = SubjectAlternativeName::new();
    for uri in uris {
        names.uri(uri);
    }
    let names = names
        .build(&cert.x509v3_context(Some(&ca.certificate), None))
        .unwrap();
    cert.append_extension(names).unwrap();
    cert.sign(&ca.key, MessageDigest::null()).unwrap();
    Identity {
        certificate: cert.build(),
        key,
    }
}

/// The host certificate `ca` issues to the node `host`: client usage and the
/// node's URI name.
#[must_use]
pub fn host(ca: &Identity, host: Uuid) -> Identity {
    leaf(
        ca,
        "clientAuth",
        &[&format!("urn:infraternal:host:{host}")],
        -60,
        7 * 86_400,
    )
}

/// A current grant key of `ca`.
#[must_use]
pub fn grant_key(ca: &Identity) -> Identity {
    leaf(ca, GRANT_KEY_USAGE_OID, &[GRANT_KEY_URI], -3_600, 86_400)
}
