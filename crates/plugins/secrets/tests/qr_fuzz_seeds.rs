//! Replays the committed seeds of the `secrets_qr_parse` fuzz target (#609).
//!
//! The seeds in `fuzz/corpus/secrets_qr_parse/` come from
//! `fuzz/seed_secrets_qr.py` and the QR unlock vectors. This test runs each
//! one through the same decoders the fuzz target calls, on the stable
//! toolchain, and checks the answer the seed's name promises. A seed that goes
//! stale (a field renamed, a limit moved) fails here and not only in a fuzz run.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use infraternal_plugin_secrets::unlock::qr::{QrAnswer, QrApproval, QrRequest, QrScan, QrStart};
use std::path::PathBuf;

/// The origin the code seed was made for (the same constant as the fuzz target).
const ORIGIN: &str = "https://infraternal.example:8443";

/// The text of one seed file.
fn seed(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../fuzz/corpus/secrets_qr_parse")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("seed {}: {e}", path.display()))
}

/// The scanned code seed parses.
#[test]
fn code_seed_parses() {
    QrScan::parse(&seed("code"), ORIGIN).unwrap();
}

/// Each valid message seed decodes and passes its own checks.
#[test]
fn valid_message_seeds_are_accepted() {
    let start: QrStart = serde_json::from_str(&seed("start")).unwrap();
    start.validate().unwrap();
    let request: QrRequest = serde_json::from_str(&seed("request")).unwrap();
    request.validate().unwrap();
    assert_eq!(request.expires_at - request.created_at, 60);
    let approval: QrApproval = serde_json::from_str(&seed("approval")).unwrap();
    approval.validate().unwrap();
    let answer: QrAnswer = serde_json::from_str(&seed("answer")).unwrap();
    assert_eq!(answer.request_id, approval.request_id);
    assert_eq!(answer.ciphertext, approval.ciphertext);
    // The same one request, as the server relays it.
    assert_eq!(request.request_id, start.request_id);
    assert_eq!(request.public_key, start.public_key);
}

/// The edge-case seeds are refused as named; `request-lifetime-60` and the positional answer are the ones that decode.
#[test]
fn edge_case_seeds_are_refused_as_named() {
    assert!(serde_json::from_str::<QrStart>(&seed("start-unknown-field")).is_err());
    let short_key: QrStart = serde_json::from_str(&seed("start-short-key")).unwrap();
    assert!(short_key.validate().is_err());
    let long: QrRequest = serde_json::from_str(&seed("request-lifetime-61")).unwrap();
    assert!(long.validate().is_err());
    let edge: QrRequest = serde_json::from_str(&seed("request-lifetime-60")).unwrap();
    edge.validate().unwrap();
    let nonce: QrApproval = serde_json::from_str(&seed("approval-short-nonce")).unwrap();
    assert!(nonce.validate().is_err());
    let ciphertext: QrApproval = serde_json::from_str(&seed("approval-long-ciphertext")).unwrap();
    assert!(ciphertext.validate().is_err());
    // `expires_at` is a plain integer, so a negative one decodes; the relay checks time, not the decoder.
    serde_json::from_str::<QrAnswer>(&seed("answer-negative-expiry")).unwrap();
    // serde reads a JSON array as the fields in order, so the positional seed decodes to the
    // same answer. Every field still passes through the relay's own checks; the seed keeps the
    // fuzzer on that decoder path.
    let positional: QrAnswer = serde_json::from_str(&seed("answer-positional")).unwrap();
    let named: QrAnswer = serde_json::from_str(&seed("answer")).unwrap();
    assert_eq!(positional, named);
}
