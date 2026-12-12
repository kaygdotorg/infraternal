//! Checks the first-anchor parsers for arbitrary input (#897 FA2, contract
//! first-anchor): the anchor record, the pairing payload, the link, the
//! tagged answer and the sealed open never panic. Anything accepted has
//! exactly one encoding, and every refusal names a contract reason.
#![no_main]
#![forbid(unsafe_code)]

use infraternal_roster::anchor_record::{
    self, AnchorRecord, MAX_SEALED_BYTES, PairExpect, PairPayload, Refusal,
};
use infraternal_roster::join_link::{JoinSecret, origin_digest};
use libfuzzer_sys::fuzz_target;

/// The vectors' origin (`contracts/vectors/first-anchor`), which seeds the corpus.
const ORIGIN: &str = "https://mesh.example.org:8443";

/// Every contract reason name (§9): a refusal outside this list is a bug.
const REASONS: [&str; 22] = [
    "anchor_length",
    "anchor_magic",
    "pin_marker",
    "state_digest_nonzero",
    "link_shape",
    "tag_length",
    "tag_mismatch",
    "payload_magic",
    "truncated",
    "passkey_generation_zero",
    "vault_count",
    "vault_id",
    "vault_repeat",
    "vault_order",
    "min_generation_zero",
    "trailing",
    "aad_id",
    "sealed_length",
    "seal_open",
    "nonce_mismatch",
    "passkey_digest_mismatch",
    "passkey_floor_conflict",
];

/// Panic unless `refusal` is one of the contract's reasons.
fn named(refusal: Refusal) {
    assert!(REASONS.contains(&refusal.reason()), "{refusal:?}");
}

fuzz_target!(|input: &[u8]| {
    // The largest valid input is a sealed payload at the 1024-vault cap.
    if input.len() > MAX_SEALED_BYTES + 1 {
        return;
    }

    match AnchorRecord::from_bytes(input) {
        Ok(record) => assert_eq!(record.to_bytes().as_slice(), input),
        Err(refusal) => named(refusal),
    }

    match PairPayload::from_bytes(input) {
        Ok(payload) => {
            assert_eq!(payload.to_bytes(), input);
            assert!(payload.vault_floors().len() <= anchor_record::MAX_VAULT_FLOORS);
            assert!(
                payload
                    .vault_floors()
                    .windows(2)
                    .all(|pair| pair[0].vault_id() < pair[1].vault_id())
            );
        }
        Err(refusal) => named(refusal),
    }

    let secret = JoinSecret::from_bytes(&[0xa5; 32]).unwrap();
    match anchor_record::check_answer_bytes(&secret, &origin_digest(ORIGIN), input) {
        // A random tag that checks would mean HMAC is broken.
        Ok(_) => panic!("random answer passed tag_browser"),
        Err(refusal) => named(refusal),
    }

    let expect = PairExpect {
        nonce: &[0; 32],
        passkey_digest: &[0; 32],
        stored_floor: None,
    };
    match anchor_record::open_pair_payload(&[0x5a; 32], "user_1", "pair-1", input, &expect) {
        Ok(_) => panic!("random bytes opened"),
        Err(refusal) => named(refusal),
    }

    if let Ok(text) = std::str::from_utf8(input) {
        match anchor_record::parse_link(text, &[ORIGIN]) {
            Ok(link) => {
                let again = anchor_record::format_link(ORIGIN, &link.code, &link.secret).unwrap();
                assert_eq!(again.as_str(), text);
            }
            Err(refusal) => named(refusal),
        }
        // The text as IDs: a refusal is aad_id only.
        if let Some((user, request)) = text.split_at_checked(text.len() / 2)
            && let Err(refusal) = anchor_record::pair_aad(user, request)
        {
            assert_eq!(refusal, Refusal::AadId);
        }
    }
});
