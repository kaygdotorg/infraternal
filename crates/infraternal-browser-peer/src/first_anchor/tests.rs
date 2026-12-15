//! The browser adapters for the first anchor against the contract vectors
//! (`contracts/vectors/first-anchor/`): the same bytes and reasons the roster
//! codec gives, through the byte-and-string inputs JavaScript passes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// The FA1 vectors.
const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/vectors/first-anchor/vectors.txt"
));

/// The sealed vector made with Web Crypto.
#[cfg(feature = "pair-seal")]
const SEALED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/vectors/first-anchor/sealed.txt"
));

/// Lowercase hex to bytes.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// The first `key=value` anywhere in `text`, as a whole line.
fn value<'a>(text: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    text.lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {key}"))
}

/// The value of `key=` in a space-separated `name k=v` line.
fn word<'a>(line: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    line.split(' ')
        .find_map(|w| w.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {key} in {line}"))
}

/// The relayed answer from the vectors: record, then tag.
fn vector_answer() -> Vec<u8> {
    let mut answer = unhex(value(VECTORS, "anchor_record"));
    answer.extend(unhex(value(VECTORS, "tag_browser")));
    answer
}

/// The tab formats the vector link and accepts the vector answer, getting
/// back the exact record.
#[test]
fn the_tab_formats_the_link_and_checks_the_answer() {
    let secret = unhex(value(VECTORS, "secret"));
    let origin = value(VECTORS, "origin");
    let link = anchor_link(origin, value(VECTORS, "code"), &secret).unwrap();
    assert_eq!(link.as_str(), value(VECTORS, "link"));

    let record = check_anchor_answer(&secret, origin, &vector_answer()).unwrap();
    assert_eq!(
        record.to_bytes().to_vec(),
        unhex(value(VECTORS, "anchor_record"))
    );
    assert_eq!(record.pin().generation, 41);
}

/// Every refused tag gives its reason name as the JavaScript error, and this
/// side's own bad inputs say `input:`.
#[test]
fn refusals_reach_javascript_as_reason_names() {
    let secret = unhex(value(VECTORS, "secret"));
    let origin = value(VECTORS, "origin");
    let record = unhex(value(VECTORS, "anchor_record"));
    let section = VECTORS
        .split("[refused_tags]")
        .nth(1)
        .unwrap()
        .split("\n[")
        .next()
        .unwrap();
    let mut checked = 0;
    for line in section.lines().filter(|l| l.starts_with("refuse_")) {
        let answer = [record.as_slice(), &unhex(word(line, "tag"))[..]].concat();
        let error = check_anchor_answer(&secret, origin, &answer).unwrap_err();
        assert_eq!(error.to_js_text(), word(line, "reason"), "{line}");
        checked += 1;
    }
    assert_eq!(checked, 9);

    let answer = vector_answer();
    assert_eq!(
        check_anchor_answer(&secret[..31], origin, &answer)
            .unwrap_err()
            .to_js_text(),
        "input: secret is not 32 bytes"
    );
    assert_eq!(
        check_anchor_answer(&[0; 32], origin, &answer)
            .unwrap_err()
            .to_js_text(),
        "input: secret is all zero"
    );
    assert_eq!(
        check_anchor_answer(&secret, "https://Mesh.example.org:8443", &answer).unwrap_err(),
        AnchorError::Input("input: origin is not canonical")
    );
    // Another canonical origin is a tag mismatch, not an input error.
    assert_eq!(
        check_anchor_answer(&secret, "https://mesh.example.org", &answer)
            .unwrap_err()
            .to_js_text(),
        "tag_mismatch"
    );
    assert_eq!(
        anchor_link(origin, "short", &secret)
            .unwrap_err()
            .to_js_text(),
        "link_shape"
    );
}

/// The extension opens the Web Crypto vector, and gets the payload's floors
/// and the floor decision; every §6 refusal reaches it by name.
#[cfg(feature = "pair-seal")]
#[test]
fn the_extension_opens_the_sealed_vector() {
    let dek = unhex(value(VECTORS, "account_dek"));
    let user = value(VECTORS, "user_id");
    let request = value(VECTORS, "request_id");
    let sealed = unhex(value(SEALED, "sealed"));
    let ixp1 = unhex(value(VECTORS, "ixp1"));
    let nonce = &ixp1[4..36];
    let digest = &ixp1[44..76];

    let opened = open_pair_payload(&dek, user, request, &sealed, nonce, digest, None).unwrap();
    assert!(opened.take_passkey_floor);
    assert_eq!(opened.payload.to_bytes(), ixp1);
    assert_eq!(opened.payload.vault_floors().len(), 3);

    let keep = open_pair_payload(
        &dek,
        user,
        request,
        &sealed,
        nonce,
        digest,
        Some((9, digest)),
    );
    assert!(!keep.unwrap().take_passkey_floor);
    let reason = |result: Result<OpenedPayload, AnchorError>| result.unwrap_err().to_js_text();
    let other_digest = [0u8; 32];
    assert_eq!(
        reason(open_pair_payload(
            &dek,
            user,
            request,
            &sealed,
            nonce,
            digest,
            Some((3, other_digest.as_slice()))
        )),
        "passkey_floor_conflict"
    );
    assert_eq!(
        reason(open_pair_payload(
            &dek, user, request, &sealed, digest, digest, None
        )),
        "nonce_mismatch"
    );
    assert_eq!(
        reason(open_pair_payload(
            &dek, user, request, &sealed, nonce, nonce, None
        )),
        "passkey_digest_mismatch"
    );
    assert_eq!(
        reason(open_pair_payload(
            &dek,
            user,
            "pair-other-request",
            &sealed,
            nonce,
            digest,
            None
        )),
        "seal_open"
    );
    assert_eq!(
        reason(open_pair_payload(
            &dek,
            user,
            request,
            &sealed[..377],
            nonce,
            digest,
            None
        )),
        "sealed_length"
    );
    assert_eq!(
        reason(open_pair_payload(
            &dek, "user 1", request, &sealed, nonce, digest, None
        )),
        "aad_id"
    );
    assert_eq!(
        reason(open_pair_payload(
            &dek[..31],
            user,
            request,
            &sealed,
            nonce,
            digest,
            None
        )),
        "input: account key is not 32 bytes"
    );
}

/// The extension's Web Crypto path: the AAD it hands the platform is the
/// vector's, the length check brackets the vector, and the plaintext the
/// platform opens (the vector's IXP1) passes checks 4 to 7 or names each
/// refusal. The shipped WASM has no software cipher, so this is the path
/// every extension takes.
#[test]
fn the_extension_checks_around_its_own_open() {
    let user = value(VECTORS, "user_id");
    let request = value(VECTORS, "request_id");
    assert_eq!(
        pair_aad(user, request).unwrap(),
        unhex(value(VECTORS, "aad"))
    );
    assert_eq!(
        pair_aad("user 1", request).unwrap_err().to_js_text(),
        "aad_id"
    );
    let sealed_len = value(VECTORS, "sealed_length").parse().unwrap();
    assert_eq!(check_sealed_length(&vec![0; sealed_len]), Ok(()));
    assert_eq!(check_sealed_length(&[0; 378]), Ok(()));
    assert_eq!(check_sealed_length(&vec![0; 47_482]), Ok(()));
    assert_eq!(
        check_sealed_length(&[0; 377]).unwrap_err().to_js_text(),
        "sealed_length"
    );
    assert_eq!(
        check_sealed_length(&vec![0; 47_483])
            .unwrap_err()
            .to_js_text(),
        "sealed_length"
    );

    let ixp1 = unhex(value(VECTORS, "ixp1"));
    let nonce = &ixp1[4..36];
    let digest = &ixp1[44..76];
    let opened = check_pair_plaintext(&ixp1, nonce, digest, None).unwrap();
    assert!(opened.take_passkey_floor);
    assert_eq!(opened.payload.to_bytes(), ixp1);
    let other_digest = [0u8; 32];
    let reason = |result: Result<OpenedPayload, AnchorError>| result.unwrap_err().to_js_text();
    assert_eq!(
        reason(check_pair_plaintext(&ixp1, digest, digest, None)),
        "nonce_mismatch"
    );
    assert_eq!(
        reason(check_pair_plaintext(&ixp1, nonce, nonce, None)),
        "passkey_digest_mismatch"
    );
    assert_eq!(
        reason(check_pair_plaintext(
            &ixp1,
            nonce,
            digest,
            Some((3, other_digest.as_slice()))
        )),
        "passkey_floor_conflict"
    );
    assert_eq!(
        reason(check_pair_plaintext(&ixp1[..317], nonce, digest, None)),
        "truncated"
    );
    assert_eq!(
        reason(check_pair_plaintext(&ixp1, &nonce[..31], digest, None)),
        "input: nonce is not 32 bytes"
    );
}

/// What the WASM exports run, [`verify_anchor_answer`] and
/// [`check_pair_floor`], give exactly what the decoding adapters give, minus
/// the decoded value: same success, same error, for the vectors and for
/// every refusal and input error above.
#[test]
fn the_wasm_checks_agree_with_the_decoding_adapters() {
    let secret = unhex(value(VECTORS, "secret"));
    let origin = value(VECTORS, "origin");
    let record = unhex(value(VECTORS, "anchor_record"));
    let mut answers = vec![vector_answer(), record.clone(), Vec::new()];
    for line in VECTORS.lines().filter(|l| l.starts_with("refuse_")) {
        if let Some(tag) = line.split(' ').find_map(|w| w.strip_prefix("tag=")) {
            answers.push([record.as_slice(), &unhex(tag)[..]].concat());
        }
    }
    assert!(answers.len() > 9);
    for answer in &answers {
        for (secret, origin) in [
            (&secret[..], origin),
            (&secret[..31], origin),
            (&secret[..], "https://Mesh.example.org:8443"),
            (&secret[..], "https://mesh.example.org"),
        ] {
            assert_eq!(
                verify_anchor_answer(secret, origin, answer),
                check_anchor_answer(secret, origin, answer).map(|_| ()),
                "{origin} {}",
                answer.len()
            );
        }
    }

    let ixp1 = unhex(value(VECTORS, "ixp1"));
    let nonce = &ixp1[4..36];
    let digest = &ixp1[44..76];
    let other = [0u8; 32];
    let floors: [Option<(u64, &[u8])>; 4] = [
        None,
        Some((3, digest)),
        Some((3, other.as_slice())),
        Some((9, digest)),
    ];
    for plaintext in [&ixp1[..], &ixp1[..317], &ixp1[..ixp1.len() - 1], &[][..]] {
        for (nonce, digest) in [
            (nonce, digest),
            (digest, digest),
            (nonce, nonce),
            (&nonce[..31], digest),
        ] {
            for stored in floors {
                assert_eq!(
                    check_pair_floor(plaintext, nonce, digest, stored),
                    check_pair_plaintext(plaintext, nonce, digest, stored)
                        .map(|opened| opened.take_passkey_floor),
                );
            }
        }
    }
}
