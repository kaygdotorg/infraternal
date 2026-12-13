//! The first-anchor codec against the contract vectors, byte for byte
//! (`contracts/vectors/first-anchor/vectors.txt` from the independent Python
//! generator, and `sealed.txt` from Web Crypto), plus a seeded round-trip
//! property over random payloads.
//!
//! The vector files are parsed here, not copied. Every section must be
//! non-empty, and each negative group's count is pinned to the contract's,
//! so a test can never pass by checking nothing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::join_link::origin_digest;

/// The FA1 vectors, read at compile time so the test needs no file access.
const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/vectors/first-anchor/vectors.txt"
));

/// The sealed vector Web Crypto made from the FA1 inputs (#897 FA2).
const SEALED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/vectors/first-anchor/sealed.txt"
));

/// Lowercase hex to bytes; panics on anything else, so a bad vector fails.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Hex to a fixed-size array.
fn unhex_n<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().expect("vector width")
}

/// One section of a vectors file: its raw lines, without comments.
fn section<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let header = format!("[{name}]");
    let lines: Vec<&str> = text
        .lines()
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert!(!lines.is_empty(), "section {name} is missing or empty");
    lines
}

/// The value of `key=` among `lines` (whole-line `key=value` form).
fn field<'a>(lines: &[&'a str], key: &str) -> &'a str {
    let prefix = format!("{key}=");
    lines
        .iter()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {key}"))
}

/// A top-level value of `vectors.txt` (before the first section).
fn top(key: &str) -> &'static str {
    let prefix = format!("{key}=");
    VECTORS
        .lines()
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no top-level {key}"))
}

/// The space-separated `name k=v k=v` form: the name, then the value of `k`.
fn word<'a>(line: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    line.split(' ')
        .find_map(|w| w.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {key} in {line}"))
}

/// The contract's inputs as typed values.
struct Inputs {
    /// The tab's secret.
    secret: JoinSecret,
    /// The canonical origin.
    origin: &'static str,
    /// The anchor record the vectors use.
    record: AnchorRecord,
}

/// The shared inputs, built from the top-level values.
fn inputs() -> Inputs {
    let pin = Pin {
        deployment: DeploymentId(unhex_n(top("deployment"))),
        generation: top("generation").parse().unwrap(),
        head: Digest(unhex_n(top("head"))),
        state_digest: Digest(unhex_n(top("state_digest"))),
    };
    assert_eq!(hex(&pin.to_bytes()), top("pin"), "pin vector");
    Inputs {
        secret: JoinSecret::from_bytes(&unhex(top("secret"))).unwrap(),
        origin: top("origin"),
        record: AnchorRecord::new(pin, Digest(unhex_n(top("genesis_digest")))).unwrap(),
    }
}

/// Bytes to lowercase hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The three-floor payload, from `[pair_payload]`'s fields.
fn three_floor_payload() -> PairPayload {
    let lines = section(VECTORS, "pair_payload");
    let floors = lines
        .iter()
        .filter_map(|line| line.strip_prefix("vault_floor="))
        .map(|v| {
            let (id, min) = v.split_once(' ').unwrap();
            VaultFloor::new(id, min.parse().unwrap()).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(floors.len(), 3);
    PairPayload::new(
        unhex_n(field(&lines, "nonce")),
        PasskeyFloor {
            generation: field(&lines, "passkey_generation").parse().unwrap(),
            digest: unhex_n(field(&lines, "passkey_digest")),
        },
        inputs().record,
        floors,
    )
    .unwrap()
}

/// The `[pair_payload_recipe]` payload with `n` floors: entry `i` is
/// `("vault_" ‖ i as 32 hex digits, i + 1)`, encoded by hand so the count
/// can exceed the cap.
fn recipe_bytes(n: usize) -> Vec<u8> {
    let mut bytes = three_floor_payload().to_bytes();
    bytes.truncate(PAYLOAD_FIXED_BYTES - 2);
    bytes.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
    for i in 0..n {
        bytes.extend_from_slice(format!("vault_{i:032x}").as_bytes());
        bytes.extend_from_slice(&(u64::try_from(i).unwrap() + 1).to_be_bytes());
    }
    bytes
}

/// SHA-256 as hex.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex(&Sha256::digest(bytes))
}

/// The anchor record and its tag match the generator byte for byte, and the
/// tab's check accepts the answer.
#[test]
fn anchor_record_and_tag_match_the_vectors() {
    let inp = inputs();
    let lines = section(VECTORS, "anchor_record");
    assert_eq!(hex(&inp.record.to_bytes()), field(&lines, "anchor_record"));
    assert_eq!(
        hex(&origin_digest(inp.origin)),
        top("origin_digest"),
        "origin digest"
    );
    let tag = tag_browser(
        &inp.secret,
        &inp.record.to_bytes(),
        &origin_digest(inp.origin),
    );
    assert_eq!(hex(&tag), field(&lines, "tag_browser"));

    let answer = answer(&inp.secret, &inp.record, &origin_digest(inp.origin));
    assert_eq!(&answer[..ANCHOR_RECORD_BYTES], &inp.record.to_bytes()[..]);
    assert_eq!(&answer[ANCHOR_RECORD_BYTES..], &tag[..]);
    let checked = check_answer_bytes(&inp.secret, &origin_digest(inp.origin), &answer).unwrap();
    assert_eq!(checked, inp.record);
    assert_eq!(
        AnchorRecord::from_bytes(&inp.record.to_bytes()),
        Ok(inp.record)
    );
}

/// The link formats to the vector and parses back to the same code and
/// secret.
#[test]
fn link_matches_the_vector() {
    let inp = inputs();
    let link = format_link(inp.origin, top("code"), &inp.secret).unwrap();
    assert_eq!(link.as_str(), top("link"));
    let parsed = parse_link(&link, &[inp.origin]).unwrap();
    assert_eq!(parsed.code, top("code"));
    assert_eq!(parsed.secret.expose(), inp.secret.expose());
    // An origin that is a text prefix of the link's never hides it.
    assert!(parse_link(&link, &["https://mesh.example.org:84", inp.origin]).is_ok());
    assert_eq!(
        format_link("https://Mesh.example.org", top("code"), &inp.secret).map(|_| ()),
        Err(Refusal::LinkShape)
    );
}

/// Both IXP1 positives, and the 1024-entry recipe, match byte for byte and
/// parse back to the same payload.
#[test]
fn pair_payloads_match_the_vectors() {
    let payload = three_floor_payload();
    let lines = section(VECTORS, "pair_payload");
    assert_eq!(
        hex(&payload.to_bytes()[PAYLOAD_FIXED_BYTES - 2..]),
        field(&lines, "vault_floors")
    );
    assert_eq!(hex(&payload.to_bytes()), field(&lines, "ixp1"));
    assert_eq!(
        PairPayload::from_bytes(&payload.to_bytes()),
        Ok(payload.clone())
    );
    let floors = payload.vault_floors();
    assert_eq!(floors[2].min_generation(), u64::MAX);
    assert_eq!(
        floors[0].vault_id(),
        "vault_0123456789abcdef0123456789abcdef"
    );

    let empty_lines = section(VECTORS, "pair_payload_no_vaults");
    let empty = PairPayload::new(
        *payload.nonce(),
        PasskeyFloor {
            generation: field(&empty_lines, "passkey_generation").parse().unwrap(),
            digest: payload.passkey().digest,
        },
        *payload.anchor(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(hex(&empty.to_bytes()), field(&empty_lines, "ixp1"));
    assert_eq!(empty.to_bytes().len(), PAYLOAD_FIXED_BYTES);
    assert_eq!(PairPayload::from_bytes(&empty.to_bytes()), Ok(empty));

    let recipe = section(VECTORS, "pair_payload_recipe");
    let accept = recipe
        .iter()
        .find(|l| l.starts_with("accept_n1024 "))
        .unwrap();
    let bytes = recipe_bytes(1024);
    assert_eq!(bytes.len().to_string(), word(accept, "length"));
    assert_eq!(bytes.len(), MAX_PAYLOAD_BYTES);
    assert_eq!(sha256_hex(&bytes), word(accept, "sha256"));
    let parsed = PairPayload::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.vault_floors().len(), MAX_VAULT_FLOORS);
    assert_eq!(parsed.to_bytes(), bytes);

    let refuse = recipe
        .iter()
        .find(|l| l.starts_with("refuse_n1025 "))
        .unwrap();
    let bytes = recipe_bytes(1025);
    assert_eq!(bytes.len().to_string(), word(refuse, "length"));
    assert_eq!(sha256_hex(&bytes), word(refuse, "sha256"));
    assert_eq!(
        PairPayload::from_bytes(&bytes)
            .map(|_| ())
            .unwrap_err()
            .reason(),
        word(refuse, "reason")
    );
}

/// The seal inputs give the vector's AAD, key and length, and the codec
/// reproduces Web Crypto's sealed bytes exactly and opens them.
#[test]
fn seal_matches_the_vectors_and_webcrypto() {
    let seal = section(VECTORS, "seal");
    let dek: [u8; 32] = unhex_n(field(&seal, "account_dek"));
    let salt: [u8; 32] = unhex_n(field(&seal, "seal_salt"));
    let nonce: [u8; 12] = unhex_n(field(&seal, "seal_nonce"));
    let user = field(&seal, "user_id");
    let request = field(&seal, "request_id");
    let other = field(&seal, "request_id_other");
    let aad = pair_aad(user, request).unwrap();
    assert_eq!(hex(&aad), field(&seal, "aad"));
    assert_eq!(
        hex(&pair_aad(user, other).unwrap()),
        field(&seal, "aad_other_request")
    );

    let payload = three_floor_payload();
    let sealed = seal_with(&dek, user, request, &payload, &salt, &nonce).unwrap();
    assert_eq!(sealed.len().to_string(), field(&seal, "sealed_length"));
    let sealed_lines: Vec<&str> = SEALED.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(field(&sealed_lines, "seal_key"), field(&seal, "seal_key"));
    assert_eq!(
        hex(&sealed),
        field(&sealed_lines, "sealed"),
        "Rust and Web Crypto disagree"
    );
    let sealed_other = seal_with(&dek, user, other, &payload, &salt, &nonce).unwrap();
    assert_eq!(
        hex(&sealed_other),
        field(&sealed_lines, "sealed_other_request")
    );

    let expect = PairExpect {
        nonce: payload.nonce(),
        passkey_digest: &payload.passkey().digest,
        stored_floor: None,
    };
    let webcrypto_sealed = unhex(field(&sealed_lines, "sealed"));
    assert_eq!(
        open_pair_payload(&dek, user, request, &webcrypto_sealed, &expect),
        Ok((payload.clone(), FloorMerge::TakeReceived))
    );
    // Moved to another request: refused, without saying why.
    assert_eq!(
        open_pair_payload(&dek, user, other, &webcrypto_sealed, &expect).map(|_| ()),
        Err(Refusal::SealOpen)
    );
    // Any flipped byte, including in the salt and nonce, refuses.
    for at in [0, 32, 44, 200, webcrypto_sealed.len() - 1] {
        let mut bad = webcrypto_sealed.clone();
        bad[at] ^= 1;
        assert_eq!(
            open_pair_payload(&dek, user, request, &bad, &expect).map(|_| ()),
            Err(Refusal::SealOpen),
            "flip at {at}"
        );
    }
    // The seal key the vectors name is the one the codec derives.
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(&salt[..]), &dek[..])
        .expand(&aad, &mut key)
        .unwrap();
    assert_eq!(hex(&key), field(&seal, "seal_key"));
    let mut other_key = [0; 32];
    Hkdf::<Sha256>::new(Some(&salt[..]), &dek[..])
        .expand(&pair_aad(user, other).unwrap(), &mut other_key)
        .unwrap();
    assert_eq!(hex(&other_key), field(&seal, "seal_key_other_request"));

    // The random seal opens, and two seals of one payload differ.
    let fresh = seal_pair_payload(&dek, user, request, &payload).unwrap();
    assert_ne!(
        fresh,
        seal_pair_payload(&dek, user, request, &payload).unwrap()
    );
    assert!(open_pair_payload(&dek, user, request, &fresh, &expect).is_ok());
}

/// §6 checks 5 to 7 refuse in order with their reasons, after a good open.
#[test]
fn open_checks_nonce_digest_and_floor_in_order() {
    let payload = three_floor_payload();
    let dek = [7; 32];
    let sealed = seal_pair_payload(&dek, "user_1", "pair-1", &payload).unwrap();
    let digest = payload.passkey().digest;
    let generation = payload.passkey().generation;
    let open = |nonce: &[u8; 32], digest: &[u8; 32], stored: Option<PasskeyFloor>| {
        let expect = PairExpect {
            nonce,
            passkey_digest: digest,
            stored_floor: stored,
        };
        open_pair_payload(&dek, "user_1", "pair-1", &sealed, &expect).map(|(_, m)| m)
    };
    let mut other = *payload.nonce();
    other[31] ^= 1;
    // A wrong nonce wins over a wrong digest: check 5 comes first.
    assert_eq!(open(&other, &[0; 32], None), Err(Refusal::NonceMismatch));
    assert_eq!(
        open(payload.nonce(), &[0; 32], None),
        Err(Refusal::PasskeyDigestMismatch)
    );
    let conflict = PasskeyFloor {
        generation,
        digest: [0; 32],
    };
    assert_eq!(
        open(payload.nonce(), &digest, Some(conflict)),
        Err(Refusal::PasskeyFloorConflict)
    );
    let higher = PasskeyFloor {
        generation: generation + 1,
        digest: [0; 32],
    };
    assert_eq!(
        open(payload.nonce(), &digest, Some(higher)),
        Ok(FloorMerge::KeepStored)
    );
    // IDs are checked before the length, and the length before any crypto.
    let expect = PairExpect {
        nonce: payload.nonce(),
        passkey_digest: &digest,
        stored_floor: None,
    };
    assert_eq!(
        open_pair_payload(&dek, "", "pair-1", &[], &expect).map(|_| ()),
        Err(Refusal::AadId)
    );
    assert_eq!(
        open_pair_payload(&dek, "user_1", "pair-1", &[], &expect).map(|_| ()),
        Err(Refusal::SealedLength)
    );
    assert_eq!(
        seal_pair_payload(&dek, "user 1", "pair-1", &payload),
        Err(SealError::Refused(Refusal::AadId))
    );
}

/// The passkey floor merge vectors (§8), including the one refusal.
#[test]
fn passkey_floor_merge_matches_the_vectors() {
    let lines = section(VECTORS, "passkey_floor_merge");
    let a: [u8; 32] = unhex_n(field(&lines, "digest_a"));
    let b: [u8; 32] = unhex_n(field(&lines, "digest_b"));
    let floor = |text: &str| -> Option<PasskeyFloor> {
        if text == "none" {
            return None;
        }
        let (generation, which) = text.split_once(':').unwrap();
        Some(PasskeyFloor {
            generation: generation.parse().unwrap(),
            digest: if which == "a" { a } else { b },
        })
    };
    let mut merges = 0;
    let mut refusals = 0;
    for line in &lines {
        let stored = || floor(word(line, "stored"));
        let received = || floor(word(line, "received")).unwrap();
        if line.starts_with("merge ") {
            let want = match word(line, "result") {
                "take_received" => FloorMerge::TakeReceived,
                "keep_stored" => FloorMerge::KeepStored,
                other => panic!("result {other}"),
            };
            assert_eq!(
                merge_passkey_floor(stored(), received()),
                Ok(want),
                "{line}"
            );
            merges += 1;
        } else if line.starts_with("refuse_merge ") {
            let got = merge_passkey_floor(stored(), received()).unwrap_err();
            assert_eq!(got.reason(), word(line, "reason"), "{line}");
            refusals += 1;
        }
    }
    assert_eq!((merges, refusals), (4, 1));
}

/// The sealed-length bounds: both ends open past the length check (and then
/// fail the seal, since the bytes are random), everything outside refuses.
#[test]
fn sealed_length_bounds_match_the_vectors() {
    let lines = section(VECTORS, "sealed_lengths");
    let expect = PairExpect {
        nonce: &[0; 32],
        passkey_digest: &[0; 32],
        stored_floor: None,
    };
    let (mut accepted, mut refused) = (0, 0);
    for line in lines {
        let (key, rest) = line.split_once('=').unwrap();
        let length: usize = rest.split(' ').next().unwrap().parse().unwrap();
        let got = open_pair_payload(&[1; 32], "u", "r", &vec![0; length], &expect)
            .map(|_| ())
            .unwrap_err();
        match key {
            "accept_sealed_length" => {
                assert_eq!(got, Refusal::SealOpen, "{length} passes the length check");
                accepted += 1;
            }
            "refuse_sealed_length" => {
                assert_eq!(got.reason(), word(line, "reason"), "{length}");
                refused += 1;
            }
            other => panic!("{other}"),
        }
    }
    assert_eq!((accepted, refused), (2, 4));
    assert_eq!((MIN_SEALED_BYTES, MAX_SEALED_BYTES), (378, 47_482));
}

/// Every refused AAD ID pair is refused with `aad_id`, and the 128-byte IDs
/// give the vector's AAD.
#[test]
fn aad_ids_match_the_vectors() {
    let lines = section(VECTORS, "refused_aad_ids");
    let (mut refused, mut accepted) = (0, 0);
    for line in &lines {
        if line.starts_with("refuse_") {
            let user = String::from_utf8(unhex(word(line, "user_id"))).unwrap();
            let request = String::from_utf8(unhex(word(line, "request_id"))).unwrap();
            let got = pair_aad(&user, &request).unwrap_err();
            assert_eq!(got.reason(), word(line, "reason"), "{line}");
            // The ID check the WASM exports alone refuses the same way.
            assert_eq!(check_aad_ids(&user, &request), Err(got), "{line}");
            refused += 1;
        } else if line.starts_with("accept_aad_128_bytes ") {
            // The generator uses the same 128-byte ID for both.
            let longest = "u".repeat(128);
            assert_eq!(
                hex(&pair_aad(&longest, &longest).unwrap()),
                word(line, "aad")
            );
            assert_eq!(check_aad_ids(&longest, &longest), Ok(()));
            accepted += 1;
        }
    }
    assert_eq!((refused, accepted), (11, 1));
}

/// Every refused tag fails `check_answer` with its reason.
#[test]
fn refused_tags_match_the_vectors() {
    let inp = inputs();
    let record = inp.record.to_bytes();
    let lines = section(VECTORS, "refused_tags");
    for line in &lines {
        let got = check_answer(
            &inp.secret,
            &origin_digest(inp.origin),
            &record,
            &unhex(word(line, "tag")),
        )
        .unwrap_err();
        assert_eq!(got.reason(), word(line, "reason"), "{line}");
    }
    assert_eq!(lines.len(), 9);
}

/// Every refused anchor record fails with its reason, alone and inside a
/// correctly tagged answer (the tag passes, then §2 refuses).
#[test]
fn refused_anchor_records_match_the_vectors() {
    let inp = inputs();
    let digest = origin_digest(inp.origin);
    let lines = section(VECTORS, "refused_anchor_records");
    for line in &lines {
        let bytes = unhex(word(line, "bytes"));
        let reason = word(line, "reason");
        assert_eq!(
            AnchorRecord::from_bytes(&bytes).unwrap_err().reason(),
            reason,
            "{line}"
        );
        let tag = tag_browser(&inp.secret, &bytes, &digest);
        let got = check_answer(&inp.secret, &digest, &bytes, &tag).unwrap_err();
        assert_eq!(got.reason(), reason, "{line} in an answer");
    }
    assert_eq!(lines.len(), 8);
}

/// Every refused IXP1 fails with exactly its reason, and also when sealed
/// and opened (a refused payload never opens).
#[test]
fn refused_pair_payloads_match_the_vectors() {
    let lines = section(VECTORS, "refused_pair_payloads");
    let payload = three_floor_payload();
    let expect = PairExpect {
        nonce: payload.nonce(),
        passkey_digest: &payload.passkey().digest,
        stored_floor: None,
    };
    let dek = [3; 32];
    for line in &lines {
        let bytes = unhex(word(line, "bytes"));
        let reason = word(line, "reason");
        assert_eq!(
            PairPayload::from_bytes(&bytes).unwrap_err().reason(),
            reason,
            "{line}"
        );
        // Sealed by hand (the codec only seals valid payloads), it still
        // refuses with the same reason, or on length when too short.
        let aad = pair_aad("u", "r").unwrap();
        let body = seal_cipher(&dek, &[5; 32], &aad)
            .unwrap()
            .encrypt(
                &Nonce::from([6; 12]),
                Payload {
                    msg: &bytes,
                    aad: &aad,
                },
            )
            .unwrap();
        let sealed = [&[5u8; 32][..], &[6u8; 12][..], &body[..]].concat();
        let got = open_pair_payload(&dek, "u", "r", &sealed, &expect)
            .map(|_| ())
            .unwrap_err();
        if bytes.len() < PAYLOAD_FIXED_BYTES {
            assert_eq!(got, Refusal::SealedLength, "{line} sealed");
        } else {
            assert_eq!(got.reason(), reason, "{line} sealed");
        }
    }
    assert_eq!(lines.len(), 26);
}

/// Every refused link fails with `link_shape`.
#[test]
fn refused_links_match_the_vectors() {
    let inp = inputs();
    let lines = section(VECTORS, "refused_links");
    for line in &lines {
        let link = line.strip_prefix("refuse=").expect("refuse= line");
        assert_eq!(
            parse_link(link, &[inp.origin]).map(|_| ()),
            Err(Refusal::LinkShape),
            "{link}"
        );
    }
    assert_eq!(lines.len(), 22);
}

/// The reason names are the contract's §9 table, all distinct.
#[test]
fn reasons_are_the_contract_names() {
    let all = [
        Refusal::AnchorLength,
        Refusal::AnchorMagic,
        Refusal::PinMarker,
        Refusal::StateDigestNonzero,
        Refusal::LinkShape,
        Refusal::TagLength,
        Refusal::TagMismatch,
        Refusal::PayloadMagic,
        Refusal::Truncated,
        Refusal::PasskeyGenerationZero,
        Refusal::VaultCount,
        Refusal::VaultId,
        Refusal::VaultRepeat,
        Refusal::VaultOrder,
        Refusal::MinGenerationZero,
        Refusal::Trailing,
        Refusal::AadId,
        Refusal::SealedLength,
        Refusal::SealOpen,
        Refusal::NonceMismatch,
        Refusal::PasskeyDigestMismatch,
        Refusal::PasskeyFloorConflict,
    ];
    let contract = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/first-anchor.md"
    ));
    let table = &contract[contract.find("## 9. Reasons").unwrap()..];
    let mut names: Vec<&str> = all.iter().copied().map(Refusal::reason).collect();
    for name in &names {
        assert!(table.contains(&format!("| `{name}` |")), "{name} not in §9");
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), all.len());
}

/// A checkpoint pin (non-zero state digest) is refused at construction, and
/// a record from a head tuple always carries a zero one.
#[test]
fn records_never_carry_a_state_digest() {
    let inp = inputs();
    let mut pin = *inp.record.pin();
    pin.state_digest = Digest([1; 64]);
    assert_eq!(
        AnchorRecord::new(pin, *inp.record.genesis_digest()),
        Err(Refusal::StateDigestNonzero)
    );
    let head = HeadTuple {
        deployment: pin.deployment,
        generation: pin.generation,
        digest: pin.head,
    };
    let record = AnchorRecord::from_head(&head, *inp.record.genesis_digest());
    assert_eq!(record, inp.record);
    assert_eq!(record.pin().state_digest, Digest::ZERO);
}

/// A small, seeded generator for the round-trip property, so a failure
/// reproduces from its seed with no extra dependency.
struct Rng(u64);

impl Rng {
    /// The next 64 random bits (splitmix64).
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `n`.
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    /// `N` random bytes.
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        for b in &mut out {
            *b = self.next_u64().to_le_bytes()[0];
        }
        out
    }
}

/// A random valid payload: random nonce, digests, head, generations, and 0
/// to 64 (or sometimes 1024) random vaults, sorted and distinct.
fn random_payload(rng: &mut Rng) -> PairPayload {
    let n = if rng.below(16) == 0 {
        1024
    } else {
        rng.below(65)
    };
    let mut ids: Vec<String> = (0..n)
        .map(|_| format!("vault_{:016x}{:016x}", rng.next_u64(), rng.next_u64()))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let floors = ids
        .iter()
        .map(|id| VaultFloor::new(id, rng.next_u64().max(1)).unwrap())
        .collect();
    let head = HeadTuple {
        deployment: DeploymentId(rng.bytes()),
        generation: rng.next_u64(),
        digest: Digest(rng.bytes()),
    };
    PairPayload::new(
        rng.bytes(),
        PasskeyFloor {
            generation: rng.next_u64().max(1),
            digest: rng.bytes(),
        },
        AnchorRecord::from_head(&head, Digest(rng.bytes())),
        floors,
    )
    .unwrap()
}

/// Round trip, for 512 seeded random payloads: encode then decode gives the
/// same payload; seal then open gives it back; and a random one-byte change
/// to the plaintext either refuses or decodes to bytes that re-encode
/// exactly (the codec has one encoding per payload).
#[test]
fn round_trip_property() {
    let mut rng = Rng(0x0897_fa2c_0dec);
    for case in 0..512 {
        let payload = random_payload(&mut rng);
        let bytes = payload.to_bytes();
        assert_eq!(
            bytes.len(),
            PAYLOAD_FIXED_BYTES + 46 * payload.vault_floors().len()
        );
        assert_eq!(
            PairPayload::from_bytes(&bytes).as_ref(),
            Ok(&payload),
            "case {case}"
        );
        let record = payload.anchor().to_bytes();
        assert_eq!(AnchorRecord::from_bytes(&record), Ok(*payload.anchor()));

        let mut mutated = bytes.clone();
        let at = usize::try_from(rng.below(u64::try_from(bytes.len()).unwrap())).unwrap();
        mutated[at] ^= rng.bytes::<1>()[0] | 1;
        if let Ok(other) = PairPayload::from_bytes(&mutated) {
            assert_eq!(other.to_bytes(), mutated, "case {case}: two encodings");
        }

        if case % 16 == 0 {
            let dek: [u8; 32] = rng.bytes();
            let sealed = seal_pair_payload(&dek, "user_x", "pair-y", &payload).unwrap();
            let expect = PairExpect {
                nonce: payload.nonce(),
                passkey_digest: &payload.passkey().digest,
                stored_floor: None,
            };
            let (opened, _) =
                open_pair_payload(&dek, "user_x", "pair-y", &sealed, &expect).unwrap();
            assert_eq!(opened, payload, "case {case} sealed");
        }
    }
}

/// The split path the extension takes with the platform's AES-GCM (IDs,
/// length, its own open, then the plaintext checks) gives what
/// [`open_pair_payload`] gives, for the vector and for each §6 refusal
/// from check 4 on.
#[test]
fn split_open_path_matches_open_pair_payload() {
    let payload = three_floor_payload();
    let digest = payload.passkey().digest;
    let expect = PairExpect {
        nonce: payload.nonce(),
        passkey_digest: &digest,
        stored_floor: None,
    };
    let ixp1 = payload.to_bytes();
    assert_eq!(
        check_pair_plaintext(&ixp1, &expect),
        Ok((payload.clone(), FloorMerge::TakeReceived))
    );
    assert_eq!(check_sealed_length(MIN_SEALED_BYTES), Ok(()));
    assert_eq!(check_sealed_length(MAX_SEALED_BYTES), Ok(()));
    assert_eq!(
        check_sealed_length(MIN_SEALED_BYTES - 1),
        Err(Refusal::SealedLength)
    );
    assert_eq!(
        check_sealed_length(MAX_SEALED_BYTES + 1),
        Err(Refusal::SealedLength)
    );
    let dek = [9; 32];
    let sealed = seal_pair_payload(&dek, "u", "r", &payload).unwrap();
    let mut other = *payload.nonce();
    other[0] ^= 1;
    let zero = [0; 32];
    let cases = [
        PairExpect {
            nonce: &other,
            passkey_digest: &digest,
            stored_floor: None,
        },
        PairExpect {
            nonce: payload.nonce(),
            passkey_digest: &zero,
            stored_floor: None,
        },
        PairExpect {
            nonce: payload.nonce(),
            passkey_digest: &digest,
            stored_floor: Some(PasskeyFloor {
                generation: payload.passkey().generation,
                digest: zero,
            }),
        },
    ];
    // Success: the split path's value equals the whole open's, for each floor
    // merge outcome (no stored floor, lower, higher, the same floor).
    let generation = payload.passkey().generation;
    let successes = [
        None,
        Some(PasskeyFloor {
            generation: generation - 1,
            digest: zero,
        }),
        Some(PasskeyFloor {
            generation: generation + 1,
            digest: zero,
        }),
        Some(PasskeyFloor { generation, digest }),
    ];
    for stored_floor in successes {
        let case = PairExpect {
            stored_floor,
            ..expect
        };
        let whole = open_pair_payload(&dek, "u", "r", &sealed, &case);
        assert!(whole.is_ok(), "{stored_floor:?}");
        assert_eq!(check_pair_plaintext(&ixp1, &case), whole);
    }
    for case in &cases {
        let split = check_pair_plaintext(&ixp1, case).map(|_| ()).unwrap_err();
        let whole = open_pair_payload(&dek, "u", "r", &sealed, case)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(split, whole);
    }
    let mut bad = ixp1.clone();
    bad.push(0);
    assert_eq!(
        check_pair_plaintext(&bad, &expect).map(|_| ()),
        Err(Refusal::Trailing)
    );
}

/// The check-only paths the browser-peer WASM runs ([`check_fixed`],
/// [`verify_answer_bytes`], [`check_pair_plaintext_merge`]) agree with the
/// decoding paths, refusal for refusal: on every refused vector, and on
/// 2,048 seeded rounds of a one-byte change to a record, an answer and a
/// payload, each with sampled truncations: of the genuine and the changed
/// answer and of a re-tagged changed record on the wire (all tag-length
/// refusals), of the changed payload, and of the record given apart from its
/// tag (the record-length refusal).
#[test]
fn check_only_paths_agree_with_the_decoding_paths() {
    let inp = inputs();
    let digest = origin_digest(inp.origin);
    let agree_record = |bytes: &[u8]| {
        if let Ok(fixed) = <&[u8; ANCHOR_RECORD_BYTES]>::try_from(bytes) {
            assert_eq!(
                check_fixed(fixed),
                AnchorRecord::from_fixed(fixed).map(|_| ())
            );
        }
        let tag = tag_browser(&inp.secret, bytes, &digest);
        let answer = [bytes, &tag[..]].concat();
        assert_eq!(
            verify_answer_bytes(&inp.secret, &digest, &answer),
            check_answer_bytes(&inp.secret, &digest, &answer).map(|_| ())
        );
    };
    let payload = three_floor_payload();
    let expect = PairExpect {
        nonce: payload.nonce(),
        passkey_digest: &payload.passkey().digest,
        stored_floor: None,
    };
    let agree_payload = |bytes: &[u8]| {
        assert_eq!(
            check_pair_plaintext_merge(bytes, &expect),
            check_pair_plaintext(bytes, &expect).map(|(_, merge)| merge)
        );
    };

    for line in section(VECTORS, "refused_anchor_records") {
        agree_record(&unhex(word(line, "bytes")));
    }
    for line in section(VECTORS, "refused_pair_payloads") {
        agree_payload(&unhex(word(line, "bytes")));
    }
    let record = inp.record.to_bytes();
    agree_record(&record);
    let answer = answer(&inp.secret, &inp.record, &digest);
    let ixp1 = payload.to_bytes();
    agree_payload(&ixp1);

    let mut rng = Rng(0x0897_fa2c_c4ec);
    for _ in 0..2048 {
        let mut changed_record = record;
        let at = usize::try_from(rng.below(240)).unwrap();
        changed_record[at] ^= rng.bytes::<1>()[0] | 1;
        agree_record(&changed_record);

        let mut changed_answer = answer;
        let at = usize::try_from(rng.below(272)).unwrap();
        changed_answer[at] ^= rng.bytes::<1>()[0] | 1;
        assert_eq!(
            verify_answer_bytes(&inp.secret, &digest, &changed_answer),
            check_answer_bytes(&inp.secret, &digest, &changed_answer).map(|_| ())
        );
        // Sampled wire truncations: of the answer as relayed (the genuine one and the changed
        // one), and of a changed record re-tagged and relayed as one buffer. On the wire a short
        // record moves where the tag starts (`split_answer` takes 240 bytes), so these all end at
        // the tag-length refusal, and both paths must agree on that.
        let cut = usize::try_from(rng.below(272)).unwrap();
        for truncated in [&answer[..cut], &changed_answer[..cut]] {
            assert_eq!(
                verify_answer_bytes(&inp.secret, &digest, truncated),
                check_answer_bytes(&inp.secret, &digest, truncated).map(|_| ())
            );
        }
        let short_record = &changed_record[..usize::try_from(rng.below(240)).unwrap()];
        agree_record(short_record);
        // The record's own length check (§2 check 1) is reached only with the record and the tag
        // given apart, the way `check_answer` takes them: the tag over the short record passes,
        // then the record is refused for its length.
        assert_eq!(
            check_answer(
                &inp.secret,
                &digest,
                short_record,
                &tag_browser(&inp.secret, short_record, &digest)
            ),
            Err(Refusal::AnchorLength)
        );

        let mut changed_ixp1 = ixp1.clone();
        let at = usize::try_from(rng.below(u64::try_from(changed_ixp1.len()).unwrap())).unwrap();
        changed_ixp1[at] ^= rng.bytes::<1>()[0] | 1;
        agree_payload(&changed_ixp1);
        let cut = usize::try_from(rng.below(u64::try_from(changed_ixp1.len()).unwrap())).unwrap();
        agree_payload(&changed_ixp1[..cut]);
    }
}
