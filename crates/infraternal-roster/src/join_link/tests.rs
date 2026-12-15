//! The join-link core against the contract vectors, byte for byte
//! (`contracts/vectors/join-link/vectors.txt`, made by the independent
//! generator `generate.py`).
//!
//! The vectors file is parsed here, not copied, and every section must be
//! non-empty, so a test can never pass by checking nothing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use super::*;

/// The vectors file, read at compile time so the test needs no file access.
const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/vectors/join-link/vectors.txt"
));

/// The parsed vectors: the top-level values, then each `[section]` as its
/// `key=value` lines in file order (keys repeat in `[refused_links]`).
struct Vectors {
    /// Values before the first section.
    top: BTreeMap<String, String>,
    /// Each section's lines.
    sections: BTreeMap<String, Vec<(String, String)>>,
}

impl Vectors {
    /// Parse [`VECTORS`]. Comment lines start with `#`.
    fn load() -> Self {
        let mut top = BTreeMap::new();
        let mut sections: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let mut current: Option<String> = None;
        for line in VECTORS.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                sections.insert(name.to_owned(), Vec::new());
                current = Some(name.to_owned());
                continue;
            }
            let (key, value) = line.split_once('=').expect("key=value line");
            match &current {
                None => {
                    top.insert(key.to_owned(), value.to_owned());
                }
                Some(section) => sections
                    .get_mut(section)
                    .unwrap()
                    .push((key.to_owned(), value.to_owned())),
            }
        }
        Self { top, sections }
    }

    /// A top-level value.
    fn get(&self, key: &str) -> &str {
        self.top.get(key).unwrap_or_else(|| panic!("vector {key}"))
    }

    /// A section's lines; panics when it is missing or empty.
    fn section(&self, name: &str) -> &[(String, String)] {
        let lines = self
            .sections
            .get(name)
            .unwrap_or_else(|| panic!("section {name}"));
        assert!(!lines.is_empty(), "section {name} is empty");
        lines
    }

    /// One value of a section.
    fn field(&self, section: &str, key: &str) -> &str {
        self.section(section)
            .iter()
            .find(|(k, _)| k == key)
            .map_or_else(|| panic!("{section}.{key}"), |(_, v)| v.as_str())
    }
}

/// Decode lowercase hex.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Encode lowercase hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Decode hex into a fixed array.
fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

/// The shared inputs every tag vector uses.
struct Inputs {
    /// `s`.
    secret: JoinSecret,
    /// The approver's pin.
    pin: Pin,
    /// The genesis digest.
    genesis: Digest,
    /// The proposal ID.
    proposal_id: Digest,
    /// The origin digest.
    origin_digest: [u8; 32],
    /// The test identity key: bytes `(7 + i) mod 256`, not a valid key.
    identity_key: CompositeKey,
}

impl Inputs {
    /// Read the inputs from the top of the file.
    fn load(v: &Vectors) -> Self {
        assert_eq!(
            v.get("identity_key"),
            "bytes (7 + i) mod 256 for i in 0..1984"
        );
        let mut key = Box::new([0; COMPOSITE_KEY_BYTES]);
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::try_from((7 + i) % 256).unwrap();
        }
        let identity_key = CompositeKey(key);
        assert_eq!(
            hex(&identity_key.sha256()),
            v.get("identity_key_sha256"),
            "identity key hash"
        );
        let pin = Pin::from_bytes(&unhex(v.get("pin"))).unwrap();
        assert_eq!(pin.deployment.0, array::<32>(v.get("deployment")));
        assert_eq!(hex(&pin.to_bytes()), v.get("pin"), "pin round trip");
        Self {
            secret: JoinSecret::from_bytes(&unhex(v.get("secret"))).unwrap(),
            pin,
            genesis: Digest(array(v.get("genesis"))),
            proposal_id: Digest(array(v.get("proposal_id"))),
            origin_digest: array(v.get("origin_digest")),
            identity_key,
        }
    }
}

/// The four offer sections of the file.
const OFFER_SECTIONS: [&str; 4] = [
    "offer_system_mesh",
    "offer_system_no_mesh",
    "offer_user_mesh",
    "offer_user_no_mesh",
];

/// The origin digest of the file's origin matches, and so does every
/// canonicalisation case.
#[test]
fn origins_canonicalise_and_hash_as_the_vectors_say() {
    let v = Vectors::load();
    assert_eq!(hex(&origin_digest(v.get("origin"))), v.get("origin_digest"));
    let cases = v.section("origins");
    assert_eq!(cases.len(), 4);
    for (key, value) in cases {
        assert_eq!(key, "origin_in");
        let mut parts = value.split(' ');
        let input = parts.next().unwrap();
        let canonical = parts.next().unwrap().strip_prefix("canonical=").unwrap();
        let digest = parts.next().unwrap().strip_prefix("digest=").unwrap();
        assert_eq!(canonical_origin(input).unwrap(), canonical, "{input}");
        assert_eq!(hex(&origin_digest(canonical)), digest, "{input}");
    }
}

/// The shape check agrees with `canonical_origin` on every vector and on the refused inputs.
#[test]
fn the_shape_check_matches_canonicalisation() {
    let v = Vectors::load();
    for (_, value) in v.section("origins") {
        let mut parts = value.split(' ');
        let input = parts.next().unwrap();
        let canonical = parts.next().unwrap().strip_prefix("canonical=").unwrap();
        assert!(is_canonical_origin(canonical), "{canonical}");
        assert_eq!(
            is_canonical_origin(input),
            canonical_origin(input).unwrap() == input,
            "{input}"
        );
    }
    for origin in [
        "https://[::1]:8443",
        "https://10.0.0.1",
        "https://a-b.example:1",
        "https://a.example:65535",
        "https://a.example:442",
        "https://a.example:444",
        "https://[2001:db8::1]",
        "https://a",
    ] {
        assert!(is_canonical_origin(origin), "{origin}");
        assert_eq!(canonical_origin(origin).unwrap(), origin);
    }
    for origin in [
        "https://mesh.example.org/",
        "https://mesh.example.org:443",
        "https://mesh.example.org.",
        "https://Mesh.example.org",
        "http://mesh.example.org",
        "https://mesh..example.org",
        "https://mesh.example.org:",
        "https://mesh.example.org:08443",
        "https://mesh.example.org:99999",
        "https://user@mesh.example.org",
        "https://",
        "https://[::1",
        "https://b\u{fc}cher.example",
        "https://a.example:65536",
        "https://a.example:100000",
        "https://a.example:0",
        "https://a.example:+443",
        "https://a.example:1a",
        "https://a.example:-1",
        "https://.a.example",
        "https://a.example..",
        "https://[",
        "https://[]",
        "https://[]:8443",
        "https://[::1]:",
        "https://[::G]",
        "https://a_b.example",
        "https://a.example/x",
        "https:/a.example",
        "https://:8443",
        "",
    ] {
        assert!(!is_canonical_origin(origin), "{origin}");
    }
}

/// Inputs that are not a bare https origin are refused.
#[test]
fn non_origins_are_refused() {
    for input in [
        "http://mesh.example.org",
        "https://user@mesh.example.org",
        "https://mesh.example.org/path",
        "https://mesh.example.org/?q=1",
        "https://mesh.example.org/#x",
        "mesh.example.org",
        "https://.",
        "",
    ] {
        assert!(canonical_origin(input).is_err(), "{input}");
    }
    assert_eq!(
        canonical_origin("https://mesh.example.org/").unwrap(),
        "https://mesh.example.org"
    );
}

/// Every offer encodes, hashes and tags exactly as the vectors say, and
/// parses back to the same fields.
#[test]
fn offers_and_tags_match_the_vectors() {
    let v = Vectors::load();
    let inputs = Inputs::load(&v);
    for section in OFFER_SECTIONS {
        let bytes = unhex(v.field(section, "offer"));
        let (mut parsed, key_hash) = HostOffer::parse(&bytes).unwrap();
        assert_eq!(key_hash, inputs.identity_key.sha256(), "{section}");
        assert_eq!(
            parsed.installation_id.0,
            array::<16>(v.get("installation")),
            "{section}"
        );
        parsed.identity_key = inputs.identity_key.clone();
        assert_eq!(hex(&parsed.to_bytes()), hex(&bytes), "{section} encode");
        let rebuilt = HostOffer::new(
            parsed.installation_id,
            parsed.identity_key.clone(),
            parsed.wireguard_key,
            parsed.mode,
            parsed.execution_uid,
            parsed.name.clone(),
        )
        .unwrap();
        assert_eq!(rebuilt, parsed, "{section}");

        let digest = offer_digest(&bytes);
        assert_eq!(hex(&digest), v.field(section, "offer_digest"), "{section}");
        assert_eq!(parsed.digest(), digest, "{section}");
        let s = &inputs.secret;
        let machine = tag_machine(s, &digest);
        let approver = tag_approver(
            s,
            &digest,
            &inputs.pin,
            &inputs.genesis,
            &inputs.proposal_id,
            &inputs.origin_digest,
        );
        let anchor = tag_anchor(
            s,
            &digest,
            &inputs.pin,
            &inputs.genesis,
            &inputs.origin_digest,
        );
        assert_eq!(hex(&machine), v.field(section, "tag_machine"), "{section}");
        assert_eq!(
            hex(&approver),
            v.field(section, "tag_approver"),
            "{section}"
        );
        assert_eq!(hex(&anchor), v.field(section, "tag_anchor"), "{section}");
        check_tag_machine(s, &digest, &machine).unwrap();
        check_tag_approver(
            s,
            &digest,
            &inputs.pin,
            &inputs.genesis,
            &inputs.proposal_id,
            &inputs.origin_digest,
            &approver,
        )
        .unwrap();
        check_tag_anchor(
            s,
            &digest,
            &inputs.pin,
            &inputs.genesis,
            &inputs.origin_digest,
            &anchor,
        )
        .unwrap();

        // The approver's order: the tag passes, the offer parses, the key
        // hash matches, and only then is the key parsed. The test key is
        // not a valid composite key, so opening stops exactly there.
        assert_eq!(
            HostOffer::open(s, &bytes, &inputs.identity_key.0[..], &machine),
            Err(OfferError::IdentityKey("not a composite key")),
            "{section}"
        );
        // A key whose hash differs is refused before parsing.
        let mut other = inputs.identity_key.0.to_vec();
        other[0] ^= 1;
        assert_eq!(
            HostOffer::open(s, &bytes, &other, &machine),
            Err(OfferError::IdentityKey("hash differs from the offer")),
            "{section}"
        );
        assert_eq!(
            HostOffer::open(s, &bytes, &other[..100], &machine),
            Err(OfferError::IdentityKey("not 1,984 bytes")),
            "{section}"
        );
        // A bad tag is refused before the offer is even parsed.
        assert_eq!(
            HostOffer::open(s, &bytes, &inputs.identity_key.0[..], &approver),
            Err(OfferError::Tag(TagError::Mismatch)),
            "{section}"
        );
    }
}

/// Map one refused-tag vector to the error it must give.
fn expected_tag_error(value: &str) -> TagError {
    if value.len() == 2 * TAG_BYTES {
        TagError::Mismatch
    } else {
        TagError::WrongLength
    }
}

/// Every refused tag fails, each with the right error, for all three kinds.
#[test]
fn refused_tags_fail() {
    let v = Vectors::load();
    let inputs = Inputs::load(&v);
    let digest = offer_digest(&unhex(v.field("offer_system_mesh", "offer")));
    let s = &inputs.secret;

    let machine = v.section("refused_machine_tags");
    assert_eq!(machine.len(), 6);
    for (name, value) in machine {
        let tag = unhex(value);
        assert_eq!(
            check_tag_machine(s, &digest, &tag),
            Err(expected_tag_error(value)),
            "machine {name}"
        );
    }

    let approver = v.section("refused_approver_tags");
    assert_eq!(approver.len(), 10);
    for (name, value) in approver {
        let tag = unhex(value);
        assert_eq!(
            check_tag_approver(
                s,
                &digest,
                &inputs.pin,
                &inputs.genesis,
                &inputs.proposal_id,
                &inputs.origin_digest,
                &tag
            ),
            Err(expected_tag_error(value)),
            "approver {name}"
        );
    }

    let anchor = v.section("refused_anchor_tags");
    assert_eq!(anchor.len(), 9);
    for (name, value) in anchor {
        let tag = unhex(value);
        assert_eq!(
            check_tag_anchor(
                s,
                &digest,
                &inputs.pin,
                &inputs.genesis,
                &inputs.origin_digest,
                &tag
            ),
            Err(expected_tag_error(value)),
            "anchor {name}"
        );
    }
}

/// Every refused offer fails the strict parse, and also fails `open` when
/// its `tag_machine` is valid, so the refusal is the offer rule itself.
#[test]
fn refused_offers_fail() {
    let v = Vectors::load();
    let inputs = Inputs::load(&v);
    let refused = v.section("refused_offers");
    assert_eq!(refused.len(), 17);
    for (name, value) in refused {
        let bytes = unhex(value);
        assert!(HostOffer::parse(&bytes).is_err(), "{name}");
        let tag = tag_machine(&inputs.secret, &offer_digest(&bytes));
        let opened = HostOffer::open(&inputs.secret, &bytes, &inputs.identity_key.0[..], &tag);
        assert!(
            matches!(opened, Err(OfferError::Invalid(_) | OfferError::Decode(_))),
            "{name}: {opened:?}"
        );
    }
}

/// A host cannot build an offer that an approver would refuse.
#[test]
fn hosts_build_only_valid_offers() {
    let v = Vectors::load();
    let key = Inputs::load(&v).identity_key;
    let id = InstallationId([1; 16]);
    let build =
        |wg, mode, uid, name: &str| HostOffer::new(id, key.clone(), wg, mode, uid, name.to_owned());
    assert!(build(None, InstallMode::System, None, "ok").is_ok());
    assert!(build(None, InstallMode::User, Some(1000), "ok").is_ok());
    assert!(build(Some([0; 32]), InstallMode::System, None, "ok").is_err());
    assert!(build(None, InstallMode::System, Some(1000), "ok").is_err());
    assert!(build(None, InstallMode::User, None, "ok").is_err());
    assert!(build(None, InstallMode::User, Some(0), "ok").is_err());
    assert!(build(None, InstallMode::System, None, "").is_err());
    assert!(build(None, InstallMode::System, None, &"a".repeat(129)).is_err());
    assert!(build(None, InstallMode::System, None, &"a".repeat(128)).is_ok());
    for bad in ["a b", "a/b", "a@b", "é", "a\u{202e}b"] {
        assert!(
            build(None, InstallMode::System, None, bad).is_err(),
            "{bad}"
        );
    }
}

/// The link formats exactly as the vector, parses back to the same code and
/// secret, and every refused link is refused.
#[test]
fn links_match_the_vectors() {
    let v = Vectors::load();
    let inputs = Inputs::load(&v);
    let origin = v.get("origin");
    let code = v.get("user_code");
    let link = format_link(origin, code, &inputs.secret).unwrap();
    assert_eq!(link.as_str(), v.get("link"));
    let parsed = parse_link(&link, &[origin]).unwrap();
    assert_eq!(parsed.user_code, code);
    assert_eq!(parsed.secret.expose(), inputs.secret.expose());
    // Another configured origin first does not stop a match on the second.
    assert!(parse_link(&link, &["https://other.example", origin]).is_ok());

    let refused = v.section("refused_links");
    assert_eq!(refused.len(), 22);
    for (key, link) in refused {
        assert_eq!(key, "refuse");
        assert!(parse_link(link, &[origin]).is_err(), "{link}");
    }

    // Formatting refuses a non-canonical origin or a bad user code.
    assert!(format_link("https://mesh.example.org:8443/", code, &inputs.secret).is_err());
    assert!(format_link("https://Mesh.example.org:8443", code, &inputs.secret).is_err());
    assert!(format_link(origin, "short", &inputs.secret).is_err());
    assert!(format_link(origin, "AbCdEfGhIjKlMn+p", &inputs.secret).is_err());
}

/// An origin that is a text prefix of another never hides it: a link from
/// `https://a.example:8443` or `https://a.example.org` parses even when
/// `https://a.example` is configured first, and one from `https://a.example`
/// still does when the longer origins come first.
#[test]
fn an_origin_that_prefixes_another_does_not_shadow_it() {
    let v = Vectors::load();
    let inputs = Inputs::load(&v);
    let code = v.get("user_code");
    let origins = [
        "https://a.example",
        "https://a.example:8443",
        "https://a.example.org",
    ];
    for origin in origins {
        let link = format_link(origin, code, &inputs.secret).unwrap();
        let parsed = parse_link(&link, &origins).unwrap();
        assert_eq!(parsed.user_code, code, "{origin}");
        let mut reversed = origins;
        reversed.reverse();
        assert!(parse_link(&link, &reversed).is_ok(), "{origin} reversed");
    }
    // A link from an origin that is not configured is still refused, and a
    // path after a configured origin is still a path.
    let other = format_link("https://a.example.net", code, &inputs.secret).unwrap();
    assert_eq!(
        parse_link(&other, &origins).unwrap_err(),
        LinkError::Shape("not from this server")
    );
    let pathed = format_link("https://a.example", code, &inputs.secret)
        .unwrap()
        .replacen("/#join=", "/x/#join=", 1);
    assert_eq!(
        parse_link(&pathed, &origins).unwrap_err(),
        LinkError::Shape("path or fragment")
    );
}

/// A default HTTPS origin cannot shadow an accepted origin on another port.
#[test]
fn a_prefix_origin_does_not_shadow_a_configured_port() {
    let parsed = parse_link(
        "https://a.example:8443/#join=AbCdEfGhIjKlMnOp&k=oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8",
        &["https://a.example", "https://a.example:8443"],
    )
    .unwrap();
    assert_eq!(parsed.user_code, "AbCdEfGhIjKlMnOp");
}

/// A link whose key decodes to 32 zero bytes is refused: that is a wiped secret, which anyone
/// can compute tags under.
#[test]
fn a_link_with_an_all_zero_key_is_refused() {
    let zero = format!(
        "https://a.example/#join=AbCdEfGhIjKlMnOp&k={}",
        "A".repeat(43)
    );
    assert_eq!(
        parse_link(&zero, &["https://a.example"]).unwrap_err(),
        LinkError::Shape("key is all zero")
    );
}

/// Secrets and tags of the wrong length are refused, so is an all-zero
/// (wiped) secret, and a secret never shows in debug output.
#[test]
fn lengths_are_exact_and_secrets_stay_hidden() {
    assert_eq!(
        JoinSecret::from_bytes(&[1; 31]).unwrap_err(),
        TagError::WrongLength
    );
    assert_eq!(
        JoinSecret::from_bytes(&[1; 33]).unwrap_err(),
        TagError::WrongLength
    );
    // A wiped copy is never taken for a secret; one nonzero byte is enough to be one.
    assert_eq!(
        JoinSecret::from_bytes(&[0; 32]).unwrap_err(),
        TagError::Wiped
    );
    let mut one = [0; 32];
    one[31] = 1;
    assert!(JoinSecret::from_bytes(&one).is_ok());
    let secret = JoinSecret::from_bytes(&[0xab; 32]).unwrap();
    assert_eq!(format!("{secret:?}"), "JoinSecret(..)");
    let digest = [0; 32];
    let tag = tag_machine(&secret, &digest);
    let mut long = tag.to_vec();
    long.push(0);
    assert_eq!(
        check_tag_machine(&secret, &digest, &long),
        Err(TagError::WrongLength)
    );
    assert_ne!(JoinSecret::random().unwrap().expose(), &[0; 32]);
}

/// The contract's labels are the ones the tags use.
#[test]
fn labels_are_the_contract_labels() {
    assert_eq!(labels::MACHINE, "infraternal/join-link/machine/v1");
    assert_eq!(labels::APPROVER, "infraternal/join-link/approver/v1");
    assert_eq!(labels::ANCHOR, "infraternal/join-link/anchor/v1");
    assert_eq!(labels::ORIGIN, "infraternal/setup-key/origin/v1");
}

/// A live host record with fake (unparsed) keys derived from `n`, for filling a state.
fn filler(n: u32) -> MachineRecord {
    let mut id = [0xee; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    let mut key = Box::new([0x33; COMPOSITE_KEY_BYTES]);
    key[..4].copy_from_slice(&n.to_be_bytes());
    let last = COMPOSITE_KEY_BYTES - 4;
    key[last..].copy_from_slice(&n.to_be_bytes());
    MachineRecord {
        installation_id: InstallationId(id),
        owner: AccountId([1; 16]),
        identity_key: CompositeKey(key),
        wireguard_key: None,
        kind: MachineKind::Host,
        mode: InstallMode::System,
        execution_uid: None,
        mesh_v4: None,
        mesh_v6: None,
        tags: Vec::new(),
    }
}

/// A valid offer with a real, fresh identity key.
fn real_offer() -> HostOffer {
    let secret = infraternal_sig::SecretKey::generate().unwrap();
    HostOffer::new(
        InstallationId([0x42; 16]),
        CompositeKey::from_public(secret.public_key()),
        None,
        InstallMode::System,
        None,
        "build-01".to_owned(),
    )
    .unwrap()
}

/// Each roster limit gets its own refusal: a full host count refuses an add as
/// `HostLimit`; a full key history refuses both an add and a key
/// replacement as `KeyHistoryFull`.
#[test]
fn each_limit_has_its_own_refusal() {
    let offer = real_offer();
    let mut state = RosterState::empty(crate::DeploymentId([9; 32]));
    let max = u32::try_from(crate::limits::MAX_MACHINES).unwrap();
    for n in 0..max {
        state.insert_machine(filler(n));
    }
    assert_eq!(
        which_operation(&state, &offer),
        JoinOperation::Refuse(JoinRefusal::HostLimit)
    );

    let mut state = RosterState::empty(crate::DeploymentId([9; 32]));
    let live = offer.record(AccountId([1; 16]), None, None, Vec::new());
    state.insert_machine(live);
    for n in 0..crate::limits::MAX_RETIRED_MACHINES - 1 {
        let mut id = [0xff; 16];
        id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        let id = InstallationId(id);
        state.retired_machines.insert(
            id,
            crate::record::Retirement {
                installation_id: id,
                identity_ed25519: [0; 32],
                identity_mldsa: [0; 32],
                wireguard_key: [0; 32],
            },
        );
    }
    let mut replace = real_offer();
    replace.installation_id = offer.installation_id;
    assert_eq!(
        which_operation(&state, &replace),
        JoinOperation::Refuse(JoinRefusal::KeyHistoryFull)
    );
    let mut add = real_offer();
    add.installation_id = InstallationId([0x43; 16]);
    assert_eq!(
        which_operation(&state, &add),
        JoinOperation::Refuse(JoinRefusal::KeyHistoryFull)
    );
}
