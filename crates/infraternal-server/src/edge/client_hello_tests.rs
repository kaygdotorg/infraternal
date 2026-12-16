//! Tests of the `ClientHello` peek: real hellos captured from browsers and command-line clients, every refusal rule on
//! a hand-built hello, record splitting at every size, and a seeded property run over mutated hellos (#1124).
//!
//! The captured hellos live in `fuzz/corpus/edge_client_hello`, so they are also the fuzz target's seed corpus and
//! this file replays that corpus on the stable toolchain (ENGINEERING P5). They were captured on 2026-12-16 from
//! loopback with a listener that kept only the first flight: they hold public randoms and public key shares, no
//! secret.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unreachable,
    // The crate allows unwrap in tests; this module's own deny list would otherwise override that.
    clippy::unwrap_used
)]

use super::*;

/// One captured hello and what the peek must read from it.
struct Fixture {
    /// File name in the corpus folder.
    file: &'static str,
    /// Its bytes, compiled in so the table cannot silently lose a row.
    bytes: &'static [u8],
    /// The expected site name.
    server_name: Option<&'static str>,
    /// The expected ALPN list.
    alpn: &'static [&'static [u8]],
    /// The expected `supported_versions` offer of TLS 1.3.
    offers_tls13: bool,
    /// The expected fallback marker.
    fallback_scsv: bool,
}

/// Compiles in one corpus file.
macro_rules! corpus {
    ($name:literal) => {
        include_bytes!(concat!("../../../../fuzz/corpus/edge_client_hello/", $name))
    };
}

/// Every captured hello. The decoded values were checked against an independent reader (Python, in the lane's
/// evidence folder) when they were captured.
const FIXTURES: &[Fixture] = &[
    Fixture {
        file: "chromium_h2_sni.bin",
        bytes: corpus!("chromium_h2_sni.bin"),
        server_name: Some("edge.example.com"),
        alpn: &[b"h2", b"http/1.1"],
        offers_tls13: true,
        fallback_scsv: false,
    },
    Fixture {
        file: "curl_h2_sni.bin",
        bytes: corpus!("curl_h2_sni.bin"),
        server_name: Some("edge.example.com"),
        alpn: &[b"h2", b"http/1.1"],
        offers_tls13: true,
        fallback_scsv: false,
    },
    Fixture {
        file: "curl_ip_literal.bin",
        bytes: corpus!("curl_ip_literal.bin"),
        server_name: None,
        alpn: &[b"h2", b"http/1.1"],
        offers_tls13: true,
        fallback_scsv: false,
    },
    Fixture {
        file: "openssl_acme_tls1.bin",
        bytes: corpus!("openssl_acme_tls1.bin"),
        server_name: Some("edge.example.com"),
        alpn: &[b"acme-tls/1"],
        offers_tls13: true,
        fallback_scsv: false,
    },
    Fixture {
        file: "openssl_no_sni.bin",
        bytes: corpus!("openssl_no_sni.bin"),
        server_name: None,
        alpn: &[],
        offers_tls13: true,
        fallback_scsv: false,
    },
    Fixture {
        file: "openssl_tls12_fallback_scsv.bin",
        bytes: corpus!("openssl_tls12_fallback_scsv.bin"),
        server_name: Some("edge.example.com"),
        alpn: &[],
        offers_tls13: false,
        fallback_scsv: true,
    },
    Fixture {
        file: "openssl_tls12_sni.bin",
        bytes: corpus!("openssl_tls12_sni.bin"),
        server_name: Some("edge.example.com"),
        alpn: &[b"http/1.1"],
        offers_tls13: false,
        fallback_scsv: false,
    },
    Fixture {
        file: "python_sni.bin",
        bytes: corpus!("python_sni.bin"),
        server_name: Some("edge.example.com"),
        alpn: &[b"h2", b"http/1.1"],
        offers_tls13: true,
        fallback_scsv: false,
    },
];

/// Peeks with a fresh scratch and returns an owned summary, so tests can compare answers from different buffers.
fn read(input: &[u8]) -> Summary {
    let mut scratch = Scratch::new();
    Summary::of(peek(input, &mut scratch))
}

/// An owned copy of a [`Peek`] answer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Summary {
    /// [`Peek::NeedMore`].
    NeedMore(usize),
    /// [`Peek::Parsed`], with the name, the kept protocols, the total offered, the legacy facts and the length.
    Parsed(Option<String>, Vec<Vec<u8>>, usize, Legacy, usize),
    /// [`Peek::NotTls`].
    NotTls,
    /// [`Peek::Malformed`].
    Malformed(Malformed),
}

impl Summary {
    /// Copies a [`Peek`].
    fn of(peek: Peek<'_>) -> Self {
        match peek {
            Peek::NeedMore(n) => Self::NeedMore(n),
            Peek::Parsed(hello) => Self::Parsed(
                hello.server_name.map(str::to_owned),
                hello
                    .alpn
                    .protocols()
                    .iter()
                    .map(|p| Vec::from(*p))
                    .collect(),
                hello.alpn.offered(),
                hello.legacy,
                hello.len,
            ),
            Peek::NotTls => Self::NotTls,
            Peek::Malformed(reason) => Self::Malformed(reason),
        }
    }

    /// The same answer with the length and record version left out, for comparing re-framed copies of a hello.
    fn content(&self) -> Self {
        match self {
            Self::Parsed(name, alpn, offered, legacy, _) => Self::Parsed(
                name.clone(),
                alpn.clone(),
                *offered,
                Legacy {
                    record_version: 0,
                    ..*legacy
                },
                0,
            ),
            other => other.clone(),
        }
    }
}

/// The handshake message (header and body) inside a captured single-record hello.
fn message_of(fixture: &[u8]) -> &[u8] {
    &fixture[RECORD_HEADER..]
}

/// Frames a handshake message into records of at most `size` payload bytes each.
fn frame(message: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in message.chunks(size) {
        out.extend_from_slice(&[CONTENT_HANDSHAKE, 3, 1]);
        out.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Builds a TLS 1.3 style hello with `extensions`, each a type and its raw data, in one record.
fn hello(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (kind, data) in extensions {
        block.extend_from_slice(&kind.to_be_bytes());
        block.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        block.extend_from_slice(data);
    }
    hello_with(&[0x13, 0x01], &[0], Some(&block))
}

/// Builds a hello body with the given cipher suites, compression methods and optional extensions block, framed as
/// one record.
fn hello_with(suites: &[u8], compression: &[u8], extensions: Option<&[u8]>) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7; 32]);
    body.push(32);
    body.extend_from_slice(&[9; 32]);
    body.extend_from_slice(&u16::try_from(suites.len()).unwrap().to_be_bytes());
    body.extend_from_slice(suites);
    body.push(u8::try_from(compression.len()).unwrap());
    body.extend_from_slice(compression);
    if let Some(block) = extensions {
        body.extend_from_slice(&u16::try_from(block.len()).unwrap().to_be_bytes());
        body.extend_from_slice(block);
    }
    frame(&handshake(&body), MAX_RECORD)
}

/// Wraps a body in a `client_hello` handshake header.
fn handshake(body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut message = vec![CLIENT_HELLO, len[1], len[2], len[3]];
    message.extend_from_slice(body);
    message
}

/// `server_name` extension data naming `names`, each as a `host_name` entry.
fn sni(names: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for name in names {
        list.push(HOST_NAME);
        list.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        list.extend_from_slice(name);
    }
    let mut data = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
    data.extend_from_slice(&list);
    data
}

/// ALPN extension data offering `protocols`.
fn alpn_data(protocols: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for protocol in protocols {
        list.push(u8::try_from(protocol.len()).unwrap());
        list.extend_from_slice(protocol);
    }
    let mut data = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
    data.extend_from_slice(&list);
    data
}

/// The refusal reason for `input`, or a panic naming what came back instead.
fn refused(input: &[u8]) -> Malformed {
    match read(input) {
        Summary::Malformed(reason) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The site name read from a hello naming `name`, or the refusal.
fn name_result(name: &[u8]) -> Result<Option<String>, Malformed> {
    match read(&hello(&[(EXT_SERVER_NAME, sni(&[name]))])) {
        Summary::Parsed(name, ..) => Ok(name),
        Summary::Malformed(reason) => Err(reason),
        other => panic!("expected an answer, got {other:?}"),
    }
}

/// Every captured hello yields the name, protocols and version facts its client sent, and its exact length.
#[test]
fn captured_hellos_read_as_their_clients_sent_them() {
    for fixture in FIXTURES {
        let mut scratch = Scratch::new();
        let Peek::Parsed(hello) = peek(fixture.bytes, &mut scratch) else {
            panic!("{} did not parse", fixture.file);
        };
        assert_eq!(hello.server_name, fixture.server_name, "{}", fixture.file);
        assert_eq!(hello.alpn.protocols(), fixture.alpn, "{}", fixture.file);
        assert_eq!(hello.alpn.offered(), fixture.alpn.len(), "{}", fixture.file);
        assert_eq!(
            hello.legacy.offers_tls13, fixture.offers_tls13,
            "{}",
            fixture.file
        );
        assert_eq!(
            hello.legacy.fallback_scsv, fixture.fallback_scsv,
            "{}",
            fixture.file
        );
        assert!(hello.legacy.has_extensions, "{}", fixture.file);
        assert_eq!(hello.legacy.record_version, 0x0301, "{}", fixture.file);
        assert_eq!(hello.legacy.client_version, 0x0303, "{}", fixture.file);
        assert_eq!(hello.len, fixture.bytes.len(), "{}", fixture.file);
    }
}

/// The certificate challenge is recognised only when `acme-tls/1` is the one protocol offered.
#[test]
fn only_the_challenge_hello_offers_acme_tls_alone() {
    for fixture in FIXTURES {
        let mut scratch = Scratch::new();
        let Peek::Parsed(hello) = peek(fixture.bytes, &mut scratch) else {
            panic!("{} did not parse", fixture.file);
        };
        assert_eq!(
            hello.alpn.is_only(b"acme-tls/1"),
            fixture.file == "openssl_acme_tls1.bin",
            "{}",
            fixture.file
        );
    }
    // A client offering the challenge protocol among others is not the CA's challenge (RFC 8737 section 3).
    let mixed = hello(&[(EXT_ALPN, alpn_data(&[b"acme-tls/1", b"h2"]))]);
    let mut scratch = Scratch::new();
    let Peek::Parsed(hello) = peek(&mixed, &mut scratch) else {
        panic!("mixed hello did not parse");
    };
    assert!(!hello.alpn.is_only(b"acme-tls/1"));
}

/// Every file in the fuzz seed folder parses, and every one has a row in the table above.
#[test]
fn the_whole_corpus_folder_replays() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus/edge_client_hello");
    let mut replayed = 0;
    for entry in std::fs::read_dir(&folder).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            matches!(read(&bytes), Summary::Parsed(..)),
            "{}",
            path.display()
        );
        replayed += 1;
    }
    assert_eq!(
        replayed,
        FIXTURES.len(),
        "every corpus file has a row in FIXTURES"
    );
}

/// Each cut of a real hello asks for strictly more bytes, never past its end.
#[test]
fn every_prefix_asks_for_more_until_the_hello_is_whole() {
    for fixture in FIXTURES {
        let whole = read(fixture.bytes);
        for cut in 0..fixture.bytes.len() {
            match read(&fixture.bytes[..cut]) {
                Summary::NeedMore(n) => {
                    assert!(
                        n > cut && n <= fixture.bytes.len(),
                        "{} at {cut}: {n}",
                        fixture.file
                    );
                }
                other => panic!("{} at {cut}: {other:?}", fixture.file),
            }
        }
        assert!(matches!(whole, Summary::Parsed(..)));
    }
}

/// A hello cut into records of any size reads the same as the one-record original.
#[test]
fn a_hello_split_across_records_reads_the_same() {
    for fixture in FIXTURES {
        let message = message_of(fixture.bytes);
        let whole = read(fixture.bytes).content();
        for size in [1, 2, 3, 4, 5, 7, 64, 255, 256, 511, 1000, message.len() - 1] {
            let framed = frame(message, size);
            // The record cap comes first: past it, even a hello that would fit in `MAX_PEEK` is refused.
            if message.len().div_ceil(size) > MAX_RECORDS {
                assert_eq!(
                    refused(&framed),
                    Malformed::TooManyRecords,
                    "{} by {size}",
                    fixture.file
                );
                continue;
            }
            if framed.len() > MAX_PEEK {
                assert_eq!(
                    refused(&framed),
                    Malformed::TooLarge,
                    "{} by {size}",
                    fixture.file
                );
                continue;
            }
            let answer = read(&framed);
            assert_eq!(answer.content(), whole, "{} by {size}", fixture.file);
            let Summary::Parsed(.., len) = answer else {
                unreachable!()
            };
            assert_eq!(len, framed.len(), "{} by {size}", fixture.file);
            // A prefix of a split hello still only ever asks for more.
            for cut in (0..framed.len()).step_by(97) {
                let Summary::NeedMore(n) = read(&framed[..cut]) else {
                    panic!("{} by {size} at {cut}", fixture.file);
                };
                assert!(n > cut && n <= framed.len());
            }
        }
    }
}

/// Records after the hello (early data, garbage) do not change the answer or its length.
#[test]
fn bytes_after_the_hello_are_left_alone() {
    for fixture in FIXTURES {
        let mut stream = fixture.bytes.to_vec();
        stream.extend_from_slice(&[23, 3, 3, 0, 5, 1, 2, 3, 4, 5]);
        stream.extend_from_slice(b"anything at all");
        assert_eq!(read(&stream), read(fixture.bytes), "{}", fixture.file);
    }
}

/// Plain HTTP, SSH, an SSL 2 style hello and other record types are not TLS, and a short start asks for a header.
#[test]
fn other_protocols_are_not_tls() {
    let inputs: [&[u8]; 7] = [
        b"GET / HTTP/1.1\r\n",
        b"PRI * HTTP/2.0\r\n",
        b"SSH-2.0-x\r\n",
        &[0x80, 0x2e, 0x01, 0x03, 0x01],
        &[22, 2, 0, 0, 5],
        &[22, 3, 5, 0, 5],
        &[23, 3, 3, 0, 5],
    ];
    for input in inputs {
        assert_eq!(read(input), Summary::NotTls, "{input:?}");
    }
    assert_eq!(read(&[]), Summary::NeedMore(RECORD_HEADER));
    assert_eq!(read(&[22]), Summary::NeedMore(RECORD_HEADER));
}

/// Record framing: empty, too long, wrong type or version between fragments, a second message, the size budget.
#[test]
fn record_rules() {
    assert_eq!(refused(&[22, 3, 1, 0, 0]), Malformed::EmptyRecord);
    assert_eq!(refused(&[22, 3, 1, 0x40, 1]), Malformed::RecordTooLong);
    // A record of exactly the limit is allowed (and then needs its bytes).
    assert_eq!(
        read(&[22, 3, 1, 0x40, 0, CLIENT_HELLO]),
        Summary::NeedMore(MAX_PEEK)
    );
    assert_eq!(
        refused(&[22, 3, 1, 0, 4, 2, 0, 0, 0]),
        Malformed::NotClientHello
    );
    // The hello's own length can never fit in `MAX_PEEK` together with its record headers.
    assert_eq!(
        refused(&[22, 3, 1, 0, 4, CLIENT_HELLO, 0, 0x40, 0]),
        Malformed::TooLarge
    );

    let message = message_of(FIXTURES[1].bytes);
    let mut split = frame(message, 100);
    // A second record of another type between the fragments.
    let at = RECORD_HEADER + 100;
    split[at] = 21;
    assert_eq!(refused(&split), Malformed::UnexpectedRecord);
    split[at] = CONTENT_HANDSHAKE;
    split[at + 2] = 3;
    assert_eq!(refused(&split), Malformed::UnexpectedRecord);
    split[at + 2] = 1;
    assert!(matches!(read(&split), Summary::Parsed(..)));

    // Another handshake message after the hello, in the same record or in the last fragment.
    let mut extra = message.to_vec();
    extra.extend_from_slice(&[CLIENT_HELLO, 0, 0, 0]);
    assert_eq!(
        refused(&frame(&extra, MAX_RECORD)),
        Malformed::TrailingHandshake
    );
    assert_eq!(refused(&frame(&extra, 100)), Malformed::TrailingHandshake);

    // Records adding up past `MAX_PEEK` stop at the limit (28 records, within the record cap).
    let mut long = vec![CLIENT_HELLO, 0, 0x3f, 0xf0];
    long.resize(0x3ff4, 0);
    assert_eq!(refused(&frame(&long, 600)), Malformed::TooLarge);

    // A hello may span `MAX_RECORDS` records but not one more: the browser hello's 1,919-byte message in 60-byte
    // records takes 32 of them, in 59-byte records 33.
    let browser = message_of(FIXTURES[0].bytes);
    assert_eq!(browser.len().div_ceil(60), MAX_RECORDS);
    assert!(matches!(read(&frame(browser, 60)), Summary::Parsed(..)));
    assert_eq!(browser.len().div_ceil(59), MAX_RECORDS + 1);
    let too_many = frame(browser, 59);
    assert_eq!(refused(&too_many), Malformed::TooManyRecords);
    // Refused as soon as the 32nd record is complete, before the 33rd record's header arrives.
    assert_eq!(
        refused(&too_many[..MAX_RECORDS * (RECORD_HEADER + 59)]),
        Malformed::TooManyRecords
    );

    // A first record longer than the message it starts is refused from its two headers, without waiting for the
    // rest of the record.
    assert_eq!(
        refused(&[22, 3, 1, 0x40, 0, CLIENT_HELLO, 0, 0, 10]),
        Malformed::TrailingHandshake
    );
}

/// `ClientHello` body framing: truncation, session id, cipher suites, compression, trailing bytes.
#[test]
fn body_framing_rules() {
    assert_eq!(
        refused(&frame(&handshake(&[3, 3]), MAX_RECORD)),
        Malformed::Truncated
    );
    let mut long_session = vec![3, 3];
    long_session.extend_from_slice(&[0; 32]);
    long_session.push(33);
    long_session.extend_from_slice(&[0; 33]);
    long_session.extend_from_slice(&[0, 2, 0x13, 1, 1, 0]);
    assert_eq!(
        refused(&frame(&handshake(&long_session), MAX_RECORD)),
        Malformed::BadSessionId
    );
    assert_eq!(
        refused(&hello_with(&[], &[0], None)),
        Malformed::BadCipherSuites
    );
    assert_eq!(
        refused(&hello_with(&[0x13, 1, 0x13], &[0], None)),
        Malformed::BadCipherSuites
    );
    assert_eq!(
        refused(&hello_with(&[0x13, 1], &[], None)),
        Malformed::BadCompression
    );
    assert_eq!(
        refused(&hello_with(&[0x13, 1], &[1], None)),
        Malformed::BadCompression
    );
    // An old hello with no extensions block is fine, and has no name.
    let Summary::Parsed(name, alpn, _, legacy, _) = read(&hello_with(&[0, 0x2f], &[1, 0], None))
    else {
        panic!("old hello did not parse");
    };
    assert_eq!((name, alpn.len(), legacy.has_extensions), (None, 0, false));
    // Bytes after the extensions block.
    let mut body = hello_with(&[0x13, 1], &[0], Some(&[]));
    body.push(0);
    let message = handshake(&body[RECORD_HEADER + HANDSHAKE_HEADER..]);
    assert_eq!(
        refused(&frame(&message, MAX_RECORD)),
        Malformed::TrailingBytes
    );
    // An extension whose length runs past the block.
    assert_eq!(
        refused(&hello_with(&[0x13, 1], &[0], Some(&[0, 99, 0, 9, 1]))),
        Malformed::Truncated
    );
}

/// A repeated `server_name`, ALPN or `supported_versions` extension is refused.
#[test]
fn a_second_name_or_protocol_list_is_refused() {
    let name = (EXT_SERVER_NAME, sni(&[b"a.example"]));
    let protocols = (EXT_ALPN, alpn_data(&[b"h2"]));
    let versions = (EXT_SUPPORTED_VERSIONS, vec![2, 3, 4]);
    assert!(matches!(
        read(&hello(&[name.clone(), protocols.clone(), versions.clone()])),
        Summary::Parsed(..)
    ));
    assert_eq!(
        refused(&hello(&[name.clone(), protocols.clone(), name.clone()])),
        Malformed::DuplicateServerName
    );
    assert_eq!(
        refused(&hello(&[protocols.clone(), name, protocols])),
        Malformed::DuplicateAlpn
    );
    assert_eq!(
        refused(&hello(&[versions.clone(), versions])),
        Malformed::DuplicateSupportedVersions
    );
}

/// The name list holds exactly one `host_name` entry and nothing after it.
#[test]
fn server_name_list_rules() {
    assert_eq!(
        refused(&hello(&[(EXT_SERVER_NAME, sni(&[]))])),
        Malformed::BadServerName
    );
    assert_eq!(
        refused(&hello(&[(
            EXT_SERVER_NAME,
            sni(&[b"a.example", b"b.example"])
        )])),
        Malformed::BadServerName
    );
    let mut other_type = sni(&[b"a.example"]);
    other_type[2] = 1;
    assert_eq!(
        refused(&hello(&[(EXT_SERVER_NAME, other_type)])),
        Malformed::BadServerName
    );
    let mut trailing = sni(&[b"a.example"]);
    trailing.push(0);
    assert_eq!(
        refused(&hello(&[(EXT_SERVER_NAME, trailing)])),
        Malformed::TrailingBytes
    );
}

/// Host names: case kept, IP addresses, length limits, labels and characters.
#[test]
fn host_name_rules() {
    assert_eq!(
        name_result(b"Edge.Example.COM"),
        Ok(Some("Edge.Example.COM".to_owned()))
    );
    assert_eq!(
        name_result(b"xn--bcher-kva.example"),
        Ok(Some("xn--bcher-kva.example".to_owned()))
    );
    assert_eq!(name_result(b"localhost"), Ok(Some("localhost".to_owned())));
    assert_eq!(
        name_result(b"1a.example.2b"),
        Ok(Some("1a.example.2b".to_owned()))
    );

    let literals: [&[u8]; 6] = [
        b"192.0.2.1",
        b"10",
        b"::1",
        b"2001:db8::1",
        b"[2001:db8::1]",
        b"::ffff:192.0.2.1",
    ];
    for literal in literals {
        assert_eq!(
            name_result(literal),
            Err(Malformed::IpLiteralName),
            "{literal:?}"
        );
    }

    let label = [b'a'; MAX_LABEL];
    let longest_label = [&label[..], b".example"].concat();
    assert!(name_result(&longest_label).is_ok());
    let too_long_label = [&label[..], b"a.example"].concat();
    assert_eq!(name_result(&too_long_label), Err(Malformed::LabelTooLong));

    // 253 bytes is the longest name; 254 is refused before anything else is checked.
    let longest = [
        &[b'a'; 61][..],
        b".",
        &[b'b'; 63],
        b".",
        &[b'c'; 63],
        b".",
        &[b'd'; 63],
    ]
    .concat();
    assert_eq!(longest.len(), MAX_NAME);
    assert!(name_result(&longest).is_ok());
    let too_long = [&longest[..], b"d"].concat();
    assert_eq!(name_result(&too_long), Err(Malformed::NameTooLong));
    let too_long_literal = [&too_long[..1], b":", &too_long[2..]].concat();
    assert_eq!(name_result(&too_long_literal), Err(Malformed::NameTooLong));

    let bad_labels: [&[u8]; 7] = [
        b"",
        b".",
        b"a..example",
        b".example",
        b"example.",
        b"-a.example",
        b"a-.example",
    ];
    for bad in bad_labels {
        assert_eq!(name_result(bad), Err(Malformed::BadLabel), "{bad:?}");
    }
    let bad_characters: [&[u8]; 5] = [
        b"a_b.example",
        b"a b.example",
        b"a.example\0",
        b"caf\xc3\xa9.example",
        b"*.example",
    ];
    for bad in bad_characters {
        assert_eq!(
            name_result(bad),
            Err(Malformed::BadNameCharacter),
            "{bad:?}"
        );
    }
}

/// ALPN: empty list or empty name refused, long lists kept to `MAX_ALPN` and counted in full.
#[test]
fn alpn_rules() {
    assert_eq!(
        refused(&hello(&[(EXT_ALPN, alpn_data(&[]))])),
        Malformed::BadAlpn
    );
    assert_eq!(
        refused(&hello(&[(EXT_ALPN, alpn_data(&[b"h2", b""]))])),
        Malformed::BadAlpn
    );
    assert_eq!(
        refused(&hello(&[(EXT_ALPN, vec![0, 3, 5, b'h', b'2'])])),
        Malformed::Truncated
    );

    // More protocols than are kept: the first `MAX_ALPN` are kept, all are counted.
    let names: Vec<Vec<u8>> = (0..MAX_ALPN + 3)
        .map(|i| format!("p{i}").into_bytes())
        .collect();
    let offered: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let Summary::Parsed(_, kept, count, ..) = read(&hello(&[(EXT_ALPN, alpn_data(&offered))]))
    else {
        panic!("long alpn list did not parse");
    };
    assert_eq!(kept, names[..MAX_ALPN].to_vec());
    assert_eq!(count, MAX_ALPN + 3);
}

/// `supported_versions`: framing refused when empty, odd or trailing; TLS 1.3 offer read.
#[test]
fn supported_versions_rules() {
    for (bad, expected) in [
        (vec![0], Malformed::BadSupportedVersions),
        (vec![1, 3], Malformed::BadSupportedVersions),
        (vec![3, 3, 4, 3], Malformed::BadSupportedVersions),
        (vec![2, 3, 4, 0], Malformed::TrailingBytes),
    ] {
        assert_eq!(
            refused(&hello(&[(EXT_SUPPORTED_VERSIONS, bad.clone())])),
            expected,
            "{bad:?}"
        );
    }
    let Summary::Parsed(_, _, _, legacy, _) =
        read(&hello(&[(EXT_SUPPORTED_VERSIONS, vec![4, 3, 3, 3, 4])]))
    else {
        panic!("versions did not parse");
    };
    assert!(legacy.offers_tls13);
    let Summary::Parsed(_, _, _, legacy, _) =
        read(&hello(&[(EXT_SUPPORTED_VERSIONS, vec![2, 3, 3])]))
    else {
        panic!("versions did not parse");
    };
    assert!(!legacy.offers_tls13);
}

/// Each refusal reason has a distinct log name.
#[test]
fn every_refusal_has_its_own_name() {
    let all = [
        Malformed::RecordTooLong,
        Malformed::EmptyRecord,
        Malformed::UnexpectedRecord,
        Malformed::NotClientHello,
        Malformed::TooLarge,
        Malformed::TooManyRecords,
        Malformed::Truncated,
        Malformed::TrailingBytes,
        Malformed::TrailingHandshake,
        Malformed::BadSessionId,
        Malformed::BadCipherSuites,
        Malformed::BadCompression,
        Malformed::DuplicateServerName,
        Malformed::DuplicateAlpn,
        Malformed::DuplicateSupportedVersions,
        Malformed::BadServerName,
        Malformed::IpLiteralName,
        Malformed::NameTooLong,
        Malformed::LabelTooLong,
        Malformed::BadLabel,
        Malformed::BadNameCharacter,
        Malformed::BadAlpn,
        Malformed::BadSupportedVersions,
    ];
    let names: std::collections::HashSet<_> = all.map(Malformed::as_str).into_iter().collect();
    assert_eq!(names.len(), all.len());
}

/// A small seeded generator, so the property run is the same on every machine.
struct Rng(u64);

impl Rng {
    /// The next value (xorshift64).
    fn step(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A value below `bound` (which must not be zero).
    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.step() % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// The invariants every answer keeps, for any input: asking for more always means strictly more and never past the
/// limit; a parsed hello lies inside the input, reads the same from exactly its own bytes and from a fresh scratch,
/// and names only a valid host.
fn check_invariants(input: &[u8], scratch: &mut Scratch) {
    let answer = Summary::of(peek(input, scratch));
    match &answer {
        Summary::NeedMore(n) => assert!(
            *n > input.len() && *n <= MAX_PEEK,
            "{n} for {}",
            input.len()
        ),
        Summary::Parsed(name, kept, offered, _, len) => {
            assert!(*len <= input.len() && *len <= MAX_PEEK);
            assert_eq!(read(&input[..*len]), answer);
            assert!(kept.len() <= MAX_ALPN && kept.len() <= *offered);
            if let Some(name) = name {
                assert_eq!(host_name(name.as_bytes()), Ok(name.as_str()));
            }
        }
        Summary::NotTls | Summary::Malformed(_) => {}
    }
    // Reusing a scratch that held another hello changes nothing.
    assert_eq!(read(input), answer);
}

/// Twenty thousand seeded mutations of real hellos keep every invariant of `check_invariants`.
#[test]
fn mutated_hellos_keep_the_invariants() {
    let mut rng = Rng(0x1124_eda5_c11e_0001);
    let mut scratch = Scratch::new();
    for round in 0..20_000 {
        let fixture = &FIXTURES[round % FIXTURES.len()];
        let size = 1 + rng.below(600);
        let mut input = if round % 3 == 0 {
            frame(message_of(fixture.bytes), size)
        } else {
            fixture.bytes.to_vec()
        };
        for _ in 0..=rng.below(4) {
            match rng.below(4) {
                0 => {
                    let at = rng.below(input.len());
                    input[at] = u8::try_from(rng.step() & 0xff).unwrap();
                }
                1 => input.truncate(rng.below(input.len() + 1)),
                2 => {
                    let at = rng.below(input.len() + 1);
                    input.insert(at, u8::try_from(rng.step() & 0xff).unwrap());
                }
                _ => {
                    if !input.is_empty() {
                        input.remove(rng.below(input.len()));
                    }
                }
            }
            if input.is_empty() {
                input.push(CONTENT_HANDSHAKE);
            }
        }
        check_invariants(&input, &mut scratch);
    }
}
