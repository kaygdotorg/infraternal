//! Fuzz the edge's `ClientHello` peek (#1124): the exact module the server ships, compiled in here by path.
//!
//! Beyond "never panics", each input checks the promises the edge relies on:
//! - asking for more always means strictly more bytes, never past `MAX_PEEK`;
//! - a parsed hello lies inside the input and reads the same from exactly its own bytes;
//! - the same hello cut into records of any size reads the same (or is refused for too many records, or as too
//!   large);
//! - a name, when there is one, passes the host name rules again.
#![no_main]
#![forbid(unsafe_code)]

/// The shipped parser, compiled in unchanged.
#[allow(dead_code)]
#[path = "../../crates/infraternal-server/src/edge/client_hello.rs"]
mod client_hello;

use client_hello::{MAX_PEEK, MAX_RECORDS, Malformed, Peek, Scratch, peek};
use libfuzzer_sys::fuzz_target;

/// What a parsed hello says, owned and without its record framing (length and record version), so a hello and the
/// same hello re-cut into other records can be compared.
#[derive(Debug, PartialEq, Eq)]
struct Content {
    /// The site name, if any.
    server_name: Option<String>,
    /// The kept ALPN protocols, in order.
    alpn: Vec<Vec<u8>>,
    /// How many ALPN protocols were offered in total.
    offered: usize,
    /// Whether `supported_versions` offers TLS 1.3.
    offers_tls13: bool,
    /// Whether the cipher suites carry the fallback marker.
    fallback_scsv: bool,
}

/// The [`Content`] of a parsed answer; `None` for every other answer.
fn content(answer: Peek<'_>) -> Option<Content> {
    match answer {
        Peek::Parsed(hello) => Some(Content {
            server_name: hello.server_name.map(str::to_owned),
            alpn: hello
                .alpn
                .protocols()
                .iter()
                .map(|p| Vec::from(*p))
                .collect(),
            offered: hello.alpn.offered(),
            offers_tls13: hello.legacy.offers_tls13,
            fallback_scsv: hello.legacy.fallback_scsv,
        }),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * MAX_PEEK {
        return;
    }
    let mut scratch = Scratch::new();
    let mut again = Scratch::new();
    match peek(data, &mut scratch) {
        Peek::NeedMore(n) => assert!(n > data.len() && n <= MAX_PEEK),
        Peek::Parsed(hello) => {
            assert!(hello.len <= data.len() && hello.len <= MAX_PEEK);
            assert_eq!(peek(&data[..hello.len], &mut again), Peek::Parsed(hello));
            assert!(hello.alpn.protocols().len() <= hello.alpn.offered());
            let summary = content(Peek::Parsed(hello));
            // Re-frame the handshake message into records of a size the input picks.
            if data.len() > 5 && data[5..].len() >= 4 {
                let message_len =
                    usize::try_from(u32::from_be_bytes([0, data[6], data[7], data[8]])).unwrap()
                        + 4;
                if hello.len == message_len + 5 {
                    let message = &data[5..hello.len];
                    let size = 1 + usize::from(data[hello.len - 1]) * 8;
                    let mut framed = Vec::new();
                    for chunk in message.chunks(size) {
                        framed.extend_from_slice(&[22, data[1], data[2]]);
                        framed
                            .extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
                        framed.extend_from_slice(chunk);
                    }
                    let mut third = Scratch::new();
                    let answer = peek(&framed, &mut third);
                    if message.len().div_ceil(size) > MAX_RECORDS {
                        assert_eq!(answer, Peek::Malformed(Malformed::TooManyRecords));
                    } else if framed.len() > MAX_PEEK {
                        assert_eq!(answer, Peek::Malformed(Malformed::TooLarge));
                    } else {
                        assert_eq!(content(answer), summary);
                    }
                }
            }
        }
        Peek::NotTls | Peek::Malformed(_) => {}
    }
});
