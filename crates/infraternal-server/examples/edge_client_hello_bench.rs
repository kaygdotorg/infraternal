//! Prices the edge's `ClientHello` peek (#1124): how long one parse of a real hello takes.
//!
//! The edge runs this parse once per new TCP connection on port 443, before the handoff, so it adds straight to
//! connection setup. Each case is a hello captured from a real client (`fuzz/corpus/edge_client_hello`):
//! - `chromium`: a current browser with a post-quantum key share, the largest common hello (1,924 B);
//! - `curl`: a command-line client (1,564 B);
//! - `tls12`: an old-style TLS 1.2 hello (215 B);
//! - `chromium-split-64`: the Chromium hello cut into 64-byte records, the worst realistic case, which copies every
//!   fragment into the scratch.
//!
//! Build and run in release on the measuring machine:
//!
//! ```sh
//! cargo run --release --locked -p infraternal-server --example edge_client_hello_bench
//! ```
//!
//! Output is one JSON object per case on standard output: nanoseconds per parse at the 10th, 50th and 90th percentile
//! of the rounds, with three decimals.

use infraternal_server::edge::client_hello::{Peek, Scratch, peek};
use std::{hint::black_box, time::Instant};

/// Parses timed together in one round, so the clock's own cost disappears.
const PER_ROUND: u32 = 20_000;
/// Timed rounds per case.
const ROUNDS: usize = 101;

/// Cuts the handshake message out of a one-record hello and frames it in records of `size` bytes.
fn split(hello: &[u8], size: usize) -> Vec<u8> {
    let message = hello.get(5..).unwrap_or_default();
    let mut out = Vec::new();
    for chunk in message.chunks(size) {
        out.extend_from_slice(&[22, 3, 1]);
        out.extend_from_slice(&u16::try_from(chunk.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Times one case and prints its line, or names the case that did not parse.
fn measure(name: &str, input: &[u8], scratch: &mut Scratch) -> Result<(), String> {
    if !matches!(peek(input, scratch), Peek::Parsed(_)) {
        return Err(format!("{name}: the fixture did not parse"));
    }
    for _ in 0..PER_ROUND {
        black_box(peek(black_box(input), scratch));
    }
    let mut picos: Vec<u128> = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let start = Instant::now();
        for _ in 0..PER_ROUND {
            black_box(peek(black_box(input), scratch));
        }
        picos.push(start.elapsed().as_nanos().saturating_mul(1000) / u128::from(PER_ROUND));
    }
    picos.sort_unstable();
    let at = |percent: usize| {
        picos
            .get(ROUNDS.saturating_sub(1) * percent / 100)
            .copied()
            .unwrap_or(0)
    };
    let ns = |value: u128| format!("{}.{:03}", value / 1000, value % 1000);
    println!(
        "{{\"case\":\"{name}\",\"bytes\":{},\"rounds\":{ROUNDS},\"per_round\":{PER_ROUND},\"ns_p10\":{},\"ns_p50\":{},\"ns_p90\":{}}}",
        input.len(),
        ns(at(10)),
        ns(at(50)),
        ns(at(90)),
    );
    Ok(())
}

/// Times every case in turn with one scratch, as an edge worker would reuse it.
fn main() -> Result<(), String> {
    let chromium: &[u8] =
        include_bytes!("../../../fuzz/corpus/edge_client_hello/chromium_h2_sni.bin");
    let curl: &[u8] = include_bytes!("../../../fuzz/corpus/edge_client_hello/curl_h2_sni.bin");
    let tls12: &[u8] =
        include_bytes!("../../../fuzz/corpus/edge_client_hello/openssl_tls12_sni.bin");
    let chromium_split = split(chromium, 64);
    let mut scratch = Scratch::new();
    measure("chromium", chromium, &mut scratch)?;
    measure("curl", curl, &mut scratch)?;
    measure("tls12", tls12, &mut scratch)?;
    measure("chromium-split-64", &chromium_split, &mut scratch)?;
    Ok(())
}
