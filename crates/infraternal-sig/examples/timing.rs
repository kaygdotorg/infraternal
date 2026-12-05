//! Measure composite signing and verification on a 1 KiB message.

use std::{hint::black_box, time::Instant};

use infraternal_sig::{Error, SecretKey};

/// The number of timed operations in each distribution.
const SAMPLES: usize = 10_000;
/// The fixed context for this local measurement.
const CONTEXT: &str = "infraternal/signature-timing/v1";

/// Time each operation independently and report nearest-rank percentiles.
fn measure(name: &str, mut operation: impl FnMut() -> Result<(), Error>) -> Result<(), Error> {
    let mut elapsed = Vec::with_capacity(SAMPLES);
    for _ in 0..100 {
        operation()?;
    }
    for _ in 0..SAMPLES {
        let start = Instant::now();
        operation()?;
        elapsed.push(start.elapsed().as_nanos());
    }
    elapsed.sort_unstable();
    println!(
        "{name} p50={} ns p99={} ns samples={SAMPLES}",
        elapsed[SAMPLES / 2 - 1],
        elapsed[SAMPLES * 99 / 100 - 1]
    );
    Ok(())
}

/// Generate a fixed key and message once and measure the two public operations.
fn main() -> Result<(), Error> {
    let key = SecretKey::generate()?;
    let message = black_box([42; 1024]);
    measure("sign", || {
        black_box(key.sign(CONTEXT, &message)?);
        Ok(())
    })?;
    let signature = key.sign(CONTEXT, &message)?;
    measure("verify", || {
        key.public_key()
            .verify(CONTEXT, &message, black_box(&signature))
    })
}
