//! Random bytes straight from the operating system, for keys, salts and nonces (#609).
//!
//! Secret material must not come from `rand::rng()`: that generator is a seeded
//! stream cipher that buffers what it draws, so the bytes of an old key, and the
//! state that can draw them again, stay in memory long after the key is wiped.
//! Every key, wrap salt and AES-GCM nonce in this crate is drawn here instead,
//! through `ring`'s `SystemRandom`, which asks the operating system on each call
//! and keeps nothing. `rand::rng()` stays only for identifiers that are not
//! secret (vault IDs, request IDs, temporary file suffixes); the source guard
//! test in `tests/os_random_guard.rs` fails if it appears anywhere else.
//!
//! The draw can fail, so nothing here hides it: callers return their own
//! `CryptoFailed` error and never fall back to a weaker source.

use ring::rand::{SecureRandom as _, SystemRandom};

/// The operating system could not supply random bytes.
///
/// Callers turn this into their own `CryptoFailed` error. No caller continues
/// with a partly filled buffer: [`fill`] zeroes the buffer when it fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RandomError;

/// Fills `buf` with bytes from the operating system.
///
/// On failure `buf` is left all zero, so a caller that forgets to check cannot
/// use a half-random key by accident.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), RandomError> {
    SystemRandom::new().fill(buf).map_err(|_| {
        buf.fill(0);
        RandomError
    })
}

/// Returns `N` fresh bytes from the operating system.
pub(crate) fn array<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut bytes = [0u8; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
/// Draw freshness and the per-call cost measurement.
mod tests {
    use super::*;

    /// Two draws differ and neither is all zero (a stuck source would fail this).
    #[test]
    fn draws_are_fresh_and_nonzero() {
        let a = array::<32>().expect("draw");
        let b = array::<32>().expect("draw");
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    /// An empty buffer is a valid, trivial draw.
    #[test]
    fn empty_buffer_is_fine() {
        assert_eq!(fill(&mut []), Ok(()));
    }

    /// Cost per call of an operating-system draw against the seeded generator
    /// it replaces, for 12-byte nonces and 32-byte keys. Run with
    /// `cargo test -p infraternal-plugin-secrets --release --lib -- --ignored --nocapture cost_per_call`
    /// and quote the printed numbers. The bound is loose on purpose: it only
    /// catches a draw that has become a hundred times slower than a microsecond.
    #[test]
    #[ignore = "measurement, run by hand with --nocapture"]
    fn cost_per_call() {
        use rand::Rng as _;
        const RUNS: u32 = 200_000;
        let time = |mut draw: Box<dyn FnMut()>| {
            let start = std::time::Instant::now();
            for _ in 0..RUNS {
                draw();
            }
            start.elapsed().as_nanos() / u128::from(RUNS)
        };
        for size in [12usize, 32] {
            let os = time(Box::new(move || {
                let mut buf = [0u8; 32];
                fill(&mut buf[..size]).expect("draw");
                std::hint::black_box(buf);
            }));
            let seeded = time(Box::new(move || {
                let mut buf = [0u8; 32];
                rand::rng().fill_bytes(&mut buf[..size]);
                std::hint::black_box(buf);
            }));
            println!("{size} bytes: operating system {os} ns/call, rand::rng() {seeded} ns/call");
            assert!(os < 100_000, "an operating-system draw took {os} ns");
        }
    }
}
