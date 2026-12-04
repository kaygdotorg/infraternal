//! Random bytes straight from the operating system, for keys, salts, nonces and identifiers (#609).
//!
//! Secret material must not come from a seeded generator such as `rand`'s: it
//! buffers what it draws, so the bytes of an old key, and the state that can
//! draw them again, stay in memory long after the key is wiped. Every key, wrap
//! salt, AES-GCM nonce and every identifier (vault IDs, request IDs, temporary
//! file suffixes) in this crate is drawn here instead. Native calls use
//! `getrandom` to ask the operating system directly. The browser draws from
//! Web Crypto through `ring`. The crate does not depend on `rand` at all;
//! `tests/os_random_guard.rs` asks cargo for the dependency list and fails if a
//! user-space generator crate appears in it.
//!
//! The draw can fail, so nothing here hides it: callers return their own
//! error (`CryptoFailed`, or an I/O error for a temporary file name) and never
//! fall back to a weaker source.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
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
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    let result = SystemRandom::new().fill(buf).map_err(|_| RandomError);
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let result = getrandom::fill(buf).map_err(|_| RandomError);
    result.inspect_err(|_| buf.fill(0))
}

/// Returns `N` fresh bytes from the operating system.
pub(crate) fn array<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut bytes = [0u8; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

/// Returns `N` fresh bytes from the operating system as lowercase hexadecimal text.
///
/// For identifiers that are shown or written into file names. They are drawn from
/// the same source as keys, so the crate has one source of random bytes.
pub(crate) fn hex<const N: usize>() -> Result<String, RandomError> {
    let bytes = array::<N>()?;
    let mut text = String::with_capacity(N * 2);
    for byte in bytes {
        text.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        text.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    Ok(text)
}

/// Returns `N` fresh bytes from the operating system as canonical unpadded base64url text.
pub(crate) fn base64url<const N: usize>() -> Result<String, RandomError> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    Ok(B64.encode(array::<N>()?))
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

    /// Cost per call of the operating-system draw for 12 bytes (a nonce), 32
    /// bytes (a key) and the 16-byte identifier text. Run with
    /// `cargo test -p infraternal-plugin-secrets --release --lib -- --ignored --nocapture cost_per_call`
    /// and quote the printed numbers. The bound is loose on purpose: it only
    /// catches a draw that has become a hundred times slower than a microsecond.
    #[test]
    #[ignore = "measurement, run by hand with --nocapture"]
    fn cost_per_call() {
        const RUNS: u32 = 200_000;
        let time = |mut draw: Box<dyn FnMut()>| {
            let start = std::time::Instant::now();
            for _ in 0..RUNS {
                draw();
            }
            start.elapsed().as_nanos() / u128::from(RUNS)
        };
        let nonce = time(Box::new(|| {
            std::hint::black_box(array::<12>().expect("draw"));
        }));
        let key = time(Box::new(|| {
            std::hint::black_box(array::<32>().expect("draw"));
        }));
        let id = time(Box::new(|| {
            std::hint::black_box(hex::<16>().expect("draw"));
        }));
        println!(
            "operating system: 12 bytes {nonce} ns/call, 32 bytes {key} ns/call, 16-byte id as hex {id} ns/call"
        );
        assert!(nonce < 100_000 && key < 100_000 && id < 100_000);
    }

    /// Hex and base64url texts have the right length and alphabet, and differ between draws.
    #[test]
    fn identifier_texts_are_well_formed() {
        let id = hex::<16>().expect("draw");
        assert_eq!(id.len(), 32);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let a = base64url::<32>().expect("draw");
        assert_eq!(a.len(), 43);
        assert_ne!(a, base64url::<32>().expect("draw"));
    }
}
