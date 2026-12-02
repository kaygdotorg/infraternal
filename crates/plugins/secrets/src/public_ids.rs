//! The one place that uses the seeded generator, and only for public identifiers (#609).
//!
//! Vault IDs, request IDs and temporary file suffixes are not secret: they are
//! shown, sent to the server and written into file names. They come from
//! `rand::rng()`, which is fast but keeps what it draws, and its state, in
//! memory. Keys, salts and nonces never come from here; they come from
//! [`crate::os_random`].
//!
//! The rule is kept by the shape of the code, not by names:
//!
//! - `rand` is imported in this file and nowhere else in the crate's source
//!   (`tests/os_random_guard.rs` reads every source file and fails otherwise);
//! - the only thing this file hands out is [`PublicBytes`], which can be
//!   turned into text and has no accessor for its bytes, so it cannot be passed
//!   where a key, salt or nonce array is needed.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rand::Rng as _;

/// `N` random bytes that are public identifiers. They can only be read as text.
pub(crate) struct PublicBytes<const N: usize>([u8; N]);

impl<const N: usize> PublicBytes<N> {
    /// Draws `N` fresh bytes from the seeded generator.
    pub(crate) fn draw() -> Self {
        let mut bytes = [0u8; N];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// The bytes as lowercase hexadecimal text (`2 * N` characters).
    pub(crate) fn hex(&self) -> String {
        let mut text = String::with_capacity(N * 2);
        for byte in &self.0 {
            text.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
            text.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
        }
        text
    }

    /// The bytes as canonical unpadded base64url text.
    pub(crate) fn base64url(&self) -> String {
        B64.encode(self.0)
    }
}

#[cfg(test)]
/// Text forms and the cost per call against the operating-system draw.
mod tests {
    use super::*;

    /// Hex has twice as many characters as bytes and only lowercase hex digits.
    #[test]
    fn hex_is_lowercase_and_the_right_length() {
        let id = PublicBytes::<16>::draw().hex();
        assert_eq!(id.len(), 32);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    /// Base64url of 32 bytes is 43 characters and two draws differ.
    #[test]
    fn base64url_is_canonical_and_fresh() {
        let a = PublicBytes::<32>::draw().base64url();
        assert_eq!(a.len(), 43);
        assert_ne!(a, PublicBytes::<32>::draw().base64url());
    }

    /// Cost per call of the operating-system draw against the seeded generator,
    /// for 12-byte nonces and 32-byte keys. Run with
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
        for size in [12usize, 32] {
            let os = time(Box::new(move || {
                let mut buf = [0u8; 32];
                crate::os_random::fill(&mut buf[..size]).expect("draw");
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
