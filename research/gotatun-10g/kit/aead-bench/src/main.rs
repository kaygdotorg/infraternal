//! Per-core AEAD cost at WireGuard packet sizes (J1970, #787, #260).
//!
//! The question this answers: how many cores does the packet crypto alone need to carry
//! 10 Gbit/s through one WireGuard tunnel, with each library the GotaTun fork can use?
//!
//! It seals (or opens) a ring of 64 packet buffers in place, one call per packet, with a fresh
//! counter nonce and no associated data, the way a WireGuard data packet is processed. 64 is
//! the fork's crypto chunk size, so the working set matches one worker batch. Each thread owns
//! its own key and buffers, so threads share nothing and the multi-thread rows show pure
//! scaling of the cores, not of a queue.
//!
//! Usage: `aead-bench <backend> <seal|open> <packet bytes> <threads> <seconds>`
//! where backend is `ring`, `awslc`, `rustcrypto` (all ChaCha20-Poly1305), or `ring-aes`,
//! `awslc-aes` (AES-256-GCM, a reference only: WireGuard's data packets are
//! ChaCha20-Poly1305 by protocol, so AES-GCM is not an option for the tunnel).
//! It prints one line: backend, op, size, threads, packets/s, Gbit/s of plaintext.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Buffers per thread: the fork's `CRYPTO_CHUNK_SIZE`.
const RING: usize = 64;
/// The Poly1305 / GCM tag length.
const TAG: usize = 16;

/// One library's seal and open on a packet buffer, chosen at run time.
trait Aead: Send {
    /// Encrypts `buf[..len]` in place and writes the tag after it.
    fn seal(&self, counter: u64, buf: &mut [u8], len: usize);
    /// Decrypts `buf[..len + TAG]` in place; panics on a bad tag (the bench never forges one).
    fn open(&self, counter: u64, buf: &mut [u8], len: usize);
}

/// WireGuard's nonce: 4 zero bytes, then the 64-bit little-endian counter.
fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

/// ring's AEAD (ChaCha20-Poly1305 or AES-256-GCM), the product's backend today.
struct Ring(ring::aead::LessSafeKey);
impl Aead for Ring {
    fn seal(&self, c: u64, buf: &mut [u8], len: usize) {
        let (pt, tag_out) = buf[..len + TAG].split_at_mut(len);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce_bytes(c)),
                ring::aead::Aad::empty(),
                pt,
            )
            .unwrap();
        tag_out.copy_from_slice(tag.as_ref());
    }
    fn open(&self, c: u64, buf: &mut [u8], len: usize) {
        self.0
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce_bytes(c)),
                ring::aead::Aad::empty(),
                &mut buf[..len + TAG],
            )
            .unwrap();
    }
}

/// AWS-LC's AEAD, the native backend D457 moves the product to.
struct AwsLc(aws_lc_rs::aead::LessSafeKey);
impl Aead for AwsLc {
    fn seal(&self, c: u64, buf: &mut [u8], len: usize) {
        let (pt, tag_out) = buf[..len + TAG].split_at_mut(len);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce_bytes(c)),
                aws_lc_rs::aead::Aad::empty(),
                pt,
            )
            .unwrap();
        tag_out.copy_from_slice(tag.as_ref());
    }
    fn open(&self, c: u64, buf: &mut [u8], len: usize) {
        self.0
            .open_in_place(
                aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce_bytes(c)),
                aws_lc_rs::aead::Aad::empty(),
                &mut buf[..len + TAG],
            )
            .unwrap();
    }
}

/// The pure-Rust ChaCha20-Poly1305 the browser peer uses, where no C backend builds (D457).
struct RustCrypto(chacha20poly1305::ChaCha20Poly1305);
impl Aead for RustCrypto {
    fn seal(&self, c: u64, buf: &mut [u8], len: usize) {
        use chacha20poly1305::aead::{AeadInOut as _, inout::InOutBuf};
        let (pt, tag_out) = buf[..len + TAG].split_at_mut(len);
        let nonce = chacha20poly1305::Nonce::from(nonce_bytes(c));
        let tag = self.0.encrypt_inout_detached(&nonce, &[], InOutBuf::from(pt)).unwrap();
        tag_out.copy_from_slice(&tag);
    }
    fn open(&self, c: u64, buf: &mut [u8], len: usize) {
        use chacha20poly1305::aead::{AeadInOut as _, inout::InOutBuf};
        let (ct, tag) = buf[..len + TAG].split_at_mut(len);
        let nonce = chacha20poly1305::Nonce::from(nonce_bytes(c));
        let tag = chacha20poly1305::Tag::try_from(&tag[..]).unwrap();
        self.0.decrypt_inout_detached(&nonce, &[], InOutBuf::from(ct), &tag).unwrap();
    }
}

/// Builds one thread's key for `backend` (a fixed test key; nothing here is secret).
fn make(backend: &str) -> Box<dyn Aead> {
    let key = [7u8; 32];
    match backend {
        "ring" => Box::new(Ring(ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &key).unwrap(),
        ))),
        "ring-aes" => Box::new(Ring(ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key).unwrap(),
        ))),
        "awslc" => Box::new(AwsLc(aws_lc_rs::aead::LessSafeKey::new(
            aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::CHACHA20_POLY1305, &key).unwrap(),
        ))),
        "awslc-aes" => Box::new(AwsLc(aws_lc_rs::aead::LessSafeKey::new(
            aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_256_GCM, &key).unwrap(),
        ))),
        "rustcrypto" => {
            use chacha20poly1305::aead::KeyInit as _;
            Box::new(RustCrypto(chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key).unwrap()))
        }
        other => panic!("unknown backend {other}"),
    }
}

/// Parses the arguments, runs one sealing or opening loop per thread for the given time, and
/// prints the summed packet rate and plaintext Gbit/s as one line.
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let [_, backend, op, size, threads, secs] = &a[..] else {
        eprintln!("usage: aead-bench <ring|awslc|rustcrypto|ring-aes|awslc-aes> <seal|open> <bytes> <threads> <seconds>");
        std::process::exit(2);
    };
    let size: usize = size.parse().unwrap();
    let threads: usize = threads.parse().unwrap();
    let secs: f64 = secs.parse().unwrap();
    let seal = match op.as_str() {
        "seal" => true,
        "open" => false,
        _ => panic!("op must be seal or open"),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let stop = stop.clone();
            let backend = backend.clone();
            std::thread::spawn(move || {
                let aead = make(&backend);
                let mut bufs = vec![vec![0x5au8; size + TAG]; RING];
                // Open needs valid ciphertext: seal each buffer once with its own counter and
                // keep a pristine copy. Each open step first copies the pristine ciphertext
                // back (a 1.4 KB memcpy, a few percent of one AEAD call), then opens it. The
                // copy stands in for the receive path's own buffer write.
                for (i, b) in bufs.iter_mut().enumerate() {
                    aead.seal(i as u64, b, size);
                }
                let pristine = bufs.clone();
                let mut n: u64 = 0;
                let mut c: u64 = RING as u64;
                let start = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    for (i, b) in bufs.iter_mut().enumerate() {
                        if seal {
                            aead.seal(c, b, size);
                            c += 1;
                        } else {
                            b.copy_from_slice(&pristine[i]);
                            aead.open(i as u64, b, size);
                        }
                    }
                    n += RING as u64;
                }
                (n, start.elapsed())
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs_f64(secs));
    stop.store(true, Ordering::Relaxed);
    let mut pps = 0.0;
    for h in handles {
        let (n, el) = h.join().unwrap();
        pps += n as f64 / el.as_secs_f64();
    }
    println!(
        "{backend} {op} {size} {threads} {:.0} {:.3}",
        pps,
        pps * size as f64 * 8.0 / 1e9
    );
}
