//! Checks the built-in Mac login through an already verified carrier.
//!
//! The legacy exchange protects credential fields on the wire. The caller
//! must authenticate the Mac on the enclosing transport before opening it.

use super::{discard_name, invalid, read, word};
use crate::wire::{PixelFormat, VERSION_3_8};
use openssl::bn::{BigNum, BigNumContext};
use openssl::error::ErrorStack;
use openssl::hash::{DigestBytes, MessageDigest, hash};
use openssl::rand::rand_bytes;
use openssl::symm::{Cipher, Crypter, Mode};
use std::io::{self, Read, Write};
use zeroize::{Zeroize, Zeroizing};

/// The optional exchange that asks which desktop to open.
#[path = "apple_session.rs"]
mod session;
pub use session::{MacSessionChoice, MacSessionOffer};

/// Built-in Mac protocol version that reaches `ServerInit` when echoed exactly.
const APPLE_BANNER: &[u8; 12] = b"RFB 003.889\n";
/// Account login that uses the legacy Apple credential exchange.
const APPLE_ACCOUNT_LOGIN: u8 = 30;
/// Two NUL-terminated account fields with random padding.
const FIELD_BYTES: usize = 64;
/// The generator that every allow-listed key group uses.
const STANDARD_GENERATOR: u16 = 2;
/// Refusal for a generator or modulus outside [`STANDARD_GROUPS`].
const UNLISTED_GROUP: &str = "The Mac offered an unsupported Screen Sharing key group";
/// Key groups the client accepts from a Mac, as published safe primes.
///
/// macOS 26.5.2 sends the 1024-bit RFC 2409 Group 2 prime with generator 2 on
/// every connection (measured in #767). The larger RFC 3526 groups fit the
/// 128..=512 byte width limit and are accepted too, so a Mac that moves to a
/// stronger standard group keeps working. Any other modulus is refused: the
/// client cannot cheaply prove that an arbitrary peer value is a safe prime,
/// and a composite modulus lets the server weaken the key that hides the
/// account fields.
const STANDARD_GROUPS: [fn() -> Result<BigNum, ErrorStack>; 5] = [
    BigNum::get_rfc2409_prime_1024,
    BigNum::get_rfc3526_prime_1536,
    BigNum::get_rfc3526_prime_2048,
    BigNum::get_rfc3526_prime_3072,
    BigNum::get_rfc3526_prime_4096,
];

/// Redacted proof of login and any required session grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacLogin {
    /// Width announced before session selection. Zero means geometry is pending.
    pub width: u16,
    /// Height announced before session selection. Zero means geometry is pending.
    pub height: u16,
}

/// Negotiates the Mac account login on a transport that the caller has authenticated.
pub(super) fn login(
    stream: &mut (impl Read + Write),
    credentials: impl FnOnce() -> io::Result<(Zeroizing<String>, Zeroizing<String>)>,
    choose: impl FnOnce(MacSessionOffer) -> Option<MacSessionChoice>,
) -> io::Result<MacLogin> {
    let version = read::<12>(stream)?;
    if &version != APPLE_BANNER && &version != VERSION_3_8 {
        return Err(invalid("Unsupported built-in Screen Sharing banner"));
    }
    // The login window on macOS 26.5.2 stalls after account authentication
    // if a peer offers the Apple version and the client replies with RFB 3.8.
    stream.write_all(&version)?;
    stream.flush()?;

    let count = usize::from(read::<1>(stream)?[0]);
    let mut offered = [0; 255];
    stream.read_exact(&mut offered[..count])?;
    if !offered[..count].contains(&APPLE_ACCOUNT_LOGIN) {
        return Err(invalid("The Mac did not offer the supported account login"));
    }
    stream.write_all(&[APPLE_ACCOUNT_LOGIN])?;
    stream.flush()?;

    let (account, password) = credentials()?;
    send_credentials(stream, account.as_bytes(), password.as_bytes())?;
    drop((account, password));
    if read::<4>(stream)? != [0; 4] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The Mac refused the Screen Sharing account",
        ));
    }

    // Request shared mode and let the Mac offer a session choice.
    stream.write_all(&[0xc1])?;
    stream.flush()?;
    let header = read::<24>(stream)?;
    PixelFormat::from_wire(
        header[4..20]
            .try_into()
            .map_err(|_| invalid("Invalid Mac pixel format"))?,
    )
    .map_err(|_| invalid("Unsupported Mac pixel format"))?;
    let (width, height) = (word(&header[..2]), word(&header[2..4]));
    if (width == 0) != (height == 0) {
        return Err(invalid("The Mac announced invalid picture dimensions"));
    }
    let selected = if &version == APPLE_BANNER {
        session::select_after_init(stream, &header[20..24], choose)?
    } else {
        discard_name(stream, &header[20..24])?;
        false
    };
    if width == 0 && !selected {
        return Err(invalid("The Mac announced an empty picture"));
    }
    Ok(MacLogin { width, height })
}

/// Completes the bounded credential exchange without retaining the derived key.
fn send_credentials(
    stream: &mut (impl Read + Write),
    account: &[u8],
    password: &[u8],
) -> io::Result<()> {
    if [account, password]
        .iter()
        .any(|field| field.is_empty() || field.len() >= FIELD_BYTES || field.contains(&0))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid Screen Sharing account field length",
        ));
    }
    let header = read::<4>(stream)?;
    let width = word(&header[2..]);
    if !(128..=512).contains(&width) {
        return Err(invalid("Screen Sharing key width is out of range"));
    }
    let mut parameters = vec![0; 2 * usize::from(width)];
    stream.read_exact(&mut parameters)?;
    let (modulus, peer_value) = parameters.split_at(usize::from(width));
    if word(&header[..2]) != STANDARD_GENERATOR {
        return Err(invalid(UNLISTED_GROUP));
    }
    let modulus = standard_modulus(modulus)?;
    let peer_value = BigNum::from_slice(peer_value).map_err(crypto_error)?;
    let generator = BigNum::from_u32(u32::from(STANDARD_GENERATOR)).map_err(crypto_error)?;
    let two = BigNum::from_u32(2).map_err(crypto_error)?;
    let mut upper = modulus.to_owned().map_err(crypto_error)?;
    upper.sub_word(2).map_err(crypto_error)?;
    // Every allow-listed modulus is a safe prime p = 2q + 1, so its only small
    // subgroups are {1} and {1, p - 1}. Keeping the peer value in 2..=p-2
    // therefore leaves it with order q or 2q, and no extra subgroup test is
    // needed.
    if peer_value < two || peer_value > upper {
        return Err(invalid("Invalid Screen Sharing exchange parameters"));
    }

    let mut secret_exponent = BigNum::new_secure().map_err(crypto_error)?;
    upper.sub_word(1).map_err(crypto_error)?;
    upper
        .rand_range(&mut secret_exponent)
        .map_err(crypto_error)?;
    secret_exponent.add_word(2).map_err(crypto_error)?;
    secret_exponent.set_const_time();
    let mut context = BigNumContext::new_secure().map_err(crypto_error)?;
    let mut client_value = BigNum::new().map_err(crypto_error)?;
    client_value
        .mod_exp(&generator, &secret_exponent, &modulus, &mut context)
        .map_err(crypto_error)?;
    let mut shared = BigNum::new_secure().map_err(crypto_error)?;
    shared
        .mod_exp(&peer_value, &secret_exponent, &modulus, &mut context)
        .map_err(crypto_error)?;
    if shared < two {
        return Err(invalid("Invalid Screen Sharing shared value"));
    }
    let secret = Zeroizing::new(
        shared
            .to_vec_padded(i32::from(width))
            .map_err(crypto_error)?,
    );
    let mut key = hash(MessageDigest::md5(), &secret).map_err(crypto_error)?;
    let mut sealed = setup_cipher_and_wipe(&mut key, |key| {
        Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, key, None)
    })
    .map_err(crypto_error)?;
    sealed.pad(false);
    let mut fields = Zeroizing::new([0; FIELD_BYTES * 2]);
    rand_bytes(&mut fields[..]).map_err(crypto_error)?;
    fields[..account.len()].copy_from_slice(account);
    fields[account.len()] = 0;
    fields[FIELD_BYTES..FIELD_BYTES + password.len()].copy_from_slice(password);
    fields[FIELD_BYTES + password.len()] = 0;
    let mut ciphertext = [0; FIELD_BYTES * 2 + 16];
    let written = sealed
        .update(&fields[..], &mut ciphertext)
        .map_err(crypto_error)?;
    let tail = sealed
        .finalize(&mut ciphertext[written..])
        .map_err(crypto_error)?;
    stream.write_all(&ciphertext[..written + tail])?;
    stream.write_all(
        &client_value
            .to_vec_padded(i32::from(width))
            .map_err(crypto_error)?,
    )?;
    stream.flush()
}

/// Returns the allow-listed prime whose big-endian bytes equal `bytes` exactly.
///
/// The width must match the prime's own length, so a padded encoding with
/// leading zeros is refused too. The modulus is public, so the comparison does
/// not need to run in constant time.
fn standard_modulus(bytes: &[u8]) -> io::Result<BigNum> {
    for group in STANDARD_GROUPS {
        let prime = group().map_err(crypto_error)?;
        if usize::try_from(prime.num_bytes()).ok() == Some(bytes.len()) && prime.to_vec() == bytes {
            return Ok(prime);
        }
    }
    Err(invalid(UNLISTED_GROUP))
}

/// Clears the digest handed to OpenSSL before returning either setup result.
fn setup_cipher_and_wipe<T, E>(
    digest: &mut DigestBytes,
    setup: impl FnOnce(&[u8]) -> Result<T, E>,
) -> Result<T, E> {
    let result = setup(digest);
    digest[..].zeroize();
    result
}

/// Uses a stable diagnostic even if the platform crypto library fails.
fn crypto_error(_: openssl::error::ErrorStack) -> io::Error {
    io::Error::other("Screen Sharing credential exchange failed")
}

#[cfg(test)]
mod tests {
    //! The disposable digest can be inspected at the cipher setup boundary.

    use super::*;

    /// Cipher setup clears the exact storage passed to OpenSSL, even on a setup error.
    #[test]
    fn setup_wipes_derived_digest_on_success_and_failure() {
        for key_length in [16, 15] {
            let mut digest = hash(MessageDigest::md5(), b"synthetic shared value").unwrap();
            assert!(digest.iter().any(|&byte| byte != 0));
            let result = setup_cipher_and_wipe(&mut digest, |key| {
                Crypter::new(
                    Cipher::aes_128_ecb(),
                    Mode::Encrypt,
                    &key[..key_length],
                    None,
                )
            });
            assert_eq!(result.is_ok(), key_length == 16);
            assert!(
                digest.iter().all(|&byte| byte == 0),
                "derived digest still present"
            );
        }
    }
}
