//! Verifies composite release signatures and hashes an already-open payload [184,224,434] (#823).
//!
//! The one signed release format is what the release-signer Worker writes (#211 S1, #823):
//! `SHA256SUMS`, its composite ML-DSA-65 + Ed25519 signature `SHA256SUMS.csig`
//! ([`SIGNATURE_FILE`]), and a `VERSION` file listed in `SHA256SUMS`. The signature therefore
//! covers the version, and the channel comes from that version [226]. Add-host payloads, the
//! update check and `restart --binary` all verify this same format, through the shared
//! verifier in `infraternal_sig::release`. An Ed25519-only signature is never accepted.
//!
//! Trust is compiled in (`release/composite_signers`). A release signed with the previous
//! Ed25519 key can still carry this binary (the handover release, #823), and from then on
//! this binary accepts only composite signatures: that is the rotation D224 describes.
//!
//! The installer's channel pointer signature is still an OpenSSH Ed25519 signature over
//! `<channel>\n<version>\n` ([`verify_channel`]). It only selects which version to fetch;
//! that version's manifest is then checked here with the composite key.
//!
//! Parsing consumes every byte, and positional file reads preserve the caller's descriptor
//! offset for the authenticated update handoff (#154).
// The OpenSSH channel signature reader is built only with the `release` feature.
#[cfg(feature = "release")]
use base64::{Engine, engine::general_purpose::STANDARD as B64};
#[cfg(feature = "release")]
use openssl::{
    pkey::{Id, PKey},
    sign::Verifier,
};
#[cfg(feature = "release")]
use sha2::Sha512;
use sha2::{Digest, Sha256};
use std::{fs::File, os::unix::fs::FileExt};

/// The composite release keys every manifest signature must come from.
#[cfg(not(feature = "staging-trust"))]
pub(crate) const TRUST: &str = include_str!("../../../release/composite_signers");
/// The production keys plus one per-run staging key (#188 D1).
#[cfg(feature = "staging-trust")]
pub(crate) const TRUST: &str = include_str!(concat!(env!("OUT_DIR"), "/staging-trust"));
/// The OpenSSH Ed25519 keys that sign installer channel pointers.
#[cfg_attr(not(feature = "release"), allow(dead_code))]
pub(crate) const OPENSSH_TRUST: &str = include_str!("../../../release/allowed_signers");
/// The file next to `SHA256SUMS` that holds its composite signature.
pub use infraternal_sig::release::SIGNATURE_FILE;
/// The exact size of [`SIGNATURE_FILE`].
pub const SIGNATURE_BYTES: usize = infraternal_sig::SIGNATURE_BYTES;
const MAX_SUMS: usize = 65_536;
/// The largest OpenSSH channel signature armor.
#[cfg(feature = "release")]
const MAX_CHANNEL_SIGNATURE: usize = 1024;

/// Sanitized verification failure; no executable or crypto-engine diagnostics escape.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReleaseError {
    #[error("the release signature is malformed")]
    Signature,
    #[error("the release signing key is not trusted")]
    Untrusted,
    #[error("the release signature does not match the checksums")]
    Invalid,
    #[error("the release checksums are malformed or do not name this binary")]
    Checksums,
    #[error("the binary does not match the signed checksum")]
    Digest,
    #[error("the binary could not be read")]
    Read,
    /// The signed `VERSION` is not exactly one stable or edge version and a newline.
    #[error("the signed release version is malformed")]
    Version,
}

/// Verify the signed manifest, then the named payload through this exact descriptor.
/// The caller must keep the file immutable until use; verification preserves its offset.
/// # Errors
/// Refuses malformed/unknown signatures, ambiguous checksums, mismatches and read failures.
pub fn verify_release_file(
    fd: &File,
    name: &str,
    sums: &[u8],
    sig: &[u8],
) -> Result<(), ReleaseError> {
    verify_with_trust(fd, name, sums, sig, TRUST)
}

pub(crate) fn verify_with_trust(
    fd: &File,
    name: &str,
    sums: &[u8],
    sig: &[u8],
    trust: &str,
) -> Result<(), ReleaseError> {
    let expected = checksum(name, sums)?;
    verify_signature(sums, sig, trust)?;
    verify_digest_expected(fd, expected)
}

/// Verify one release image and its signed identity, as `restart --binary` admits it.
///
/// `sums` and `sig` are the release's `SHA256SUMS` and `SHA256SUMS.sig`. `version` is
/// the release's `VERSION` file and `image` the executable, both already open (callers
/// pass sealed copies so the bytes cannot change after the check). `name` is the
/// artifact name `image` must match in `SHA256SUMS`, for example `infraternal` (the server image).
/// Returns the signed version, for example `edge-20261114T000000Z`.
/// # Errors
/// Refuses an untrusted or malformed signature, a list that does not name both `VERSION`
/// and `name`, a changed `VERSION` or image, and a `VERSION` that is not exactly one
/// stable or edge version followed by a newline.
pub fn verify_release_identity(
    version: &File,
    image: &File,
    name: &str,
    sums: &[u8],
    sig: &[u8],
) -> Result<String, ReleaseError> {
    verify_identity_with_trust(version, image, name, sums, sig, TRUST)
}

/// [`verify_release_identity`] with an explicit trust set instead of the compiled-in
/// release keys. Production code uses the wrapper; tests pass a throwaway key here.
/// # Errors
/// The same refusals as [`verify_release_identity`].
pub fn verify_identity_with_trust(
    version: &File,
    image: &File,
    name: &str,
    sums: &[u8],
    sig: &[u8],
    trust: &str,
) -> Result<String, ReleaseError> {
    let version_digest = checksum("VERSION", sums)?;
    let image_digest = checksum(name, sums)?;
    verify_signature(sums, sig, trust)?;
    verify_digest_expected(version, version_digest)?;
    let declared = signed_version(version)?;
    verify_digest_expected(image, image_digest)?;
    Ok(declared)
}

/// Reads an already authenticated `VERSION` through its descriptor without moving the
/// offset. Accepts exactly one valid stable or edge version and one trailing newline.
fn signed_version(version: &File) -> Result<String, ReleaseError> {
    let mut bytes = [0; 129];
    let mut length = 0;
    loop {
        let offset = u64::try_from(length).map_err(|_| ReleaseError::Read)?;
        match version.read_at(&mut bytes[length..], offset) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ReleaseError::Read),
        }
        if length == bytes.len() {
            return Err(ReleaseError::Version);
        }
    }
    let text = std::str::from_utf8(&bytes[..length]).map_err(|_| ReleaseError::Version)?;
    let declared = text.strip_suffix('\n').ok_or(ReleaseError::Version)?;
    infraternal_plugin_api::release_version::channel(declared).ok_or(ReleaseError::Version)?;
    Ok(declared.to_owned())
}

fn verify_digest_expected(fd: &File, expected: [u8; 32]) -> Result<(), ReleaseError> {
    let metadata = fd.metadata().map_err(|_| ReleaseError::Read)?;
    if !metadata.is_file() || metadata.len() > 128 * 1024 * 1024 {
        return Err(ReleaseError::Read);
    }
    let mut digest = Sha256::new();
    let mut offset = 0;
    let mut buffer = vec![0; 65_536];
    loop {
        let count = match fd.read_at(&mut buffer, offset) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ReleaseError::Read),
        };
        if offset + u64::try_from(count).map_err(|_| ReleaseError::Read)? > metadata.len() {
            return Err(ReleaseError::Read);
        }
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        offset += u64::try_from(count).map_err(|_| ReleaseError::Read)?;
    }
    if offset != metadata.len() {
        return Err(ReleaseError::Read);
    }
    let actual: [u8; 32] = digest.finalize().into();
    if actual != expected {
        return Err(ReleaseError::Digest);
    }
    Ok(())
}

/// Find a file's digest after validating the manifest's names, hashes and uniqueness.
pub(crate) fn checksum(name: &str, sums: &[u8]) -> Result<[u8; 32], ReleaseError> {
    if sums.is_empty() || sums.len() > MAX_SUMS || !sums.ends_with(b"\n") || !valid_name(name) {
        return Err(ReleaseError::Checksums);
    }
    let text = std::str::from_utf8(sums).map_err(|_| ReleaseError::Checksums)?;
    let mut found = None;
    let mut names = std::collections::HashSet::new();
    for line in text.lines() {
        let bytes = line.as_bytes();
        if bytes.len() < 67 || bytes.get(64..66) != Some(b"  ") {
            return Err(ReleaseError::Checksums);
        }
        let filename = line.get(66..).ok_or(ReleaseError::Checksums)?;
        if !valid_path(filename) || !names.insert(filename) {
            return Err(ReleaseError::Checksums);
        }
        let mut hash = [0; 32];
        for (out, pair) in hash.iter_mut().zip(bytes[..64].as_chunks::<2>().0) {
            *out = hex(pair[0])? * 16 + hex(pair[1])?;
        }
        if filename == name {
            found = Some(hash);
        }
    }
    found.ok_or(ReleaseError::Checksums)
}
/// One plain file name: 1 to 128 bytes of `[A-Za-z0-9._-]`, never `.` or `..`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"._-".contains(&v))
}
/// A listed bundle path: one or more [`valid_name`] segments joined by `/`. Signed lists
/// name license notices as `licenses/libghostty-vt/<file>` (#419). Empty, `.` and `..`
/// segments and absolute paths fail, so a listed name can never leave the bundle.
fn valid_path(path: &str) -> bool {
    path.len() <= 255 && path.split('/').all(valid_name)
}
fn hex(v: u8) -> Result<u8, ReleaseError> {
    match v {
        b'0'..=b'9' => Ok(v - b'0'),
        b'a'..=b'f' => Ok(v - b'a' + 10),
        _ => Err(ReleaseError::Checksums),
    }
}

/// Verify the manifest's composite signature against `trust` (#823).
///
/// `signature` is the raw [`SIGNATURE_FILE`]. A wrong length is a malformed signature, a
/// trust list with no usable key is untrusted, and a well-formed signature that no trusted
/// key made is invalid.
pub(crate) fn verify_signature(
    sums: &[u8],
    signature: &[u8],
    trust: &str,
) -> Result<(), ReleaseError> {
    use infraternal_sig::release::{ReleaseSignatureError, verify_manifest};
    verify_manifest(trust, sums, signature).map_err(|error| match error {
        ReleaseSignatureError::Malformed => ReleaseError::Signature,
        ReleaseSignatureError::Trust => ReleaseError::Untrusted,
        ReleaseSignatureError::Invalid => ReleaseError::Invalid,
    })
}

/// Verify the installer transcript with an OpenSSH channel key from `trust`, scoped to the
/// channel namespace. Production callers pass [`OPENSSH_TRUST`].
#[cfg(feature = "release")]
pub(crate) fn verify_channel(
    channel: &str,
    version: &str,
    header: &str,
    trust: &str,
) -> Result<(), ReleaseError> {
    if !(80..=512).contains(&header.len()) || !header.is_ascii() {
        return Err(ReleaseError::Signature);
    }
    let mut armor = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for line in header.as_bytes().chunks(70) {
        armor.push_str(std::str::from_utf8(line).map_err(|_| ReleaseError::Signature)?);
        armor.push('\n');
    }
    armor.push_str("-----END SSH SIGNATURE-----\n");
    let transcript = format!("{channel}\n{version}\n");
    verify_signature_in(
        transcript.as_bytes(),
        armor.as_bytes(),
        trust,
        b"infraternal-channel",
    )
}

/// Read an SSHSIG in the expected namespace and verify it with a trusted channel key.
///
/// Only channel pointers are OpenSSH-signed since #823, and only builds with the
/// `release` feature read channels, so the SSHSIG reader exists only there.
#[cfg(feature = "release")]
fn verify_signature_in(
    data: &[u8],
    armor: &[u8],
    trust: &str,
    namespace: &[u8],
) -> Result<(), ReleaseError> {
    if armor.len() > MAX_CHANNEL_SIGNATURE {
        return Err(ReleaseError::Signature);
    }
    let text = std::str::from_utf8(armor).map_err(|_| ReleaseError::Signature)?;
    let body = text
        .strip_prefix("-----BEGIN SSH SIGNATURE-----\n")
        .and_then(|v| v.strip_suffix("-----END SSH SIGNATURE-----\n"))
        .ok_or(ReleaseError::Signature)?;
    let encoded: String = body.lines().collect();
    let decoded = B64.decode(&encoded).map_err(|_| ReleaseError::Signature)?;
    // Require the canonical 70-column armor emitted by ssh-keygen and the Worker.
    // Permissive whitespace handling would silently accept mutated signatures.
    let mut canonical = String::with_capacity(body.len());
    for line in encoded.as_bytes().chunks(70) {
        canonical.push_str(std::str::from_utf8(line).map_err(|_| ReleaseError::Signature)?);
        canonical.push('\n');
    }
    if canonical != body {
        return Err(ReleaseError::Signature);
    }
    let mut input = decoded.as_slice();
    if take(&mut input, 6)? != b"SSHSIG" || take(&mut input, 4)? != 1u32.to_be_bytes() {
        return Err(ReleaseError::Signature);
    }
    let public = field(&mut input, 51)?;
    let mut key = public;
    if field(&mut key, 11)? != b"ssh-ed25519" {
        return Err(ReleaseError::Signature);
    }
    let raw = field(&mut key, 32)?;
    if raw.len() != 32 || !key.is_empty() {
        return Err(ReleaseError::Signature);
    }
    if field(&mut input, namespace.len())? != namespace
        || !field(&mut input, 0)?.is_empty()
        || field(&mut input, 6)? != b"sha512"
    {
        return Err(ReleaseError::Signature);
    }
    let mut signature = field(&mut input, 83)?;
    if !input.is_empty() || field(&mut signature, 11)? != b"ssh-ed25519" {
        return Err(ReleaseError::Signature);
    }
    let raw_signature = field(&mut signature, 64)?;
    if raw_signature.len() != 64 || !signature.is_empty() {
        return Err(ReleaseError::Signature);
    }
    let trusted = trust
        .lines()
        .filter(|line| !line.starts_with('#'))
        .any(|line| {
            let parts: Vec<_> = line.split_whitespace().collect();
            parts.len() == 5
                && parts[0] == "release@infraternal.com"
                && parts[1] == "namespaces=\"infraternal-release\""
                // The channel keys are listed for the release namespace; the signature's
                // own namespace field is checked above.
                && parts[2] == "ssh-ed25519"
                && B64.decode(parts[3]).is_ok_and(|blob| blob == public)
        });
    if !trusted {
        return Err(ReleaseError::Untrusted);
    }
    let hash: [u8; 64] = Sha512::digest(data).into();
    let mut message = b"SSHSIG".to_vec();
    for value in [namespace, b"", b"sha512", hash.as_slice()] {
        message.extend_from_slice(
            &u32::try_from(value.len())
                .map_err(|_| ReleaseError::Signature)?
                .to_be_bytes(),
        );
        message.extend_from_slice(value);
    }
    let key =
        PKey::public_key_from_raw_bytes(raw, Id::ED25519).map_err(|_| ReleaseError::Invalid)?;
    let mut verifier = Verifier::new_without_digest(&key).map_err(|_| ReleaseError::Invalid)?;
    if !verifier
        .verify_oneshot(raw_signature, &message)
        .map_err(|_| ReleaseError::Invalid)?
    {
        return Err(ReleaseError::Invalid);
    }
    Ok(())
}
/// Split the next `size` bytes off an SSHSIG blob.
#[cfg(feature = "release")]
fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8], ReleaseError> {
    let value = input.get(..size).ok_or(ReleaseError::Signature)?;
    *input = input.get(size..).ok_or(ReleaseError::Signature)?;
    Ok(value)
}
/// Read one length-prefixed SSHSIG field of at most `max` bytes.
#[cfg(feature = "release")]
fn field<'a>(input: &mut &'a [u8], max: usize) -> Result<&'a [u8], ReleaseError> {
    let size = u32::from_be_bytes(
        take(input, 4)?
            .try_into()
            .map_err(|_| ReleaseError::Signature)?,
    );
    let size = usize::try_from(size).map_err(|_| ReleaseError::Signature)?;
    if size > max {
        return Err(ReleaseError::Signature);
    }
    take(input, size)
}

#[cfg(test)]
#[path = "release_verify_tests.rs"]
mod tests;
