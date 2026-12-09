//! Make, use and check composite release keys offline (#823, D224, D434).
//!
//! The owner's key ceremony and the release proofs use this; the production signer is the
//! release-signer Worker. Secrets only ever move through files: no secret is read from or
//! written to the command line, standard output or standard error.
//!
//! ```text
//! release_key generate <secret file> <trust line file> <name>
//!     Make a new key. The secret file (created new, mode 0600) holds the base64 of the
//!     64 seed bytes on one line; the trust line file holds the public trust line.
//! release_key public <secret file> <name>
//!     Print the trust line of an existing secret.
//! release_key sign <secret file> <SHA256SUMS> <signature file>
//!     Write the composite signature of SHA256SUMS (the raw SHA256SUMS.csig).
//! release_key verify <trust file> <SHA256SUMS> <signature file>
//!     Check a signature against a trust list such as release/composite_signers.
//! ```

use base64::{Engine, engine::general_purpose::STANDARD};
use infraternal_sig::{
    SECRET_KEY_BYTES, SecretKey,
    release::{sign_manifest, trust_line, verify_manifest},
};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    process::ExitCode,
};
use zeroize::{Zeroize, Zeroizing};

/// Run one subcommand and report a short, secret-free reason on failure.
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        ["generate", secret, public, name] => generate(secret, public, name),
        ["public", secret, name] => {
            read_secret(secret).map(|key| println!("{}", trust_line(key.public_key(), name)))
        }
        ["sign", secret, manifest, signature] => sign(secret, manifest, signature),
        ["verify", trust, manifest, signature] => verify(trust, manifest, signature),
        _ => Err("usage: release_key generate|public|sign|verify … (see the module docs)"),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("release_key: {reason}");
            ExitCode::FAILURE
        }
    }
}

/// Make a key, write its secret to a new private file and its trust line next to it.
fn generate(secret: &str, public: &str, name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return Err("the key name must be one word");
    }
    let key = SecretKey::generate().map_err(|_| "no system randomness")?;
    let mut encoded = Zeroizing::new(STANDARD.encode(key.seed_bytes()));
    encoded.push('\n');
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(secret)
        .map_err(|_| "could not create the secret file (it must not exist yet)")?;
    file.write_all(encoded.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| "could not write the secret file")?;
    std::fs::write(public, format!("{}\n", trust_line(key.public_key(), name)))
        .map_err(|_| "could not write the trust line file")
}

/// Read a secret file written by [`generate`].
fn read_secret(path: &str) -> Result<SecretKey, &'static str> {
    let mut text = Zeroizing::new(String::new());
    std::fs::File::open(path)
        .and_then(|mut file| file.read_to_string(&mut text))
        .map_err(|_| "could not read the secret file")?;
    let mut decoded = STANDARD
        .decode(text.trim())
        .map_err(|_| "the secret file is not one base64 key")?;
    let seeds: Result<[u8; SECRET_KEY_BYTES], _> = decoded.as_slice().try_into();
    decoded.zeroize();
    let seeds = Zeroizing::new(seeds.map_err(|_| "the secret file is not one composite key")?);
    Ok(SecretKey::from_seed_bytes(seeds))
}

/// Sign a manifest file with a secret file and write the raw signature.
fn sign(secret: &str, manifest: &str, signature: &str) -> Result<(), &'static str> {
    let key = read_secret(secret)?;
    let manifest = std::fs::read(manifest).map_err(|_| "could not read the manifest")?;
    let signed = sign_manifest(&key, &manifest).map_err(|_| "signing failed")?;
    std::fs::write(signature, signed.as_bytes()).map_err(|_| "could not write the signature")
}

/// Check a manifest's signature against a trust file.
fn verify(trust: &str, manifest: &str, signature: &str) -> Result<(), &'static str> {
    let trust = std::fs::read_to_string(trust).map_err(|_| "could not read the trust list")?;
    let manifest = std::fs::read(manifest).map_err(|_| "could not read the manifest")?;
    let signature = std::fs::read(signature).map_err(|_| "could not read the signature")?;
    verify_manifest(&trust, &manifest, &signature).map_err(|error| match error {
        infraternal_sig::release::ReleaseSignatureError::Malformed => {
            "the signature is not one composite signature"
        }
        infraternal_sig::release::ReleaseSignatureError::Trust => "the trust list is unusable",
        infraternal_sig::release::ReleaseSignatureError::Invalid => {
            "no trusted key made this signature"
        }
    })?;
    println!("verified: composite ML-DSA-65 + Ed25519 signature by a trusted release key");
    Ok(())
}
