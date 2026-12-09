//! Compacts immutable migration data [243], marks releases [225], refuses release builds
//! without composite release keys (#823), and isolates staging trust (#188 D1).
use std::{env, fs, path::PathBuf};

#[path = "build_support/migrations.rs"]
mod migrations;

/// Generates compact migration data and sets the server's build-time trust values.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Track the directory so additions and removals invalidate this build script.
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=build_support");
    // Track each existing file too, so edits to migration contents rebuild both
    // the compact list and any `sqlx::migrate!` expansion in this crate.
    for entry in fs::read_dir("migrations")? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            println!("cargo:rerun-if-changed={}", entry.path().display());
        }
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("Cargo output directory missing")?);
    migrations::generate(std::path::Path::new("migrations"), &output)?;
    println!("cargo:rerun-if-env-changed=INFRATERNAL_RELEASE_BUILD");
    let release = env::var("INFRATERNAL_RELEASE_BUILD").is_ok_and(|value| value == "1");
    println!(
        "cargo:rustc-env=INFRATERNAL_RELEASE_BUILD={}",
        if release { "1" } else { "0" }
    );
    println!("cargo:rerun-if-changed=../../release/composite_signers");
    let production = fs::read_to_string("../../release/composite_signers")?;
    println!("cargo:rerun-if-env-changed=INFRATERNAL_STAGING_PUBLIC_KEY");
    let staging = env::var_os("CARGO_FEATURE_STAGING_TRUST").is_some();
    // A release build that trusts no composite key could never verify an update, so it
    // must not be built at all (#823). The keys come from the owner's key ceremony.
    assert!(
        !release || staging || trust_lines(&production) > 0,
        "release builds need the composite release public keys in release/composite_signers (#823)"
    );
    if !staging {
        return Ok(());
    }
    let path = PathBuf::from(
        env::var_os("INFRATERNAL_STAGING_PUBLIC_KEY")
            .ok_or("staging-trust requires a per-run public key file")?,
    );
    assert!(
        path.is_absolute(),
        "staging public key path must be absolute"
    );
    println!("cargo:rerun-if-changed={}", path.display());
    // The file is one composite trust line, as `release_key generate` writes it.
    let public = fs::read_to_string(&path)?;
    let fields: Vec<_> = public.split_whitespace().collect();
    assert!(
        public.lines().count() == 1
            && fields.len() == 4
            && fields[0] == "release@infraternal.com"
            && fields[1] == "mldsa65-ed25519"
            && fields[2].len() == 2648
            && fields[2]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte)),
        "staging key must be one composite release trust line"
    );
    // This marker is part of the live trust string, so stripping cannot erase
    // the production gate's evidence while retaining the test authority.
    let trust = format!(
        "{production}\nrelease@infraternal.com mldsa65-ed25519 {} infraternal-staging-trust-v1\n",
        fields[2]
    );
    fs::write(output.join("staging-trust"), trust)?;
    Ok(())
}

/// Count the key lines (not comments or blank lines) in a trust list.
fn trust_lines(trust: &str) -> usize {
    trust
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count()
}
