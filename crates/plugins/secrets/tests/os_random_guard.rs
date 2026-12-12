//! Dependency boundary: this crate has no source of random bytes of its own but the operating system (#609).
//!
//! Keys, salts, nonces and identifiers are all drawn through `src/os_random.rs`
//! (`getrandom` on native hosts). The seeded generator of the `rand` crate keeps what
//! it draws, and the state that can draw it again, in memory, so it must not be a
//! direct dependency here. This test asks cargo for the crate's own dependency
//! list (what the resolver decided, so a renamed or aliased dependency still
//! shows under its real name) and fails if any user-space random generator crate
//! is in it. It does not read source text: with no such crate to call, nothing
//! can reach the seeded generator whatever a buffer is named. Dependencies of
//! other crates do not count; they are not called from this crate.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

/// Crates that are seeded or user-space generators (the native operating-system source is `getrandom`).
const GENERATOR_CRATES: &[&str] = &[
    "rand",
    "rand_core",
    "rand_chacha",
    "rand_xoshiro",
    "rand_pcg",
    "fastrand",
    "oorandom",
    "nanorand",
    "wyhash",
    "tinyrng",
];

/// The names in the first level of `cargo tree` lines (`name vX.Y.Z ...`), one per dependency.
fn direct_dependency_names(tree: &str) -> Vec<String> {
    tree.lines()
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect()
}

/// The generator crates found among `names`.
fn generators_among(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|name| GENERATOR_CRATES.contains(&name.as_str()))
        .cloned()
        .collect()
}

/// The crate's direct dependencies, in every kind (normal, build and development), include no generator crate.
#[test]
fn no_user_space_generator_is_a_direct_dependency() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "tree",
            "--package",
            "infraternal-plugin-secrets",
            "--all-features",
            "--edges",
            "normal,build,dev",
            "--depth",
            "1",
            "--prefix",
            "none",
            "--locked",
            "--offline",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let names = direct_dependency_names(&String::from_utf8(output.stdout).unwrap());
    assert!(
        names.iter().any(|n| n == "getrandom"),
        "cargo tree did not list getrandom: {names:?}"
    );
    assert_eq!(generators_among(&names), Vec::<String>::new());
}

/// The reader finds a generator under its real name, as the resolver prints it.
#[test]
fn the_reader_finds_a_generator_crate() {
    let tree = "infraternal-plugin-secrets v0.1.0 (/x)\ngetrandom v0.4.3\nrand v0.10.4\nserde v1.0.0 (*)\n";
    assert_eq!(
        generators_among(&direct_dependency_names(tree)),
        vec!["rand".to_owned()]
    );
}

/// Every crate `cargo tree` prints for `args` (one name per line, no prefix), as the resolver decided them.
fn tree(args: &[&str]) -> Vec<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .arg("tree")
        .args(args)
        .args([
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--locked",
            "--offline",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cargo tree {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    direct_dependency_names(&String::from_utf8(output.stdout).unwrap())
}

/// ring is gone from the crate and its browser module, whatever they are built with (D457: "remove ring
/// everywhere"; Neon review of 8ca16b3a4b, P2-5). The credential proxy's TLS stack is the workspace's choice and is
/// checked by its own crates, so only the builds without it are walked in full here.
#[test]
fn ring_is_not_a_dependency() {
    let direct = tree(&[
        "--package",
        "infraternal-plugin-secrets",
        "--all-features",
        "--depth",
        "1",
    ]);
    assert!(!direct.iter().any(|n| n == "ring"), "direct: {direct:?}");
    for args in [
        &["--package", "infraternal-plugin-secrets"][..],
        &[
            "--package",
            "infraternal-plugin-secrets",
            "--no-default-features",
        ][..],
        &[
            "--package",
            "infraternal-plugin-secrets",
            "--no-default-features",
            "--features",
            "codec",
        ][..],
        &[
            "--package",
            "infraternal-secrets-wasm",
            "--target",
            "wasm32-unknown-unknown",
        ][..],
        &[
            "--package",
            "infraternal-secrets-wasm",
            "--target",
            "wasm32-unknown-unknown",
            "--features",
            "vault",
        ][..],
    ] {
        let names = tree(args);
        assert!(!names.iter().any(|n| n == "ring"), "{args:?}: {names:?}");
    }
}

/// The unlock-only build (no `codec`), which the QR unlock page loads, carries no signature code (neither half of the
/// composite write proof): write proofs belong to the vault client (Neon review of 8ca16b3a4b, P2-6; D434).
#[test]
fn the_unlock_only_build_has_no_signature_code() {
    for args in [
        &[
            "--package",
            "infraternal-plugin-secrets",
            "--no-default-features",
        ][..],
        &[
            "--package",
            "infraternal-secrets-wasm",
            "--target",
            "wasm32-unknown-unknown",
        ][..],
    ] {
        let names = tree(args);
        for signer in [
            "ed25519-dalek",
            "curve25519-dalek",
            "infraternal-sig",
            "libcrux-ml-dsa",
        ] {
            assert!(!names.iter().any(|n| n == signer), "{args:?} has {signer}");
        }
    }
}
