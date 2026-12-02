//! Source guard: keys, salts and nonces never come from the seeded generator (#609).
//!
//! `rand::rng()` is a seeded stream cipher that buffers what it draws, so old
//! key bytes and the state that can redraw them outlive the key. Secret
//! material is drawn through `src/os_random.rs`. The seeded generator is used
//! in exactly one file, `src/public_ids.rs`, which hands out only identifier
//! bytes that can be read as text. This test reads every source file of the
//! crate, in full (including `#[cfg(test)]` modules), and fails if the `rand`
//! crate is used anywhere else. It does not look at buffer names: renaming a
//! key buffer to an identifier-sounding name cannot get it past this check,
//! because the rule is about where the generator is called.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// The only source file allowed to use the `rand` crate, relative to `src/`.
const PUBLIC_IDS: &str = "public_ids.rs";

/// The `ring::rand` items that are the operating-system source, not the seeded generator.
const OS_SOURCE_ITEMS: &[&str] = &["SystemRandom", "SecureRandom"];

/// Removes whitespace, except one space kept between two word characters, so that
/// `use rand::Rng` stays `use rand::Rng` while `rand :: rng ( )` becomes `rand::rng()`.
fn squeeze(text: &str) -> String {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_whitespace() {
            out.push(c);
        } else if !out.ends_with(' ')
            && out.chars().next_back().is_some_and(word)
            && chars[i..]
                .iter()
                .find(|n| !n.is_whitespace())
                .is_some_and(|&n| word(n))
        {
            out.push(' ');
        }
    }
    out
}

/// The paths in `sources` that use the seeded generator outside `PUBLIC_IDS`, with the spelling found.
///
/// Whole-line comments are skipped. Whitespace is squeezed next (see `squeeze`), so `rand :: rng ( )` is caught too. Any
/// `rand::` path counts unless it names a `ring` source item (`SystemRandom`,
/// `SecureRandom`) or follows `ring::`. A `.fill_bytes(` call counts too: the
/// operating-system draw never uses it.
fn violations(sources: &[(String, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    for (name, text) in sources {
        if name == PUBLIC_IDS {
            continue;
        }
        // Whole-line comments and doc comments may talk about the generator.
        let code: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let squeezed = squeeze(&code);
        for (at, _) in squeezed.match_indices("rand::") {
            let part_of_a_longer_name = squeezed[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            let rest = &squeezed[at + "rand::".len()..];
            let ring_item = OS_SOURCE_ITEMS.iter().any(|item| rest.starts_with(item));
            if !part_of_a_longer_name && !ring_item && !squeezed[..at].ends_with("ring::") {
                let spelled: String = rest.chars().take(12).collect();
                bad.push(format!("{name}: `rand::{spelled}`"));
            }
        }
        if squeezed.contains(".fill_bytes(") {
            bad.push(format!("{name}: `.fill_bytes(`"));
        }
    }
    bad
}

/// Every `.rs` file under `dir`, with its path relative to `base`.
fn rust_files(base: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path: PathBuf = entry.unwrap().path();
        if path.is_dir() {
            rust_files(base, &path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let name = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((name, std::fs::read_to_string(&path).unwrap()));
        }
    }
}

/// The crate's own source uses the seeded generator only in `public_ids.rs`.
#[test]
fn seeded_generator_is_used_only_in_public_ids() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources = Vec::new();
    rust_files(&base, &base, &mut sources);
    assert!(sources.len() > 5, "found no source files");
    assert!(
        sources.iter().any(|(name, _)| name == PUBLIC_IDS),
        "{PUBLIC_IDS} is missing"
    );
    assert_eq!(violations(&sources), Vec::<String>::new());
}

/// A key buffer renamed to a name the old guard allowed (`raw`, `request_id`) is caught.
#[test]
fn a_renamed_secret_buffer_is_caught() {
    let renamed = "pub fn generate() -> Self {\n    let mut raw = [0u8; 32];\n    rand::rng().fill_bytes(&mut raw);\n    Self(raw)\n}";
    let found = violations(&[("unlock.rs".to_owned(), renamed.to_owned())]);
    assert!(found.iter().any(|f| f.contains("rand::rng")), "{found:?}");
}

/// Other spellings of the same draw are caught, also after a `#[cfg(test)]` marker.
#[test]
fn other_spellings_and_test_modules_are_caught() {
    for text in [
        "let mut g = rand :: rng ();\ng.fill(&mut key);",
        "let mut rng = ::rand::rng();",
        "use rand::Rng as _;",
        "use rand::{Rng, rngs::StdRng};",
        "let n: [u8; 12] = rand::random();",
        "key.fill_bytes(&mut x);",
        "#[cfg(test)]\nmod tests { fn f() { let _ = rand::rng(); } }",
        "let mut rng = rand::thread_rng();",
    ] {
        let found = violations(&[("envelope.rs".to_owned(), text.to_owned())]);
        assert!(!found.is_empty(), "not caught: {text}");
    }
}

/// The operating-system source and the identifier file are not flagged.
#[test]
fn the_operating_system_source_and_public_ids_pass() {
    let ok = [
        (
            "unlock.rs".to_owned(),
            "use ring::{agreement, rand::SystemRandom};\nlet rng = SystemRandom::new();".to_owned(),
        ),
        (
            "qr.rs".to_owned(),
            "use ring::rand::SystemRandom;\nring::rand::SecureRandom::fill(&r, &mut b);".to_owned(),
        ),
        (
            PUBLIC_IDS.to_owned(),
            "use rand::Rng as _; rand::rng().fill_bytes(&mut b);".to_owned(),
        ),
    ];
    assert_eq!(violations(&ok), Vec::<String>::new());
}
