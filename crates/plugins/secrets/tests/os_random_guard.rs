//! Source guard: keys, salts and nonces never come from `rand::rng()` (#609).
//!
//! `rand::rng()` is a seeded stream cipher that buffers what it draws, so old
//! key bytes and the state that can redraw them outlive the key. Secret
//! material is drawn through `src/os_random.rs` instead. This test reads every
//! source file of the crate and fails if `rand::rng()` fills anything but the
//! identifiers that are not secret. A new identifier site is added to
//! `ID_BUFFERS` on purpose, with a reviewer looking at it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// Buffers that hold public identifiers or temporary file suffixes, never a secret.
const ID_BUFFERS: &[&str] = &["raw", "req_id_bytes", "request_id", "suffix_bytes"];

/// Every `.rs` file under `dir`, found recursively.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The buffer name in `rand::rng().fill_bytes(&mut NAME)`, for each use in `text`.
fn rng_buffers(text: &str) -> Vec<String> {
    let needle = "rand::rng().fill_bytes(&mut ";
    text.match_indices(needle)
        .map(|(at, _)| {
            text[at + needle.len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect()
        })
        .collect()
}

/// `rand::rng()` fills only identifier buffers in the crate's production source.
#[test]
fn rand_rng_fills_only_identifier_buffers() {
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 5, "found no source files");
    let mut bad = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        // The tests module at the end of a file may use any source; production code may not.
        let production = text.split("#[cfg(test)]").next().unwrap();
        for buffer in rng_buffers(production) {
            if !ID_BUFFERS.contains(&buffer.as_str()) {
                bad.push(format!("{}: rand::rng() fills `{buffer}`", file.display()));
            }
        }
    }
    assert_eq!(
        bad,
        Vec::<String>::new(),
        "secret material must use os_random"
    );
}

/// The guard itself sees a violation (a guard that finds nothing proves nothing).
#[test]
fn guard_detects_a_secret_buffer() {
    assert_eq!(
        rng_buffers("rand::rng().fill_bytes(&mut salt); x; rand::rng().fill_bytes(&mut raw);"),
        vec!["salt".to_owned(), "raw".to_owned()]
    );
}
