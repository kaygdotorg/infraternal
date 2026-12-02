//! Conservative block signatures skip text that cannot contain a query word.
// SPDX-License-Identifier: AGPL-3.0-only

use crate::Query;

/// A signature covers this many adjacent source rows.
pub(super) const HINT_ROWS: usize = 32;

/// A set bit permits a scan. A collision can cost work but never hide a match.
#[derive(Default)]
pub(super) struct Hint {
    letters: [u64; 2],
    short: [u64; 2],
    pairs: [u64; 11],
    mixed: [u64; 2],
    long: [u64; 8],
    one: bool,
}

impl Hint {
    /// Add both fields, keeping words separate for typo evidence.
    pub(super) fn add(&mut self, field: &str) {
        for word in field.split_ascii_whitespace() {
            let bytes = word.as_bytes();
            let units = word.encode_utf16().take(4).count();
            self.one |= units == 1;
            for &byte in bytes.iter().filter(|byte| byte.is_ascii()) {
                set(&mut self.letters, usize::from(byte));
                if units <= 3 {
                    set(&mut self.short, usize::from(byte));
                }
            }
            for pair in bytes.windows(2) {
                if let Some(code) = pair_index(pair) {
                    set(&mut self.pairs, code);
                } else {
                    set(&mut self.mixed, key(pair));
                }
            }
            for anchor in bytes.windows(5) {
                add_long(&mut self.long, anchor);
            }
        }
    }

    /// Require evidence for every word. Non-ASCII query terms use the full matcher.
    pub(super) fn may_match(&self, query: &Query) -> bool {
        query.words.iter().all(|word| self.may_contain(word))
    }

    /// One edit removes at most one letter and can break at most two disjoint anchors.
    fn may_contain(&self, word: &str) -> bool {
        if !word.is_ascii() {
            return true;
        }
        let bytes = word.as_bytes();
        match bytes {
            [one] => self.one || has(&self.letters, usize::from(*one)),
            [a, b] => {
                self.has_pair(bytes)
                    || has(&self.short, usize::from(*a))
                    || has(&self.short, usize::from(*b))
            }
            _ => {
                if bytes
                    .iter()
                    .filter(|&&b| !has(&self.letters, usize::from(b)))
                    .take(2)
                    .count()
                    > 1
                {
                    return false;
                }
                if bytes.len() >= 11
                    && !has_long(&self.long, &bytes[..5])
                    && !has_long(&self.long, &bytes[bytes.len() - 5..])
                {
                    return false;
                }
                bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .filter(|part| !self.has_pair(part.as_slice()))
                    .take(3)
                    .count()
                    <= 2
            }
        }
    }
    /// Letter pairs have exact bits. Pairs with a digit use a smaller signature.
    fn has_pair(&self, bytes: &[u8]) -> bool {
        pair_index(bytes).map_or_else(
            || has(&self.mixed, key(bytes)),
            |code| has(&self.pairs, code),
        )
    }
}

/// Map normalized letter pairs to distinct bits without colliding with common words.
fn pair_index(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [a @ b'a'..=b'z', b @ b'a'..=b'z'] => {
            Some(usize::from(*a - b'a') * 26 + usize::from(*b - b'a'))
        }
        _ => None,
    }
}

/// Mix an ASCII gram into a fixed-size signature.
fn key(bytes: &[u8]) -> usize {
    bytes.iter().fold(0usize, |value, &byte| {
        value.wrapping_mul(167).wrapping_add(usize::from(byte))
    })
}

/// Check an anchor twice in the same table to keep collisions rare.
fn add_long(bits: &mut [u64; 8], bytes: &[u8]) {
    let value = key(bytes);
    set(bits, value);
    set(bits, value >> 12);
}

/// Long exact and one-edit words have one of two surviving disjoint anchors.
fn has_long(bits: &[u64; 8], bytes: &[u8]) -> bool {
    let value = key(bytes);
    has(bits, value) && has(bits, value >> 12)
}

/// Add one member to a fixed-size bitset.
fn set<const N: usize>(bits: &mut [u64; N], value: usize) {
    let at = value % (N * 64);
    bits[at / 64] |= 1u64 << (at % 64);
}

/// Look up one candidate bit.
fn has<const N: usize>(bits: &[u64; N], value: usize) -> bool {
    let at = value % (N * 64);
    bits[at / 64] & (1u64 << (at % 64)) != 0
}

/// Exact five-byte title anchors. A missing anchor rules out the exact-word rank.
pub(super) struct TitleHints(Box<[u64; 512]>);

impl Default for TitleHints {
    /// Start with an empty title signature.
    fn default() -> Self {
        Self(Box::new([0; 512]))
    }
}

impl TitleHints {
    /// Commit the title's exact substring anchors without retaining the text twice.
    pub(super) fn add(&mut self, title: &str) {
        for word in title.split_ascii_whitespace() {
            for chunk in word.as_bytes().windows(5) {
                set(self.0.as_mut(), key(chunk));
            }
        }
    }

    /// Whether all five-byte anchors in all terms appear somewhere in the title catalogue.
    pub(super) fn may_match(&self, query: &Query) -> bool {
        query.words.iter().all(|word| {
            word.as_bytes()
                .windows(5)
                .all(|chunk| has(self.0.as_ref(), key(chunk)))
        })
    }
}
