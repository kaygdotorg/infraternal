//! Normalization and the palette matching and ranking rules.
// SPDX-License-Identifier: AGPL-3.0-only

include!(concat!(env!("OUT_DIR"), "/word_ranges.rs"));

/// Normalize as the palette does: lowercase Unicode letter and number runs.
pub(super) fn normalize(text: &str) -> String {
    let mut normalized = String::with_capacity(text.len());
    let mut gap = false;
    if text.is_ascii() {
        for byte in text.bytes() {
            push_word_char(
                &mut normalized,
                &mut gap,
                char::from(byte.to_ascii_lowercase()),
                byte.is_ascii_alphanumeric(),
            );
        }
    } else {
        for ch in text.to_lowercase().chars() {
            let at = WORD_RANGES.partition_point(|&(_, end)| end < ch);
            let word = WORD_RANGES.get(at).is_some_and(|&(start, _)| start <= ch);
            push_word_char(&mut normalized, &mut gap, ch, word);
        }
    }
    normalized
}

/// Write a separator only between nonempty words.
fn push_word_char(out: &mut String, gap: &mut bool, ch: char, word_char: bool) {
    if word_char {
        if *gap && !out.is_empty() {
            out.push(' ');
        }
        out.push(ch);
    }
    *gap = !word_char;
}

/// Strip any leading article alias used by palette ranking.
pub(super) fn article_alias(title: &str) -> &str {
    ["the ", "a ", "an "]
        .iter()
        .find_map(|prefix| title.strip_prefix(prefix))
        .unwrap_or(title)
}

/// Borrow the independently packed fields of one catalogue record.
#[derive(Clone, Copy)]
pub(super) struct Row<'a> {
    /// Normalized title used for matching and ranking.
    pub(super) name: &'a str,
    /// Normalized labels and keywords.
    pub(super) body: &'a str,
}

use crate::Query;

/// One edit matches JavaScript's UTF-16 lane outside the ASCII fast path.
fn one_edit(left: &str, right: &str) -> bool {
    if left.is_ascii() && right.is_ascii() {
        return edit_units(left.as_bytes(), right.as_bytes());
    }
    edit_utf16(left, right)
}

/// Compare UTF-16 lazily so each candidate avoids allocating two scratch arrays.
fn edit_utf16(left: &str, right: &str) -> bool {
    let mut a = left.encode_utf16();
    let mut b = right.encode_utf16();
    let left_len = a.clone().count();
    let right_len = b.clone().take(left_len + 2).count();
    if left_len.abs_diff(right_len) > 1 {
        return false;
    }
    if left_len > right_len {
        std::mem::swap(&mut a, &mut b);
    }
    while let (Some(x), Some(y)) = (a.next(), b.next()) {
        if x == y {
            continue;
        }
        return if left_len == right_len {
            a.clone().eq(b.clone()) || (a.next() == Some(y) && b.next() == Some(x) && a.eq(b))
        } else {
            std::iter::once(x).chain(a).eq(b)
        };
    }
    left_len != right_len
}

/// Estimate a row's verification work when each term can revisit both fields.
pub(super) fn match_work(row: Row<'_>, query: &Query) -> usize {
    (row.name.len() + row.body.len()).saturating_mul(query.words.len().max(1))
}

/// Compare equal units and count one insertion, deletion, substitution or adjacent swap.
fn edit_units<'a, T: Eq>(mut a: &'a [T], mut b: &'a [T]) -> bool {
    if a.len() > b.len() {
        std::mem::swap(&mut a, &mut b);
    }
    if b.len() - a.len() > 1 {
        return false;
    }
    let at = a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len());
    if a.len() == b.len() {
        at < a.len()
            && (a[at + 1..] == b[at + 1..]
                || (at + 1 < a.len()
                    && a[at] == b[at + 1]
                    && a[at + 1] == b[at]
                    && a[at + 2..] == b[at + 2..]))
    } else {
        a[at..] == b[at + 1..]
    }
}

/// Check an exact substring of a normalized field.
fn has(text: &str, word: &str) -> bool {
    text.contains(word)
}

/// Find one exact or one-edit word in a normalized field.
fn has_word(field: &str, word: &str, fuzzy: bool) -> bool {
    if has(field, word) {
        return true;
    }
    if !fuzzy {
        return false;
    }
    let edges = edit_edges(word);
    // Scan anchor bytes directly in long fields. This avoids splitting unrelated words.
    if field.len() >= 64
        && let Some((prefix, suffix)) = edges
    {
        return has_edit_anchor(field, word, prefix) || has_edit_anchor(field, word, suffix);
    }
    field.split_ascii_whitespace().any(|term| {
        edges.is_none_or(|(prefix, suffix)| term.starts_with(prefix) || term.ends_with(suffix))
            && one_edit(word, term)
    })
}

/// Verify the normalized word around each anchor at most once.
fn has_edit_anchor(field: &str, word: &str, edge: &str) -> bool {
    let mut checked_through = 0;
    for (at, _) in field.match_indices(edge) {
        if at < checked_through {
            continue;
        }
        // Normalization only leaves ASCII spaces between words.
        let start = field[..at].rfind(' ').map_or(0, |space| space + 1);
        let end = field[at..]
            .find(' ')
            .map_or(field.len(), |space| at + space);
        checked_through = end;
        if one_edit(word, &field[start..end]) {
            return true;
        }
    }
    false
}

/// A single edit leaves one edge intact when a whole scalar separates the edges.
fn edit_edges(word: &str) -> Option<(&str, &str)> {
    let (prefix_end, _) = word.char_indices().nth(2)?;
    let (suffix_start, _) = word.char_indices().nth_back(1)?;
    (prefix_end < suffix_start).then(|| (&word[..prefix_end], &word[suffix_start..]))
}

/// Whole query on one field.
fn matches(field: &str, query: &Query, fuzzy: bool) -> bool {
    query.words.iter().all(|word| has_word(field, word, fuzzy))
}

/// Match every query word. Each word may be in either field.
pub(super) fn matches_row(row: Row<'_>, query: &Query) -> bool {
    query
        .words
        .iter()
        .all(|word| has_word(row.name, word, true) || has_word(row.body, word, true))
}

/// Legacy rank for a record that actually matched.
pub(super) fn rank(row: Row<'_>, query: &Query) -> Option<usize> {
    let name = row.name;
    let alias = article_alias(name);
    if [name, alias].contains(&query.phrase.as_str()) {
        Some(0)
    } else if name.starts_with(&query.phrase) || alias.starts_with(&query.phrase) {
        Some(1)
    } else if matches(name, query, false) {
        Some(2)
    } else if matches(name, query, true) {
        Some(3)
    } else if matches_row(row, query) {
        Some(4)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    //! Check the allocation-free UTF-16 path against the slice implementation.

    use super::*;

    /// Include a surrogate pair, insertion, deletion, substitution, and adjacent swaps.
    #[test]
    fn streaming_utf16_preserves_edit_rules() {
        let mut words = vec![String::new()];
        for _ in 0..3 {
            words.extend(
                words
                    .clone()
                    .iter()
                    .flat_map(|word| ['a', 'β', '𐐀'].map(|unit| format!("{word}{unit}"))),
            );
        }
        for a in &words {
            for b in &words {
                let units_a: Vec<_> = a.encode_utf16().collect();
                let units_b: Vec<_> = b.encode_utf16().collect();
                assert_eq!(
                    edit_utf16(a, b),
                    edit_units(&units_a, &units_b),
                    "{a:?} {b:?}"
                );
            }
        }
    }

    /// Each real edit preserves at least one edge, including edits beside surrogate pairs.
    #[test]
    fn edit_edges_keep_every_one_edit_match() {
        let alphabet = ['a', 'β', '旅', '𐐀', '𐐁'];
        for word in ["aβ旅𐐀z", "𐐀𐐁旅𐐀𐐁", "旅程日誌帳錄", "ab", "modes"] {
            let chars: Vec<_> = word.chars().collect();
            let mut candidates = vec![word.to_owned()];
            for at in 0..=chars.len() {
                for ch in alphabet {
                    let mut insertion = chars.clone();
                    insertion.insert(at, ch);
                    candidates.push(insertion.iter().collect());
                    if at < chars.len() {
                        let mut substitution = chars.clone();
                        substitution[at] = ch;
                        candidates.push(substitution.iter().collect());
                    }
                }
                if at < chars.len() {
                    let mut deletion = chars.clone();
                    deletion.remove(at);
                    candidates.push(deletion.iter().collect());
                }
                if at + 1 < chars.len() {
                    let mut swap = chars.clone();
                    swap.swap(at, at + 1);
                    candidates.push(swap.iter().collect());
                }
            }
            for term in candidates {
                let expected = term.contains(word) || one_edit(word, &term);
                assert_eq!(has_word(&term, word, true), expected, "{word:?} {term:?}");
                let field = format!("{} {term} {}", "京都한국 ".repeat(8), "学習 ".repeat(10));
                let expected = field.contains(word)
                    || field
                        .split_ascii_whitespace()
                        .any(|part| one_edit(word, part));
                assert_eq!(has_word(&field, word, true), expected, "{word:?} {term:?}");
            }
        }
    }

    /// An earlier overlapping occurrence can still find the word with the intact suffix.
    #[test]
    fn repeated_anchor_still_finds_its_full_word() {
        let field = format!("{} ycaaa", "京都한국 ".repeat(8));
        assert!(has_word(&field, "xcaaa", true));
    }
}
