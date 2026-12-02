//! Packed catalogue and field-ranked posting passes for D425.
// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::{BTreeMap, HashMap};

/// Short title tiers cover the default window and its overflow probe.
const TIER_ROWS: usize = 25;
/// A very frequent gram is cheaper to verify in row order than to expand.
const GRAM_LIMIT: usize = 96;
/// Maximum number of postings decoded for the seed of an ordered match pass.
const POST_LIMIT: usize = 8192;
/// Marker for a dense gram.
const BROAD: u32 = u32::MAX;
/// The packed index owns strings and offsets. Offsets are created only by the builder.
pub(super) struct Index {
    arena: String,
    rows: Vec<u32>,
    lex: String,
    terms: Vec<u32>,
    postings: Vec<u8>,
    post: Vec<u32>,
    title_order: Vec<u32>,
    grams: Vec<u32>,
    gram_entries: Vec<u32>,
    tiers: Vec<u32>,
    tier_ids: Vec<u32>,
    alphabet: Vec<u8>,
    non_ascii_terms: Vec<u32>,
    body_arena: String,
    body_rows: Vec<u32>,
    body_ids: Vec<u8>,
    body_width: usize,
}

/// Per term, the title stream comes before the body-only stream.
#[derive(Default)]
struct Streams {
    title: Vec<u32>,
    body: Vec<u32>,
}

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
fn article_alias(title: &str) -> &str {
    ["the ", "a ", "an "]
        .iter()
        .find_map(|prefix| title.strip_prefix(prefix))
        .unwrap_or(title)
}

/// Borrow the independently packed fields of one catalogue record.
#[derive(Clone, Copy)]
pub(super) struct Row<'a> {
    /// Normalized title used for matching and first-window labels in this harness.
    name: &'a str,
    body: &'a str,
}

/// Encode sorted IDs as deltas. Common gaps occupy one byte.
fn append_posting(out: &mut Vec<u8>, ids: &[u32]) {
    let mut last = 0;
    for &id in ids {
        let mut delta = id - last;
        while delta >= 128 {
            out.push(delta.to_le_bytes()[0] | 128);
            delta >>= 7;
        }
        out.push(delta.to_le_bytes()[0]);
        last = id;
    }
}

/// Decode only a capped seed. A large seed is scanned without materializing IDs.
fn decode(bytes: &[u8], candidates: &mut Vec<u32>) -> bool {
    let mut id = 0;
    let mut delta = 0;
    let mut shift = 0;
    for &byte in bytes {
        delta |= u32::from(byte & 127) << shift;
        if byte < 128 {
            id += delta;
            candidates.push(id);
            if candidates.len() > POST_LIMIT {
                return false;
            }
            delta = 0;
            shift = 0;
        } else {
            shift += 7;
        }
    }
    true
}

/// Decode one posting stream directly into a dense bitset.
fn fill_bits(bytes: &[u8], blocks: &mut [u64]) {
    let mut id = 0;
    let mut delta = 0;
    let mut shift = 0;
    for &byte in bytes {
        delta |= usize::from(byte & 127) << shift;
        if byte < 128 {
            id += delta;
            blocks[id / 64] |= 1u64 << (id % 64);
            delta = 0;
            shift = 0;
        } else {
            shift += 7;
        }
    }
}

/// Pack up to three nonzero bytes as an integer lookup key.
fn gram_key(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0, |key, &byte| (key << 8) | u32::from(byte))
}

/// Offset helper for vectors that fit in the research image format.
fn offset(size: usize) -> u32 {
    let Ok(size) = u32::try_from(size) else {
        unreachable!("validated catalogue exceeds 4 GiB")
    };
    size
}

/// Access a complete UTF-8 field by an offset made by the builder.
fn record<'a>(buffer: &'a str, offsets: &[u32], id: u32) -> &'a str {
    let id = id as usize;
    &buffer[offsets[id] as usize..offsets[id + 1] as usize]
}

/// Build a compact index from validated row fields in source order.
pub(super) fn build<'a>(input: impl IntoIterator<Item = (&'a str, &'a str)>) -> Index {
    let mut arena = String::new();
    let mut rows = vec![0];
    let mut body_dictionary: HashMap<String, u32> = HashMap::new();
    let mut body_arena = String::new();
    let mut body_rows = vec![0];
    let mut body_ids = Vec::new();
    let mut vocabulary: HashMap<String, Streams> = HashMap::new();
    let mut tiers: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut title_order = Vec::new();
    for (id, (title, text)) in input.into_iter().enumerate() {
        let id = offset(id);
        let name = normalize(title);
        let body = normalize(text);
        let alias = article_alias(&name);
        title_order.push(id << 1);
        if alias != name {
            title_order.push((id << 1) | 1);
        }
        for value in [name.as_str(), alias] {
            for length in 1..=2.min(value.len()) {
                let tier = tiers
                    .entry(gram_key(&value.as_bytes()[..length]))
                    .or_default();
                if tier.len() < TIER_ROWS && tier.last() != Some(&id) {
                    tier.push(id);
                }
            }
        }
        for term in name.split_ascii_whitespace() {
            let lists = term_stream(&mut vocabulary, term);
            if lists.title.last() != Some(&id) {
                lists.title.push(id);
            }
        }
        for term in body.split_ascii_whitespace() {
            let lists = term_stream(&mut vocabulary, term);
            if lists.title.last() != Some(&id) && lists.body.last() != Some(&id) {
                lists.body.push(id);
            }
        }
        arena.push_str(&name);
        rows.push(offset(arena.len()));
        let existing = body_dictionary.get(body.as_str()).copied();
        let id = existing.unwrap_or_else(|| {
            let id = offset(body_rows.len() - 1);
            body_arena.push_str(&body);
            body_rows.push(offset(body_arena.len()));
            body_dictionary.insert(body, id);
            id
        });
        body_ids.push(id);
    }
    let name = |key: u32| {
        let name = record(&arena, &rows, key >> 1);
        if key & 1 == 0 {
            name
        } else {
            article_alias(name)
        }
    };
    title_order.sort_unstable_by(|a, b| name(*a).cmp(name(*b)).then(a.cmp(b)));

    let mut vocabulary: Vec<_> = vocabulary.into_iter().collect();
    vocabulary.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut lex = String::new();
    let mut terms = vec![0];
    let mut postings = Vec::new();
    let mut post = Vec::new();
    let mut sparse: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut alphabet = [false; 128];
    let mut non_ascii_terms = Vec::new();
    for (id, (term, lists)) in vocabulary.into_iter().enumerate() {
        let id = offset(id);
        lex.push_str(&term);
        terms.push(offset(lex.len()));
        post.push(offset(postings.len()));
        append_posting(&mut postings, &lists.title);
        post.push(offset(postings.len()));
        append_posting(&mut postings, &lists.body);
        if !term.is_ascii() {
            non_ascii_terms.push(id);
        }
        for &byte in term.as_bytes().iter().filter(|byte| byte.is_ascii()) {
            alphabet[usize::from(byte)] = true;
        }
        for length in 1..=3.min(term.len()) {
            for window in term.as_bytes().windows(length) {
                let list = sparse.entry(gram_key(window)).or_default();
                if list.len() <= GRAM_LIMIT && list.last() != Some(&id) {
                    list.push(id);
                }
            }
        }
    }
    post.push(offset(postings.len()));
    let alphabet: Vec<_> = alphabet
        .iter()
        .enumerate()
        .filter(|&(_, seen)| *seen)
        .filter_map(|(i, _)| u8::try_from(i).ok())
        .collect();
    let mut grams = Vec::new();
    let mut gram_entries = Vec::new();
    for (key, ids) in sparse {
        grams.extend([
            key,
            if ids.len() > GRAM_LIMIT {
                BROAD
            } else {
                offset(gram_entries.len())
            },
            offset(ids.len()),
        ]);
        if ids.len() <= GRAM_LIMIT {
            gram_entries.extend(ids);
        }
    }
    let mut tier_keys = Vec::new();
    let mut tier_ids = Vec::new();
    for (key, ids) in tiers {
        tier_keys.extend([key, offset(tier_ids.len()), offset(ids.len())]);
        tier_ids.extend(ids);
    }

    let narrow = body_rows.len() - 1 <= usize::from(u16::MAX) + 1;
    let body_width = if narrow { 2 } else { 4 };
    let body_ids = body_ids
        .into_iter()
        .flat_map(|id| id.to_le_bytes().into_iter().take(body_width))
        .collect();
    Index {
        arena,
        rows,
        lex,
        terms,
        postings,
        post,
        title_order,
        grams,
        gram_entries,
        tiers: tier_keys,
        tier_ids,
        alphabet,
        non_ascii_terms,
        body_arena,
        body_rows,
        body_ids,
        body_width,
    }
}

/// Borrow the existing posting streams for a word, allocating only for a new word.
fn term_stream<'a>(vocabulary: &'a mut HashMap<String, Streams>, term: &str) -> &'a mut Streams {
    if !vocabulary.contains_key(term) {
        vocabulary.insert(term.to_owned(), Streams::default());
    }
    match vocabulary.get_mut(term) {
        Some(stream) => stream,
        None => unreachable!("the stream was inserted above"),
    }
}

impl Index {
    /// Number of live rows at this snapshot.
    pub(super) fn len(&self) -> usize {
        self.rows.len() - 1
    }

    /// Borrow a row from the immutable arena.
    pub(super) fn row(&self, id: u32) -> Row<'_> {
        let at = id as usize * self.body_width;
        let mut body = [0u8; 4];
        body[..self.body_width].copy_from_slice(&self.body_ids[at..at + self.body_width]);
        Row {
            name: record(&self.arena, &self.rows, id),
            body: record(&self.body_arena, &self.body_rows, u32::from_le_bytes(body)),
        }
    }

    /// Borrow a sorted vocabulary word.
    fn term(&self, id: u32) -> &str {
        record(&self.lex, &self.terms, id)
    }

    /// Read a title key from the sorted start-of-title directory.
    fn key(&self, key: u32) -> &str {
        let name = record(&self.arena, &self.rows, key >> 1);
        if key & 1 == 0 {
            name
        } else {
            article_alias(name)
        }
    }

    /// Find an exact dictionary term using the packed lexicon.
    fn lookup(&self, term: &[u8]) -> Option<u32> {
        let at = lower_bound(self.terms.len() - 1, |at| {
            self.term(offset(at)).as_bytes() < term
        });
        (at < self.terms.len() - 1 && self.term(offset(at)).as_bytes() == term).then(|| offset(at))
    }

    /// Find the most selective gram and verify exact substring terms.
    fn exact_terms(&self, word: &str) -> TermPlan {
        let mut best: Option<&[u32]> = None;
        for bytes in word.as_bytes().windows(3.min(word.len())) {
            let key = gram_key(bytes);
            let Some((start, count)) = directory(&self.grams, key) else {
                return TermPlan::Sparse(Vec::new());
            };
            if start != BROAD && best.is_none_or(|ids| (count as usize) < ids.len()) {
                best = Some(&self.gram_entries[start as usize..(start + count) as usize]);
            }
        }
        best.map_or(TermPlan::Broad, |ids| {
            TermPlan::Sparse(
                ids.iter()
                    .copied()
                    .filter(|&id| has(self.term(id), word))
                    .collect(),
            )
        })
    }

    /// Enumerate one-edit neighbours instead of sweeping the whole ASCII dictionary.
    fn edits(&self, word: &str, out: &mut Vec<u32>) {
        if !word.is_ascii() {
            for id in 0..self.terms.len() - 1 {
                if one_edit(word, self.term(offset(id))) {
                    out.push(offset(id));
                }
            }
            return;
        }
        // A mixed catalogue still uses the bounded ASCII lookup for ASCII names.
        out.extend(
            self.non_ascii_terms
                .iter()
                .copied()
                .filter(|&id| one_edit(word, self.term(id))),
        );
        let mut candidate = word.as_bytes().to_vec();
        for at in 0..=candidate.len() {
            for &letter in &self.alphabet {
                candidate.insert(at, letter);
                out.extend(self.lookup(&candidate));
                candidate.remove(at);
            }
            if at == candidate.len() {
                break;
            }
            let old = candidate.remove(at);
            out.extend(self.lookup(&candidate));
            candidate.insert(at, old);
            for &letter in &self.alphabet {
                if letter != old {
                    candidate[at] = letter;
                    out.extend(self.lookup(&candidate));
                }
            }
            candidate[at] = old;
            if at + 1 < candidate.len() && candidate[at] != candidate[at + 1] {
                candidate.swap(at, at + 1);
                out.extend(self.lookup(&candidate));
                candidate.swap(at, at + 1);
            }
        }
    }

    /// Intersect dense title or body streams a machine word at a time.
    fn dense_seed(&self, plans: &[TermPlan], title_only: bool) -> Option<Vec<u64>> {
        let blocks = self.len().div_ceil(64);
        let mut working = vec![0u64; blocks];
        let mut intersection: Option<Vec<u64>> = None;
        for plan in plans {
            let TermPlan::Sparse(terms) = plan else {
                continue;
            };
            working.fill(0);
            for &term in terms {
                let at = 2 * term as usize;
                let middle = self.post[at + 1] as usize;
                fill_bits(&self.postings[self.post[at] as usize..middle], &mut working);
                if !title_only {
                    fill_bits(
                        &self.postings[middle..self.post[at + 2] as usize],
                        &mut working,
                    );
                }
            }
            if let Some(keep) = &mut intersection {
                for (keep, &bits) in keep.iter_mut().zip(&working) {
                    *keep &= bits;
                }
            } else {
                intersection = Some(working.clone());
            }
        }
        intersection
    }

    /// Decode field-impact streams only while the seed remains small.
    fn seed(&self, plan: &TermPlan, title_only: bool) -> Option<Vec<u32>> {
        let TermPlan::Sparse(terms) = plan else {
            return None;
        };
        let mut ids = Vec::new();
        for &term in terms {
            let at = 2 * term as usize;
            if !decode(
                &self.postings[self.post[at] as usize..self.post[at + 1] as usize],
                &mut ids,
            ) {
                return None;
            }
            if !title_only
                && !decode(
                    &self.postings[self.post[at + 1] as usize..self.post[at + 2] as usize],
                    &mut ids,
                )
            {
                return None;
            }
        }
        ids.sort_unstable();
        ids.dedup();
        Some(ids)
    }
}

/// Binary search the packed sorted triples (key, start, length).
fn directory(triples: &[u32], key: u32) -> Option<(u32, u32)> {
    let count = triples.len() / 3;
    let at = lower_bound(count, |index| triples[3 * index] < key);
    (at < count && triples[3 * at] == key).then(|| (triples[3 * at + 1], triples[3 * at + 2]))
}

/// First index for which a monotone predicate is false.
fn lower_bound(mut end: usize, predicate: impl Fn(usize) -> bool) -> usize {
    let mut start = 0;
    while start < end {
        let mid = start + (end - start) / 2;
        if predicate(mid) {
            start = mid + 1;
        } else {
            end = mid;
        }
    }
    start
}

/// A complete small term list, or a candidate set better handled by a scan.
#[derive(Clone)]
enum TermPlan {
    Sparse(Vec<u32>),
    Broad,
}

use crate::Query;

/// One edit matches JavaScript's UTF-16 lane outside the ASCII fast path.
fn one_edit(left: &str, right: &str) -> bool {
    if left.is_ascii() && right.is_ascii() {
        return edit_units(left.as_bytes(), right.as_bytes());
    }
    edit_units(
        &left.encode_utf16().collect::<Vec<_>>(),
        &right.encode_utf16().collect::<Vec<_>>(),
    )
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
    has(field, word)
        || (fuzzy
            && field
                .split_ascii_whitespace()
                .any(|term| one_edit(word, term)))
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

/// Retain the smallest stable IDs without allocating per matching row.
fn retain(bucket: &mut Vec<u32>, id: u32, limit: usize) {
    let at = bucket.partition_point(|&old| old < id);
    if at >= limit || bucket.get(at) == Some(&id) {
        return;
    }
    if bucket.len() == limit {
        bucket.pop();
    }
    bucket.insert(at, id);
}

/// The singleton pass excludes rows whose rank is computed through a shared group.
fn included(groups: &[u32], id: u32) -> bool {
    groups
        .get(id as usize)
        .is_none_or(|&group| group == u32::MAX)
}

impl Index {
    /// Find a stable bounded prefix of ranked or source-order results.
    pub(super) fn find(
        &self,
        query: &Query,
        ranked: bool,
        limit: usize,
        groups: &[u32],
    ) -> Vec<u32> {
        let mut result = Vec::with_capacity(limit);
        if ranked {
            self.prefix(query, limit, groups, &mut result);
            if result.len() == limit {
                return result;
            }
        }

        let plans = query
            .words
            .iter()
            .map(|word| self.exact_terms(word))
            .collect::<Vec<_>>();
        if ranked {
            self.pass(query, &plans, 2, limit, groups, &mut result);
            if result.len() == limit {
                return result;
            }
        }
        let fuzzy = plans
            .into_iter()
            .zip(&query.words)
            .map(|(plan, word)| match plan {
                TermPlan::Sparse(mut ids) => {
                    self.edits(word, &mut ids);
                    ids.sort_unstable();
                    ids.dedup();
                    TermPlan::Sparse(ids)
                }
                TermPlan::Broad => TermPlan::Broad,
            })
            .collect::<Vec<_>>();
        if ranked {
            self.pass(query, &fuzzy, 3, limit, groups, &mut result);
        }
        if result.len() < limit {
            self.pass(query, &fuzzy, 4, limit, groups, &mut result);
        }
        result
    }

    /// Exact title beats prefix. The short tiers are already in source order.
    fn prefix(&self, query: &Query, limit: usize, groups: &[u32], out: &mut Vec<u32>) {
        let phrase = &query.phrase;
        let start = self
            .title_order
            .partition_point(|&id| self.key(id) < phrase);
        let exact_end =
            start + self.title_order[start..].partition_point(|&id| self.key(id) == phrase);
        for &key in &self.title_order[start..exact_end] {
            let id = key >> 1;
            if included(groups, id) {
                retain(out, id, limit);
            }
            if out.len() == limit {
                return;
            }
        }

        let left = limit - out.len();
        let mut prefix = Vec::with_capacity(left);
        let tier = (groups.is_empty() && limit <= TIER_ROWS && phrase.len() <= 2)
            .then(|| directory(&self.tiers, gram_key(phrase.as_bytes())))
            .flatten();
        if let Some((start, len)) = tier {
            for &id in &self.tier_ids[start as usize..(start + len) as usize] {
                if out.binary_search(&id).is_err() {
                    prefix.push(id);
                }
                if prefix.len() == left {
                    break;
                }
            }
        } else {
            let end = exact_end
                + self.title_order[exact_end..]
                    .partition_point(|&id| self.key(id).starts_with(phrase));
            for &key in &self.title_order[exact_end..end] {
                let id = key >> 1;
                if included(groups, id) && out.binary_search(&id).is_err() {
                    retain(&mut prefix, id, left);
                }
            }
        }
        out.extend(prefix);
    }

    /// Pick a complete posting seed, intersect dense seeds, or scan in source order.
    fn pass(
        &self,
        query: &Query,
        plans: &[TermPlan],
        impact: usize,
        limit: usize,
        groups: &[u32],
        out: &mut Vec<u32>,
    ) {
        let left = limit - out.len();
        let mut seed: Option<Vec<u32>> = None;
        for plan in plans {
            if let Some(ids) = self.seed(plan, impact != 4) {
                if seed.as_ref().is_none_or(|prior| ids.len() < prior.len()) {
                    seed = Some(ids);
                }
                if seed.as_ref().is_some_and(Vec::is_empty) {
                    return;
                }
            }
        }
        // The common first window checks at most 25 prior ranks. Deep windows use membership lookup.
        let excluded = (out.len() > TIER_ROWS).then(|| {
            out.iter()
                .copied()
                .collect::<std::collections::HashSet<_>>()
        });
        let mut hits = Vec::with_capacity(left);
        let mut check = |id| {
            let already_emitted = excluded
                .as_ref()
                .map_or_else(|| out.contains(&id), |set| set.contains(&id));
            if !already_emitted && included(groups, id) {
                let row = self.row(id);
                let hit = if impact == 4 {
                    matches_row(row, query)
                } else {
                    matches(row.name, query, impact != 2)
                };
                if hit {
                    hits.push(id);
                }
            }
            hits.len() == left
        };
        if let Some(ids) = seed {
            ids.into_iter().any(&mut check);
        } else if let Some(blocks) = self.dense_seed(plans, impact != 4) {
            'scan: for (block, mut bits) in blocks.into_iter().enumerate() {
                while bits != 0 {
                    let id = offset(block * 64 + bits.trailing_zeros() as usize);
                    if check(id) {
                        break 'scan;
                    }
                    bits &= bits - 1;
                }
            }
        } else {
            (0..offset(self.len())).any(&mut check);
        }
        out.extend(hits);
    }
}
