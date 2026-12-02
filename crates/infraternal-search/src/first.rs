//! Complete a small page from the top title ranks when they already fill it.
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{Catalogue, Query, Window, index};

/// Bound the fast path. Larger title ranges can use the general resumable scan.
const EXACT_LIMIT: usize = 64;
/// Typical palettes fill this many matches near the start of a list.
const PREFIX_PROBE_ROWS: usize = 512;
/// Full group checks have a separate fall back for long groups.
pub(super) const FAST_GROUP: usize = 16;
/// Bound bytes read by a speculative prefix or exact pass.
const PREFIX_BYTES: usize = 16 * 1024;

/// Take a complete first window when exact and prefix ranks supply the whole result.
pub(super) fn title_window(
    catalogue: &Catalogue,
    query: &Query,
    offset: usize,
    limit: usize,
) -> Option<Window> {
    let (keys, prefix) = catalogue.title_tiers(&query.phrase);
    if keys.len() > EXACT_LIMIT || (keys.is_empty() && !prefix) {
        return None;
    }
    let mut budget = PREFIX_BYTES;
    let mut exact = Vec::new();
    for &key in keys {
        let at = key >> 1;
        let entry = catalogue.entry(at as usize);
        exact.push(at);
        if let Some(group) = entry.group {
            let members = catalogue.group(group);
            if members.len() > FAST_GROUP {
                return None;
            }
            for &sibling in members {
                let row = catalogue.entry(sibling as usize).fields;
                budget = budget.checked_sub(row.name.len() + row.body.len())?;
                if index::matches_row(row, query) {
                    exact.push(sibling);
                }
            }
        }
    }
    exact.sort_unstable();
    exact.dedup();
    let take = offset + limit + 1;
    if prefix && exact.len() < take {
        let mut lower = Vec::new();
        for pos in 0..PREFIX_PROBE_ROWS.min(catalogue.len()) {
            let row = u32::try_from(pos).ok()?;
            if exact.binary_search(&row).is_ok() {
                continue;
            }
            let entry = catalogue.entry(pos);
            budget = budget.checked_sub(entry.fields.name.len() + entry.fields.body.len())?;
            let mut eligible = title_prefix(entry.fields.name, &query.phrase);
            if !eligible && let Some(group) = entry.group {
                let members = catalogue.group(group);
                if members.len() > FAST_GROUP {
                    return None;
                }
                for &sibling in members {
                    let name = catalogue.entry(sibling as usize).fields.name;
                    budget = budget.checked_sub(name.len())?;
                    if title_prefix(name, &query.phrase) {
                        eligible = true;
                        break;
                    }
                }
                eligible &= index::matches_row(entry.fields, query);
            }
            if eligible {
                lower.push(row);
                if exact.len() + lower.len() == take {
                    break;
                }
            }
        }
        exact.extend(lower);
    }
    if exact.len() < take {
        return None;
    }
    let ids = exact
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|pos| catalogue.entry(pos as usize).id)
        .collect();
    Some(Window { ids, more: true })
}

/// Leading articles share the same title-prefix rank as the raw normalized title.
fn title_prefix(name: &str, text: &str) -> bool {
    name.starts_with(text) || index::article_alias(name).starts_with(text)
}
