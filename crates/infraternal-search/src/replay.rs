//! Differential search corpus replay for stable tests and the nightly fuzzer.
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{Catalogue, Order, Query, Row, index};

/// Turn hostile text into a small catalogue. Compare the indexed window against a full scan.
///
/// # Panics
/// Panics when a result disagrees with the full scan.
pub fn replay(bytes: &[u8]) {
    let data = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]);
    let mut fields = data.split('\0');
    let Some(query) = fields.next().and_then(|text| Query::new(text).ok()) else {
        return;
    };
    let rows = fields
        .take(48)
        .enumerate()
        .filter_map(|(id, field)| {
            let (title, text) = field.split_once('\t').unwrap_or((field, ""));
            Some(Row {
                id: u32::try_from(id).ok()?,
                title: Some(title.into()),
                text: text.into(),
                group: None,
                query_only: id % 3 == 0,
            })
        })
        .collect();
    let Ok(cat) = Catalogue::build(rows) else {
        return;
    };
    let mut source = Vec::new();
    let mut buckets: [Vec<u32>; 5] = std::array::from_fn(|_| Vec::new());
    if query.words.is_empty() {
        source.clone_from(&cat.visible);
        buckets[0].clone_from(&source);
    } else {
        for (at, &id) in cat.ids.iter().enumerate() {
            let Ok(pos) = u32::try_from(at) else { return };
            if let Some(rank) = index::rank(cat.index.row(pos), &query) {
                buckets[rank].push(id);
                source.push(id);
            }
        }
    }
    assert_eq!(cat.count_chunk(&query, 0, 48), source.len());
    let ranked: Vec<_> = buckets.into_iter().flatten().collect();
    for (order, expected) in [(Order::Ranked, ranked), (Order::Source, source)] {
        for offset in [0, 2, 24] {
            let result = cat.window(&query, order, offset, 24);
            assert!(result.is_ok());
            if let Ok(window) = result {
                assert_eq!(window.more, expected.len() > offset + 24);
                assert_eq!(
                    window.ids,
                    expected
                        .iter()
                        .copied()
                        .skip(offset)
                        .take(24)
                        .collect::<Vec<_>>()
                );
            }
        }
    }
}

/// Replays inputs covering exact, typo, punctuation and high-byte tokens on stable Rust.
#[test]
fn seed_corpus() {
    for data in [
        b"mockup peopel\0The Mockup people\0Other\tMockup people\0People: mockup".as_slice(),
        b"!\0People\0Empty\0Machines",
        "munchen\0München\0Québec\0上海".as_bytes(),
        b"i\0I\0Win\0Routes\0In",
    ] {
        replay(data);
    }
}
