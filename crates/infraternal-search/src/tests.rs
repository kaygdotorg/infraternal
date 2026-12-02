//! D425 ranked windows, group promotion and independent count slices.
// SPDX-License-Identifier: AGPL-3.0-only
#![allow(clippy::unwrap_used, reason = "fixture inputs must be accepted")]

use super::{Catalogue, Order, Query, Row, Window};

/// Build an input row with stable IDs independent of their input position.
fn row(id: u32, title: &str, text: &str, group: Option<&str>) -> Row {
    Row {
        id,
        text: text.into(),
        title: Some(title.into()),
        group: group.map(str::to_owned),
        query_only: false,
    }
}

/// Real palette rank: title exact, prefix, unordered, typo, then details, all stable.
#[test]
fn palette_ranks_words_and_groups() {
    let cat = Catalogue::build(vec![
        row(20, "People: mockup", "", None),
        row(18, "Mockup people guide", "", None),
        row(16, "Mockup peple", "", None),
        row(14, "Other action", "people mockup", Some("docs")),
        row(12, "The Mockup people", "", Some("docs")),
        row(10, "Other", "unrelated", Some("docs")),
        row(8, "Mockup people", "", None),
    ])
    .unwrap();
    let query = Query::new("MOCKUP, people!").unwrap();
    assert_eq!(
        cat.window(&query, Order::Ranked, 0, 3).unwrap(),
        Window {
            ids: vec![14, 12, 8],
            more: true
        }
    );
    assert_eq!(
        cat.window(&query, Order::Ranked, 3, 3).unwrap(),
        Window {
            ids: vec![18, 20, 16],
            more: false
        }
    );
    assert_eq!(
        cat.window(&query, Order::Source, 0, 3).unwrap().ids,
        vec![20, 18, 16]
    );
    assert_eq!(
        cat.count_chunk(&query, 0, 3) + cat.count_chunk(&query, 3, 4),
        6
    );
}

/// Punctuation-only queries keep normal rows, and Unicode typo offsets are UTF-16.
#[test]
fn unicode_and_empty_queries() {
    let mut hidden = row(7, "München", "", None);
    hidden.query_only = true;
    let cat = Catalogue::build(vec![row(1, "İstanbul", "", None), hidden]).unwrap();
    assert_eq!(
        cat.window(&Query::new("!").unwrap(), Order::Ranked, 0, 24)
            .unwrap()
            .ids,
        vec![1]
    );
    assert_eq!(
        cat.window(&Query::new("Munchen").unwrap(), Order::Ranked, 0, 24)
            .unwrap()
            .ids,
        vec![7]
    );
    assert_eq!(
        cat.window(&Query::new("istanbul").unwrap(), Order::Ranked, 0, 24)
            .unwrap()
            .ids,
        vec![1]
    );
}

/// Bad IDs, field limits and window limits return errors.
#[test]
fn rejects_invalid_input() {
    assert!(Catalogue::build(vec![row(1, "a", "", None), row(1, "b", "", None)]).is_err());
    assert!(Query::new(&"x".repeat(1024)).is_err());
    let cat = Catalogue::build(Vec::new()).unwrap();
    assert!(
        cat.window(&Query::new("x").unwrap(), Order::Ranked, 0, 257)
            .is_err()
    );
}

/// A deep reverse-lexical page visits a bounded slice at a time and stays in source order.
#[test]
fn deep_window_steps_keep_source_ties() {
    let cat = Catalogue::build(
        (0..70_000)
            .map(|id| {
                row(
                    id,
                    &format!("network {:06}", 70_000 - id),
                    &format!("keyword {id}"),
                    None,
                )
            })
            .collect(),
    )
    .unwrap();
    let query = Query::new("network").unwrap();
    let mut scan = super::WindowScan::new(&cat, query, Order::Ranked, 65_536, 3).unwrap();
    assert!(scan.step(&cat).is_none());
    let window = loop {
        if let Some(window) = scan.step(&cat) {
            break window;
        }
    };
    assert_eq!(window.ids, [65_536, 65_537, 65_538]);
    assert!(window.more);
}

/// Group promotion crosses scan boundaries and keeps independent titles in their own rank.
#[test]
fn group_promotion_crosses_blocks() {
    let mut rows = vec![row(0, "other", "network", Some("remote"))];
    rows.extend((1..1024).map(|id| row(id, "network routes", "", None)));
    rows.push(row(1024, "network", "", Some("remote")));
    let cat = Catalogue::build(rows).unwrap();
    assert_eq!(
        cat.window(&Query::new("network").unwrap(), Order::Ranked, 0, 4)
            .unwrap()
            .ids,
        [0, 1024, 1, 2]
    );
}
