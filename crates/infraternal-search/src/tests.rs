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

/// A short prefix fills a grouped page without visiting the rest of the catalogue.
#[test]
fn immediate_first_page_promotes_matching_group_rows() {
    let mut rows = vec![row(90, "other", "mesh", Some("pair"))];
    rows.push(row(91, "mesh settings", "", Some("pair")));
    rows.extend((0..16_000).map(|id| row(id + 100, "mesh subnet", "", Some("many"))));
    let catalogue = Catalogue::build(rows).unwrap();
    let query = Query::new("mesh").unwrap();
    let mut page = super::WindowScan::new(&catalogue, query, Order::Ranked, 0, 1).unwrap();
    let window = page.step(&catalogue).unwrap();
    assert_eq!(window.ids, [90]);
    assert!(window.more);
    assert!(page.total().is_none());
}

/// A late rare match skips thousands of blocks without decoding each row.
#[test]
fn sparse_source_page_skips_empty_blocks() {
    let mut rows: Vec<_> = (0..65_000)
        .map(|id| row(id, "mesh subnet", "update terminal", None))
        .collect();
    rows.push(row(65_000, "other", "zebra observatory zz", None));
    let catalogue = Catalogue::build(rows).unwrap();
    for text in ["observatory", "zz"] {
        let query = Query::new(text).unwrap();
        let mut page = super::WindowScan::new(&catalogue, query, Order::Source, 0, 24).unwrap();
        assert!(page.step(&catalogue).is_none());
        let window = page.step(&catalogue).unwrap();
        assert_eq!(window.ids, [65_000]);
        assert!(!window.more);
    }
}

/// Block evidence permits a substitution, a cross-anchor swap and a Unicode replacement.
#[test]
fn sparse_hints_never_hide_one_edit_matches() {
    for (cue, field) in [
        ("zz", "za"),
        ("abcdefgh", "acbdefgh"),
        ("ax", "aø"),
        ("a", "β"),
        ("observatory", "obsevratory"),
    ] {
        let catalogue = Catalogue::build(vec![row(10, "", field, None)]).unwrap();
        let query = Query::new(cue).unwrap();
        assert_eq!(
            catalogue.window(&query, Order::Source, 0, 2).unwrap().ids,
            [10]
        );
    }
}

/// Exact matches fill a page from large groups without falling back to full ranking passes.
#[test]
fn a_proven_best_rank_shortcuts_large_groups() {
    for group_size in [17, 64, 1000] {
        let rows = (0..8000)
            .map(|id| row(id, "mesh", "", Some(&format!("group {}", id / group_size))))
            .collect();
        let catalogue = Catalogue::build(rows).unwrap();
        let query = Query::new("mesh").unwrap();
        let mut page = super::WindowScan::new(&catalogue, query, Order::Ranked, 0, 24).unwrap();
        assert!(page.step(&catalogue).is_none());
        let window = page.step(&catalogue).unwrap();
        assert_eq!(window.ids, (0..24).collect::<Vec<_>>());
        assert!(window.more);
        assert!(page.total().is_none());
    }
}

/// A heavy count consumes a short slice and resumes every row exactly once.
#[test]
fn count_tracks_the_next_row_after_partial_slices() {
    let near = "京都京都 ".repeat(300) + "旅考記録帳一 旅考記録帳丁";
    let catalogue = Catalogue::build(
        (0..17)
            .map(|id| row(id, "", if id % 2 == 0 { &near } else { "other" }, None))
            .collect(),
    )
    .unwrap();
    let query = Query::new("旅行記録帳一 旅行記録帳丁").unwrap();
    let mut offset = 0;
    let mut total = 0;
    let mut slices = 0;
    while offset < catalogue.len() {
        let (count, next) = catalogue.count_step(&query, offset);
        assert!(next > offset);
        offset = next;
        total += count;
        slices += 1;
    }
    assert!(slices > 1);
    assert_eq!(total, 9);
}
