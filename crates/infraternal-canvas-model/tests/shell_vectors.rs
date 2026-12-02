//! Runs the same saved-view, edit and placement vectors that platform adapters can load.
#![allow(clippy::unwrap_used)]

/// Compare logical pixels across runtimes with a small rounding tolerance.
fn same_json(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Number(a), Value::Number(b)) => {
            (a.as_f64().unwrap() - b.as_f64().unwrap()).abs() <= 1e-9
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_json(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, a)| b.get(key).is_some_and(|b| same_json(a, b)))
        }
        _ => actual == expected,
    }
}

use infraternal_canvas_model::shell::{
    Edit, View,
    geometry::{Frame, Viewport},
};
use serde::Deserialize;
use serde_json::Value;

/// One JSON scenario with expected results at the adapter boundary.
#[derive(Deserialize)]
struct Scenario {
    /// A label included in assertion failures.
    name: String,
    /// The ordered committed edits.
    edits: Vec<Edit>,
    /// The surface used to derive placements.
    viewport: Viewport,
    /// Drag input and outcomes from the same arranged surface.
    #[serde(default)]
    pointers: Vec<PointerProbe>,
    /// The saved state and placement assertions.
    expected: Value,
}

/// One input and expected drag highlight, if the pointer is over a valid target.
#[derive(Deserialize)]
struct PointerProbe {
    /// Current pointer and drag origin.
    input: Pointer,
    /// Serializable preview or null.
    expected: Value,
}

/// Commit each scenario, round-trip state and compare placement results.
#[test]
fn shared_vectors() {
    let cases: Vec<Scenario> =
        serde_json::from_str(include_str!("fixtures/shell-layout.json")).unwrap();
    for case in cases {
        let mut view = View::default();
        for edit in case.edits {
            assert!(view.apply(edit).changed, "{}", case.name);
        }
        let restored: View = serde_json::from_slice(&serde_json::to_vec(&view).unwrap()).unwrap();
        assert_eq!(restored, view, "{}", case.name);
        assert!(restored.is_valid(), "{}", case.name);
        let mut frame = Frame::default();
        frame.place(view.active_layout(), case.viewport);
        for probe in case.pointers {
            let actual = serde_json::to_value(frame.preview(probe.input)).unwrap();
            assert!(same_json(&actual, &probe.expected), "{}", case.name);
        }
        let actual = serde_json::json!({"view": view, "frame": frame});
        assert!(
            same_json(&actual, &case.expected),
            "{}\nactual: {actual}\nexpected: {}",
            case.name,
            case.expected
        );
    }
}

use infraternal_canvas_model::shell::{
    Content, Destination, Direction, Divider, Operation, Place, Section, Split,
    geometry::{DropTarget, Pointer, Resize},
    merge::{Intent, Stamp, merge},
    spring::{Limits, Spring},
};
use uuid::Uuid;

/// IDs are deterministic and unique across the properties.
fn id(number: u32) -> Uuid {
    Uuid::from_u128(u128::from(number))
}

/// Terminal targets use opaque session references.
fn terminal(number: u32) -> Content {
    Content {
        section: Section::Console,
        kind: "terminal".to_owned(),
        reference: number.to_string(),
    }
}

/// Address all edits in this test to the Console arrangement.
fn arrange(operation: Operation) -> Edit {
    Edit::Arrange {
        place: Place::default(),
        operation,
    }
}

/// Appends one window. The paired IDs belong to distinct namespaces.
fn append(number: u32) -> Edit {
    arrange(Operation::Insert {
        destination: Destination::End,
        id: id(number),
        column: id(number + 10_000),
        content: terminal(number),
    })
}

/// A surface where several of the new columns can overflow.
fn viewport() -> Viewport {
    Viewport {
        width: 1000.0,
        height: 600.0,
        gap: 0.0,
        inset: 0.0,
        min_width: 160.0,
        min_height: 70.0,
        compact: false,
    }
}

/// The deterministic generator makes failures exactly reproducible.
fn next(seed: &mut u32) -> u32 {
    *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    *seed >> 8
}

/// Vary stale and live anchors and check invariants after every edit.
#[test]
fn generated_edit_sequences_preserve_geometry_and_focus() {
    for mut seed in 0..32_u32 {
        let mut view = View::default();
        let mut frame = Frame::with_capacity(200, 200);
        for index in 1..=200 {
            let old = id(next(&mut seed) % index + 1);
            let anchor = id(next(&mut seed) % index + 1);
            let operation = match next(&mut seed) % 7 {
                0 => Operation::Close(old),
                1 => Operation::Split {
                    anchor,
                    side: Split::Down,
                    id: id(index),
                    column: id(index + 10_000),
                    content: terminal(index),
                },
                2 => Operation::Move {
                    id: old,
                    destination: Destination::Below(anchor),
                    column: id(index + 10_000),
                },
                3 => Operation::Move {
                    id: old,
                    destination: Destination::Centre(anchor),
                    column: id(index + 10_000),
                },
                4 => Operation::Maximise(old),
                5 => Operation::Restore,
                _ => {
                    view.apply(append(index));
                    continue;
                }
            };
            let change = view.apply(arrange(operation));
            assert!(view.is_valid());
            let layout = view.active_layout();
            let ids: Vec<_> = layout.focus_order().collect();
            let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
            assert_eq!(distinct.len(), ids.len());
            assert_eq!(layout.focus.is_none(), ids.is_empty());
            assert!(layout.focus.is_none_or(|focus| ids.contains(&focus)));
            assert!(
                layout
                    .maximised
                    .is_none_or(|cover| layout.focus == Some(cover))
            );
            assert!(
                layout
                    .columns
                    .iter()
                    .all(|column| !column.windows.is_empty())
            );
            frame.place(layout, viewport());
            assert_eq!(
                frame.windows.len(),
                if layout.maximised.is_some() {
                    1
                } else {
                    ids.len()
                }
            );
            for pair in frame.windows.windows(2) {
                let (a, b) = (&pair[0], &pair[1]);
                assert!(a.rect.width >= 0.0 && a.rect.height >= 0.0);
                if a.column == b.column {
                    assert!(a.rect.y + a.rect.height <= b.rect.y + 1e-9);
                } else {
                    assert!(a.rect.x + a.rect.width <= b.rect.x + 1e-9);
                }
            }
            assert!(change.closed.is_none_or(|closed| {
                !layout
                    .columns
                    .iter()
                    .flat_map(|col| &col.windows)
                    .any(|window| window.content == closed)
            }));
        }
    }
}

/// Only explicit Close emits a lifecycle effect. Duplicate or stale delivery cannot close a replacement.
#[test]
fn replacement_cannot_close_a_session() {
    let mut view = View::default();
    view.apply(append(1));
    let replacement = view.apply(arrange(Operation::Jump {
        anchor: Some(id(1)),
        id: id(2),
        column: id(10_002),
        content: terminal(2),
    }));
    assert!(replacement.changed);
    assert_eq!(replacement.closed, None);
    assert!(!view.apply(arrange(Operation::Close(id(1)))).changed);
    assert_eq!(
        view.apply(arrange(Operation::Close(id(2)))).closed,
        Some(terminal(2))
    );
    assert!(!view.apply(arrange(Operation::Close(id(2)))).changed);
}

/// Concurrent disjoint edits compose, and reordered or repeated deliveries give the same view.
#[test]
fn merge_orders_and_deduplicates_intents() {
    let mut checkpoint = View::default();
    checkpoint.apply(append(1));
    let [a, b, c] = [
        (1, append(2)),
        (2, append(3)),
        (3, arrange(Operation::Close(id(1)))),
    ]
    .map(|(writer, edit)| Intent {
        stamp: Stamp {
            counter: 1,
            writer: id(writer),
        },
        edit,
    });
    let canonical = merge(&checkpoint, [&a, &b, &c]).unwrap();
    for order in [
        [&a, &c, &b],
        [&b, &a, &c],
        [&b, &c, &a],
        [&c, &a, &b],
        [&c, &b, &a],
    ] {
        assert_eq!(
            merge(&checkpoint, order.into_iter().chain([&b, &c])).unwrap(),
            canonical
        );
    }
    assert_eq!(
        canonical.active_layout().focus_order().collect::<Vec<_>>(),
        [id(2), id(3)]
    );
    let conflict = Intent {
        stamp: a.stamp,
        edit: append(5),
    };
    assert!(merge(&checkpoint, [&a, &conflict]).is_err());
}

/// A preview is read-only, and a transient resize gives the eventual committed rectangles.
#[test]
fn drag_and_resize_leave_the_saved_view_untouched_until_commit() {
    let mut view = View::default();
    view.apply(append(1));
    view.apply(append(2));
    let before = view.clone();
    let mut frame = Frame::with_capacity(2, 2);
    frame.place(view.active_layout(), viewport());
    let mut pointer = Pointer {
        x: 750.0,
        y: 300.0,
        scroll: 0.0,
        moving: Some(id(1)),
        maximise_edge: 24.0,
        workspace: None,
    };
    assert_eq!(
        frame.preview(pointer).unwrap().target,
        DropTarget::Layout(Destination::Centre(id(2)))
    );
    pointer.y = 2.0;
    assert_eq!(frame.preview(pointer).unwrap().target, DropTarget::Maximise);
    pointer.y = 590.0;
    assert_eq!(
        frame.preview(pointer).unwrap().target,
        DropTarget::Layout(Destination::Below(id(2)))
    );
    pointer.x = -1.0;
    assert!(frame.preview(pointer).is_none());

    let resize = Resize {
        divider: Divider::Columns([id(10_001), id(10_002)]),
        first: 0.625,
        second: Some(0.375),
    };
    frame.place_with(view.active_layout(), viewport(), Some(resize), |_| 160.0);
    assert_eq!(view, before);
    let preview = serde_json::to_value(&frame).unwrap();
    let change = view.apply(arrange(Operation::Resize {
        divider: resize.divider,
        first: resize.first,
        second: resize.second,
    }));
    assert!(change.changed);
    frame.place(view.active_layout(), viewport());
    assert_eq!(serde_json::to_value(&frame).unwrap(), preview);
    assert_eq!(
        view.active_layout().neighbour(id(1), Direction::Right),
        Some(id(2))
    );
}

/// One long spring step agrees with short steps, and settling tells the caller to stop scheduling.
#[test]
fn spring_is_time_based_and_stops_at_rest() {
    let state = Spring {
        position: 0.0,
        velocity: 0.0,
    };
    let target = Limits {
        min: 40.0,
        max: 260.0,
        extent: 300.0,
        snap_radius: 12.0,
    }
    .target(149.0)
    .unwrap();
    assert!((target - 150.0).abs() < 1e-9);
    let one = state.advance(target, 0.1, 18.0);
    let two = state
        .advance(target, 0.04, 18.0)
        .spring
        .advance(target, 0.06, 18.0);
    assert!((one.spring.position - two.spring.position).abs() < 1e-9);
    assert!((one.spring.velocity - two.spring.velocity).abs() < 1e-9);
    assert!(one.moving);
    assert!(!state.advance(target, 10.0, 18.0).moving);
}
