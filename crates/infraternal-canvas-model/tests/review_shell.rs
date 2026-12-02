//! Regression tests from the J1653 review of the shared layout.
#![allow(clippy::unwrap_used)]

use infraternal_canvas_model::shell::{
    Content, Destination, Divider, Edit, MAX_SAVED_VIEW_BYTES, Operation, Place,
    SaveBudgetExceeded, Section, Split, View,
    geometry::{DropTarget, Frame, Pointer, Rect, Viewport},
    merge::{Intent, Stamp, merge},
};
use uuid::Uuid;

/// Stable identifiers keep the concurrent examples deterministic.
fn id(number: u128) -> Uuid {
    Uuid::from_u128(number)
}

/// Makes a reference to an ordinary local fixture item.
fn item(section: Section, kind: &str, reference: &str) -> Content {
    Content {
        section,
        kind: kind.to_owned(),
        reference: reference.to_owned(),
    }
}

/// Addresses an edit to the fixture section.
fn arrange(operation: Operation) -> Edit {
    Edit::Arrange {
        place: Place::default(),
        operation,
    }
}

/// Inserts a named item in the test section.
fn insert(number: u128, destination: Destination, content: Content) -> Edit {
    arrange(Operation::Insert {
        destination,
        id: id(number),
        column: id(number + 100),
        content,
    })
}

/// Identifies one edit with a specified counter and writer.
fn intent(counter: u32, writer: u128, edit: Edit) -> Intent {
    Intent {
        stamp: Stamp {
            counter,
            writer: id(writer),
        },
        edit,
    }
}

/// A click on an existing item must not replace another window after concurrent Close.
#[test]
fn concurrent_close_does_not_turn_focus_into_replacement() {
    let terminal = item(Section::Console, "terminal", "A");
    let logs = item(Section::Containers, "logs", "B");
    let mut checkpoint = View::default();
    checkpoint.apply(insert(1, Destination::End, terminal.clone()));
    checkpoint.apply(insert(2, Destination::End, logs.clone()));
    checkpoint.apply(arrange(Operation::Focus(id(1))));

    let close = intent(1, 1, arrange(Operation::Close(id(2))));
    let click = checkpoint.resolve_jump(Place::default(), id(3), id(103), logs);
    assert_eq!(click, arrange(Operation::Focus(id(2))));
    let jump = intent(1, 2, click);
    let mut local = checkpoint.clone();
    assert!(local.apply(jump.edit.clone()).changed);
    assert_eq!(local.active_layout().focus, Some(id(2)));
    assert_eq!(
        local.active_layout().window(id(1)).unwrap().content,
        terminal
    );

    let replayed = merge(&checkpoint, [&jump, &close]).unwrap();
    assert_eq!(
        replayed.active_layout().focus_order().collect::<Vec<_>>(),
        [id(1)]
    );
    assert_eq!(
        replayed.active_layout().window(id(1)).unwrap().content,
        terminal
    );
}

/// A duplicate add must not discard a distinct dependent edit.
#[test]
fn concurrent_workspace_adds_preserve_dependent_split() {
    let terminal = item(Section::Console, "terminal", "A");
    let logs = item(Section::Containers, "logs", "B");
    let place = Place::Workspace(id(99));
    let mut checkpoint = View::default();
    checkpoint.apply(Edit::CreateWorkspace {
        id: id(99),
        name: "Work".into(),
    });

    let add = |number| {
        checkpoint
            .resolve_workspace_add(id(99), id(number), id(number + 100), terminal.clone())
            .unwrap()
    };
    let a = intent(1, 1, add(1));
    let b = intent(1, 2, add(2));
    let split = intent(
        2,
        2,
        Edit::Arrange {
            place,
            operation: Operation::Split {
                anchor: id(2),
                side: Split::Down,
                id: id(3),
                column: id(103),
                content: logs.clone(),
            },
        },
    );
    let mut local = checkpoint.clone();
    assert!(local.apply(b.edit.clone()).changed);
    assert!(
        local
            .resolve_workspace_add(id(99), id(4), id(104), terminal)
            .is_none()
    );
    assert!(local.apply(split.edit.clone()).changed);
    let replayed = merge(&checkpoint, [&split, &b, &a]).unwrap();
    let layout = replayed.layout(place).unwrap();
    assert!(layout.window(id(1)).is_some());
    assert!(layout.window(id(2)).is_some());
    let window = layout.window(id(3)).unwrap();
    assert_eq!(window.content, logs);
}

/// Builds columns that each hold three terminal windows.
fn stacked_terminals(columns: u128) -> View {
    let mut view = View::default();
    for index in 0..columns {
        let first = index * 3 + 1;
        for (number, destination) in [
            (first, Destination::End),
            (first + 1, Destination::Below(id(first))),
            (first + 2, Destination::Below(id(first + 1))),
        ] {
            view.apply(insert(
                number,
                destination,
                item(Section::Console, "terminal", &number.to_string()),
            ));
        }
    }
    view
}

/// A hit on the third visible row of a scrolled stack must target that row.
#[test]
fn scrolled_stack_drop_target_matches_visible_row() {
    let view = stacked_terminals(1);
    let mut frame = Frame::default();
    frame.place(
        view.active_layout(),
        Viewport {
            width: 300.0,
            height: 100.0,
            gap: 0.0,
            inset: 0.0,
            min_width: 0.0,
            min_height: 70.0,
            compact: false,
        },
    );
    let pointer = Pointer {
        x: 150.0,
        y: 55.0,
        scroll: 0.0,
        stack_scroll: 90.0,
        moving: None,
        maximise_edge: 0.0,
        workspace: None,
    };
    let preview = frame.preview(pointer).unwrap();
    assert_eq!(
        preview.target,
        DropTarget::Layout(Destination::Above(id(3)))
    );
    assert!((preview.rect.y - 50.0).abs() < 1e-9);
    assert_eq!(
        frame
            .preview(Pointer {
                stack_scroll: 0.0,
                ..pointer
            })
            .unwrap()
            .target,
        DropTarget::Layout(Destination::Below(id(1))),
    );
}

/// A clipped row only accepts a drop on its visible part, including the edge zone.
#[test]
fn scrolled_drop_cannot_hit_a_row_through_the_inset() {
    let view = stacked_terminals(1);
    let mut frame = Frame::default();
    frame.place(
        view.active_layout(),
        Viewport {
            width: 300.0,
            height: 100.0,
            gap: 0.0,
            inset: 10.0,
            min_width: 0.0,
            min_height: 70.0,
            compact: false,
        },
    );
    let pointer = Pointer {
        x: 150.0,
        y: 5.0,
        scroll: 0.0,
        stack_scroll: 50.0,
        moving: None,
        maximise_edge: 0.0,
        workspace: None,
    };
    assert_eq!(frame.preview(pointer), None);
    let visible = frame.preview(Pointer { y: 12.0, ..pointer }).unwrap();
    assert_eq!(
        visible.target,
        DropTarget::Layout(Destination::Below(id(1)))
    );
    assert!((visible.rect.y - 10.0).abs() < 1e-9);
    assert!((visible.rect.height - 20.0).abs() < 1e-9);
}

/// Tests ownership of a point using the rendered rectangle's half-open bounds.
fn covers(rect: Rect, x: f64, y: f64) -> bool {
    (rect.x..rect.x + rect.width).contains(&x) && (rect.y..rect.y + rect.height).contains(&y)
}

/// Tests that a highlight has area and lies within the given bounds.
fn inside(rect: Rect, bounds: Rect) -> bool {
    let epsilon = 1e-9;
    rect.width > 0.0
        && rect.height > 0.0
        && rect.x >= bounds.x - epsilon
        && rect.y >= bounds.y - epsilon
        && rect.x + rect.width <= bounds.x + bounds.width + epsilon
        && rect.y + rect.height <= bounds.y + bounds.height + epsilon
}

/// Checks one generated point against the rendered rows and the visible layout clip.
fn check_drop_visibility(frame: &Frame, clip: Rect, pointer: Pointer) {
    let preview = frame.preview(pointer);
    let Pointer {
        x,
        y,
        scroll,
        stack_scroll,
        ..
    } = pointer;
    if !covers(clip, x, y) {
        assert_eq!(preview, None, "{pointer:?} is outside {clip:?}");
        return;
    }

    // Three 14 px rows and two 2 px gaps give each test column 46 px of content.
    let scroll = scroll.clamp(0.0, frame.overflow);
    let stack_scroll = stack_scroll.clamp(0.0, 46.0 - clip.height);
    let mut visible_rows = frame.windows.iter().map(|window| {
        (
            window.id,
            Rect {
                x: window.rect.x - scroll,
                y: window.rect.y - stack_scroll,
                ..window.rect
            },
        )
    });
    let expected = visible_rows.find(|(_, rect)| {
        covers(*rect, x, y) && (0.22..=0.78).contains(&((x - rect.x) / rect.width))
    });
    let row = preview.and_then(|preview| match preview.target {
        DropTarget::Layout(
            Destination::Above(id) | Destination::Below(id) | Destination::Centre(id),
        ) => Some(id),
        _ => None,
    });
    assert_eq!(row, expected.map(|(id, _)| id), "{pointer:?}, {clip:?}");

    if let Some(preview) = preview {
        assert!(
            inside(preview.rect, clip),
            "{pointer:?}, {clip:?}, {preview:?}"
        );
        if let Some((_, row)) = expected {
            assert!(
                inside(preview.rect, row),
                "{pointer:?}, {row:?}, {preview:?}"
            );
            assert!(covers(preview.rect, x, y), "{pointer:?}, {preview:?}");
        }
    }
}

/// Sweeps both axes, both scroll offsets and insets around an overflowing layout.
#[test]
fn drop_preview_only_hits_visible_rows_and_stays_in_clip() {
    let view = stacked_terminals(3);
    let mut frame = Frame::default();
    for inset in [0.0, 2.5, 6.0, 12.0, 16.0] {
        frame.place(
            view.active_layout(),
            Viewport {
                width: 48.0,
                height: 32.0,
                gap: 2.0,
                inset,
                min_width: 20.0,
                min_height: 14.0,
                compact: false,
            },
        );
        let clip = Rect {
            x: inset,
            y: inset,
            width: 48.0 - 2.0 * inset,
            height: 32.0 - 2.0 * inset,
        };
        let stack_max = 46.0 - clip.height;
        for scroll in [
            -1.0,
            0.0,
            0.5,
            frame.overflow / 2.0,
            frame.overflow,
            frame.overflow + 1.0,
        ] {
            for stack_scroll in [-1.0, 0.0, 0.5, stack_max / 2.0, stack_max, stack_max + 1.0] {
                for x in -1..=97 {
                    for y in -1..=65 {
                        check_drop_visibility(
                            &frame,
                            clip,
                            Pointer {
                                x: f64::from(x) / 2.0,
                                y: f64::from(y) / 2.0,
                                scroll,
                                stack_scroll,
                                moving: None,
                                maximise_edge: 0.0,
                                workspace: None,
                            },
                        );
                    }
                }
            }
        }
    }
}

/// Closing an anchored column repairs the scroll anchor to the next column.
#[test]
fn close_repairs_scroll_anchor() {
    let terminal = |name| item(Section::Console, "terminal", name);
    let mut view = View::default();
    view.apply(insert(1, Destination::End, terminal("A")));
    view.apply(insert(2, Destination::End, terminal("B")));
    view.apply(insert(3, Destination::End, terminal("C")));
    view.apply(arrange(Operation::Scroll(id(102))));
    assert!(view.apply(arrange(Operation::Close(id(2)))).changed);
    assert_eq!(view.active_layout().scroll, Some(id(103)));
    assert!(view.is_valid());
}

/// A centre swap changes contents and IDs and keeps each position's height.
#[test]
fn centre_swap_preserves_unequal_slot_heights() {
    let terminal = |name| item(Section::Console, "terminal", name);
    let mut view = View::default();
    view.apply(insert(1, Destination::End, terminal("A")));
    view.apply(insert(2, Destination::Below(id(1)), terminal("B")));
    assert!(
        view.apply(arrange(Operation::Resize {
            divider: Divider::Stack([id(1), id(2)]),
            first: 0.25,
            second: Some(0.75),
        }))
        .changed
    );
    assert!(
        view.apply(arrange(Operation::Move {
            id: id(1),
            destination: Destination::Centre(id(2)),
            column: id(103),
        }))
        .changed
    );
    let windows = &view.active_layout().columns[0].windows;
    assert_eq!((windows[0].id, windows[0].share), (id(2), 0.25));
    assert_eq!((windows[1].id, windows[1].share), (id(1), 0.75));
}

/// A resize from an old gesture leaves both the new neighbour and original sides alone.
#[test]
fn stale_paired_resize_is_ignored() {
    let terminal = |name| item(Section::Console, "terminal", name);
    let mut view = View::default();
    view.apply(insert(1, Destination::End, terminal("A")));
    view.apply(insert(2, Destination::End, terminal("B")));
    view.apply(insert(3, Destination::Before(id(102)), terminal("C")));
    let before = view.clone();
    assert!(
        !view
            .apply(arrange(Operation::Resize {
                divider: Divider::Columns([id(101), id(102)]),
                first: 0.2,
                second: Some(0.6),
            }))
            .changed
    );
    assert_eq!(view, before);
}

/// A title that alone fills the store's plaintext ceiling needs a local refusal.
#[test]
fn oversize_workspace_title_is_refused_before_save() {
    let mut view = View::default();
    let edit = Edit::CreateWorkspace {
        id: id(99),
        name: "a".repeat(MAX_SAVED_VIEW_BYTES),
    };
    assert!(!view.apply(edit.clone()).changed);
    assert_eq!(
        view.apply_for_save(edit, MAX_SAVED_VIEW_BYTES),
        Err(SaveBudgetExceeded)
    );
    assert!(view.workspaces.is_empty());
}

/// The encoded budget accounts for escaped names and refuses changes atomically.
#[test]
fn save_budget_rejection_keeps_last_readable_view() {
    let mut view = View::default();
    view.apply(Edit::CreateWorkspace {
        id: id(99),
        name: "Work".into(),
    });
    let before = view.clone();
    let bytes = serde_json::to_vec(&before).unwrap().len();
    assert!(view.check_save_budget(bytes).is_ok());
    assert_eq!(view.check_save_budget(bytes - 1), Err(SaveBudgetExceeded));

    let rename = Edit::RenameWorkspace {
        id: id(99),
        name: "\"".repeat(bytes / 2),
    };
    assert_eq!(view.apply_for_save(rename, bytes), Err(SaveBudgetExceeded));
    assert_eq!(view, before);

    let rename = Edit::RenameWorkspace {
        id: id(99),
        name: "Jobs".into(),
    };
    assert!(view.apply_for_save(rename, bytes).unwrap().changed);
    assert_eq!(view.workspaces[&id(99)].name, "Jobs");
}
