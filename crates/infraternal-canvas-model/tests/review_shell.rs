//! Regression tests from the J1653 review of the shared layout.
#![allow(clippy::unwrap_used)]

use infraternal_canvas_model::shell::{
    Content, Destination, Divider, Edit, MAX_SAVED_VIEW_BYTES, Operation, Place,
    SaveBudgetExceeded, Section, Split, View,
    geometry::{DropTarget, Frame, Pointer, Viewport},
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

/// A hit on the third visible row of a scrolled stack must target that row.
#[test]
fn scrolled_stack_drop_target_matches_visible_row() {
    let mut view = View::default();
    view.apply(insert(
        1,
        Destination::End,
        item(Section::Console, "terminal", "A"),
    ));
    view.apply(insert(
        2,
        Destination::Below(id(1)),
        item(Section::Console, "terminal", "B"),
    ));
    view.apply(insert(
        3,
        Destination::Below(id(2)),
        item(Section::Console, "terminal", "C"),
    ));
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
