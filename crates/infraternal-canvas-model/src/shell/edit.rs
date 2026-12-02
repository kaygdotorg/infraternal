//! Applies stable-ID actions. All checks precede mutation, so stale edits can be
//! replayed against a shared saved view without leaving half-applied layouts.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Column, Content, Direction, Layout, Place, View, Window, Workspace};

/// Default fraction of the surface occupied by a new column in the approved preview.
const NEW_WIDTH: f64 = 0.4;

/// Stable destination for a drag or insertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    /// Create a column before this column.
    Before(Uuid),
    /// Create a column after this column.
    After(Uuid),
    /// Create a column at the end, including in an empty arrangement.
    End,
    /// Stack immediately above this window.
    Above(Uuid),
    /// Stack immediately below this window.
    Below(Uuid),
    /// Swap a dragged window with this one, or replace its content from an item.
    Centre(Uuid),
}

impl Destination {
    /// Finds the current index of a column insertion anchor.
    fn column_index(self, layout: &Layout) -> Option<usize> {
        match self {
            Self::Before(id) => layout.column_index(id),
            Self::After(id) => layout.column_index(id).map(|index| index + 1),
            Self::End => Some(layout.columns.len()),
            Self::Above(_) | Self::Below(_) | Self::Centre(_) => None,
        }
    }
}

/// Stable divider identity. Paired edges must still be adjacent at commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Divider {
    /// Column width in an overflowing strip, or at the right edge.
    Column(Uuid),
    /// Adjacent columns sharing one divider, left first.
    Columns([Uuid; 2]),
    /// Adjacent windows sharing one divider, upper first.
    Stack([Uuid; 2]),
}

/// Where a split places its new window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Split {
    /// Halves the column width and puts the new window in its own column.
    Right,
    /// Halves the selected window's share within the existing column.
    Down,
}

/// Committed change to the saved view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edit {
    /// Selects a built-in section or a named workspace.
    Open(Place),
    /// Creates an empty workspace.
    CreateWorkspace {
        /// Caller-issued ID used to raise the same app window again.
        id: Uuid,
        /// User-supplied name.
        name: String,
    },
    /// Changes a workspace's display name.
    RenameWorkspace {
        /// Workspace to rename.
        id: Uuid,
        /// New name.
        name: String,
    },
    /// Removes an arrangement without closing its content.
    RemoveWorkspace(Uuid),
    /// Applies an operation to an explicit arrangement, even if another one is active.
    Arrange {
        /// Where the edit originated.
        place: Place,
        /// The committed edit.
        operation: Operation,
    },
}

/// Durable operations on one arrangement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Inserts an item. At a centre destination it keeps the slot size and replaces the window identity.
    Insert {
        /// Placement anchor.
        destination: Destination,
        /// Fresh ID for a new slot.
        id: Uuid,
        /// Fresh column ID for a column insertion.
        column: Uuid,
        /// Item to display.
        content: Content,
    },
    /// Inserts a workspace slot accepted by `View::resolve_workspace_add`.
    /// Replay preserves the allocated ID for edits that depend on this slot.
    AddToWorkspace {
        /// Fresh ID in the workspace.
        id: Uuid,
        /// Fresh column ID in the workspace.
        column: Uuid,
        /// Item to display by reference.
        content: Content,
    },
    /// Creates a window beside or below an existing one.
    Split {
        /// Window selected by the user.
        anchor: Uuid,
        /// Which space to divide.
        side: Split,
        /// Fresh window ID.
        id: Uuid,
        /// Fresh column ID when splitting right.
        column: Uuid,
        /// Content created or selected by the caller for the new window.
        content: Content,
    },
    /// Moves a window within its arrangement.
    Move {
        /// Dragged window.
        id: Uuid,
        /// Stable destination from the preview.
        destination: Destination,
        /// Fresh column ID when taking one window out of a stack.
        column: Uuid,
    },
    /// Changes focus to an existing window.
    Focus(Uuid),
    /// Explicitly closes one window.
    Close(Uuid),
    /// Covers the arrangement with one window.
    Maximise(Uuid),
    /// Uncovers the arrangement.
    Restore,
    /// Anchors scroll to a column after scrolling settles.
    Scroll(Uuid),
    /// Saves the sizes after the user releases a divider.
    Resize {
        /// Stable divider anchor.
        divider: Divider,
        /// Width fraction or first share. See the spring module for conversion.
        first: f64,
        /// Second fraction or share when the divider has two sides.
        second: Option<f64>,
    },
}

/// Result of reducing a committed input. Save only when `changed` is true.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Whether the saved view changed.
    pub changed: bool,
    /// The content affected by an explicit local Close (D218, D421). The
    /// adapter checks live session state and handles the undo window.
    pub closed: Option<Content>,
}

impl Change {
    /// A layout change with no session effect.
    fn from_changed(changed: bool) -> Self {
        Self {
            changed,
            closed: None,
        }
    }
}

impl View {
    /// Resolves an item click against the local view before recording its intent.
    /// A later replay of the resulting Focus cannot replace another window.
    #[must_use]
    pub fn resolve_jump(&self, place: Place, id: Uuid, column: Uuid, content: Content) -> Edit {
        let layout = self.layout(place);
        let existing = layout.and_then(|layout| layout.showing(&content));
        let operation = if let Some(existing) = existing {
            Operation::Focus(existing)
        } else {
            let destination = layout
                .and_then(|layout| layout.focus)
                .map_or(Destination::End, Destination::Centre);
            Operation::Insert {
                destination,
                id,
                column,
                content,
            }
        };
        Edit::Arrange { place, operation }
    }

    /// Accepts a new workspace slot once per local view. Independent offline
    /// adds retain their distinct IDs so later edits still have their anchors.
    #[must_use]
    pub fn resolve_workspace_add(
        &self,
        workspace: Uuid,
        id: Uuid,
        column: Uuid,
        content: Content,
    ) -> Option<Edit> {
        let place = Place::Workspace(workspace);
        if self.layout(place)?.showing(&content).is_some() {
            return None;
        }
        Some(Edit::Arrange {
            place,
            operation: Operation::AddToWorkspace {
                id,
                column,
                content,
            },
        })
    }

    /// Reduces one recorded edit in place. Refused or redundant edits keep the
    /// existing state. A saving adapter uses `View::apply_for_save` for new edits
    /// and handles `closed` only after admission.
    pub fn apply(&mut self, edit: Edit) -> Change {
        let changed = match edit {
            Edit::Open(place) => {
                let allowed = match place {
                    Place::Section(_) => true,
                    Place::Workspace(id) => self.workspaces.contains_key(&id),
                };
                if !allowed || self.current == place {
                    return Change::default();
                }
                self.current = place;
                true
            }
            Edit::CreateWorkspace { id, name } => {
                if !super::budget::valid_workspace_name(&name) {
                    return Change::default();
                }
                let std::collections::btree_map::Entry::Vacant(entry) = self.workspaces.entry(id)
                else {
                    return Change::default();
                };
                entry.insert(Workspace {
                    name,
                    layout: Layout::default(),
                });
                true
            }
            Edit::RenameWorkspace { id, name } => {
                let Some(workspace) = self.workspaces.get_mut(&id) else {
                    return Change::default();
                };
                if !super::budget::valid_workspace_name(&name) || workspace.name == name {
                    return Change::default();
                }
                workspace.name = name;
                true
            }
            Edit::RemoveWorkspace(id) => {
                if self.workspaces.remove(&id).is_none() {
                    return Change::default();
                }
                if self.current == Place::Workspace(id) {
                    self.current = Place::default();
                }
                true
            }
            Edit::Arrange { place, operation } => return self.arrange(place, operation),
        };
        Change::from_changed(changed)
    }

    /// Avoids introducing an empty section into the saved view for a refused action.
    fn arrange(&mut self, place: Place, operation: Operation) -> Change {
        if matches!(operation, Operation::AddToWorkspace { .. })
            && !matches!(place, Place::Workspace(_))
        {
            return Change::default();
        }
        match place {
            Place::Workspace(id) => self
                .workspaces
                .get_mut(&id)
                .map_or_else(Change::default, |workspace| {
                    workspace.layout.apply(operation)
                }),
            Place::Section(section) => {
                if let Some(layout) = self.sections.get_mut(&section) {
                    return layout.apply(operation);
                }
                let mut layout = Layout::default();
                let change = layout.apply(operation);
                if change.changed {
                    self.sections.insert(section, layout);
                }
                change
            }
        }
    }
}

impl Layout {
    /// Finds an item already open in this arrangement.
    fn showing(&self, content: &Content) -> Option<Uuid> {
        self.columns
            .iter()
            .flat_map(|column| &column.windows)
            .find(|window| &window.content == content)
            .map(|window| window.id)
    }

    /// Finds a column by its stable identity.
    pub(super) fn column_index(&self, id: Uuid) -> Option<usize> {
        self.columns.iter().position(|column| column.id == id)
    }

    /// Reduces a single operation once its arrangement has been resolved.
    fn apply(&mut self, operation: Operation) -> Change {
        let changed = match operation {
            Operation::Insert {
                destination,
                id,
                column,
                content,
            } => self.insert(destination, id, column, content),
            Operation::AddToWorkspace {
                id,
                column,
                content,
            } => self.add_to_workspace(id, column, content),
            Operation::Split {
                anchor,
                side,
                id,
                column,
                content,
            } => self.split(anchor, side, id, column, content),
            Operation::Move {
                id,
                destination,
                column,
            } => self.move_window(id, destination, column),
            Operation::Focus(id) => self.focus_window(id),
            Operation::Close(id) => {
                let closed = self.close(id);
                return Change {
                    changed: closed.is_some(),
                    closed,
                };
            }
            Operation::Maximise(id) => {
                if self.maximised == Some(id) || self.locate(id).is_none() {
                    return Change::default();
                }
                self.focus = Some(id);
                self.maximised = Some(id);
                true
            }
            Operation::Restore => self.maximised.take().is_some(),
            Operation::Scroll(id) => {
                if self.scroll == Some(id) || self.column_index(id).is_none() {
                    return Change::default();
                }
                self.scroll = Some(id);
                true
            }
            Operation::Resize {
                divider,
                first,
                second,
            } => self.resize(divider, first, second),
        };
        Change::from_changed(changed)
    }

    /// Sets focus and uncovers a different maximised window.
    fn focus_window(&mut self, id: Uuid) -> bool {
        if self.focus == Some(id) || self.locate(id).is_none() {
            return false;
        }
        self.focus = Some(id);
        self.maximised = None;
        true
    }

    /// Handles the drop of a new item. A centre drop reuses the slot and emits no
    /// close. A fresh window ID keeps edits for the displaced item stale.
    fn insert(
        &mut self,
        destination: Destination,
        id: Uuid,
        column_id: Uuid,
        content: Content,
    ) -> bool {
        if self.locate(id).is_some() {
            return false;
        }
        if let Destination::Centre(anchor) = destination {
            let Some((column, row)) = self.locate(anchor) else {
                return false;
            };
            let window = &mut self.columns[column].windows[row];
            if window.content == content {
                return self.focus_window(anchor);
            }
            *window = Window {
                id,
                content,
                share: window.share,
            };
            if self.maximised == Some(anchor) {
                self.maximised = Some(id);
            } else {
                self.maximised = None;
            }
            self.focus = Some(id);
            return true;
        }
        let mut window = Window {
            id,
            content,
            share: 1.0,
        };
        if let Some(index) = destination.column_index(self) {
            if self.column_index(column_id).is_some() {
                return false;
            }
            self.insert_column(index, column_id, NEW_WIDTH, window);
        } else {
            let (anchor, below) = match destination {
                Destination::Above(id) => (id, 0),
                Destination::Below(id) => (id, 1),
                _ => return false,
            };
            let Some((column, row)) = self.locate(anchor) else {
                return false;
            };
            let stack = &mut self.columns[column].windows;
            window.share = stack[row].share;
            stack.insert(row + below, window);
        }
        self.focus_window(id);
        true
    }

    /// Inserts an accepted workspace slot and keeps the workspace's focus.
    fn add_to_workspace(&mut self, id: Uuid, column: Uuid, content: Content) -> bool {
        if self.locate(id).is_some() || self.column_index(column).is_some() {
            return false;
        }
        self.insert_column(
            self.columns.len(),
            column,
            0.34,
            Window {
                id,
                content,
                share: 1.0,
            },
        );
        self.focus = self.focus.or(Some(id));
        true
    }

    /// Creates a single-window column with a fresh or retained column ID.
    fn insert_column(&mut self, index: usize, id: Uuid, width: f64, mut window: Window) {
        window.share = 1.0;
        self.columns.insert(
            index,
            Column {
                id,
                width,
                windows: vec![window],
            },
        );
    }

    /// Splits only the requested axis and focuses the result.
    fn split(
        &mut self,
        anchor: Uuid,
        side: Split,
        id: Uuid,
        column: Uuid,
        content: Content,
    ) -> bool {
        let Some((col, row)) = self.locate(anchor) else {
            return false;
        };
        if self.locate(id).is_some() {
            return false;
        }
        match side {
            Split::Right => {
                if self.column_index(column).is_some() {
                    return false;
                }
                let width = half(self.columns[col].width);
                self.columns[col].width = width;
                self.insert_column(
                    col + 1,
                    column,
                    width,
                    Window {
                        id,
                        content,
                        share: 1.0,
                    },
                );
            }
            Split::Down => {
                let stack = &mut self.columns[col].windows;
                let share = half(stack[row].share);
                stack[row].share = share;
                stack.insert(row + 1, Window { id, content, share });
            }
        }
        self.focus_window(id);
        true
    }

    /// Moves an existing slot. All anchors are checked before detaching it.
    fn move_window(&mut self, id: Uuid, destination: Destination, column: Uuid) -> bool {
        let Some((from_col, from_row)) = self.locate(id) else {
            return false;
        };
        if let Some(mut index) = destination.column_index(self) {
            let source = &self.columns[from_col];
            if source.windows.len() == 1 {
                if index == from_col || index == from_col + 1 {
                    return false;
                }
                let source = self.columns.remove(from_col);
                index -= usize::from(from_col < index);
                self.columns.insert(index, source);
            } else {
                if self.column_index(column).is_some() {
                    return false;
                }
                let window = self.columns[from_col].windows.remove(from_row);
                self.insert_column(index, column, NEW_WIDTH, window);
            }
        } else {
            let (anchor, below) = match destination {
                Destination::Above(anchor) | Destination::Centre(anchor) => (anchor, 0),
                Destination::Below(anchor) => (anchor, 1),
                _ => return false,
            };
            let Some((to_col, to_row)) = self.locate(anchor) else {
                return false;
            };
            if id == anchor {
                return false;
            }
            if matches!(destination, Destination::Centre(_)) {
                self.swap((from_col, from_row), (to_col, to_row));
            } else {
                let mut row = to_row + below;
                if from_col == to_col && from_row < row {
                    row -= 1;
                }
                if from_col == to_col && from_row == row {
                    return false;
                }
                let removes_column = self.columns[from_col].windows.len() == 1;
                let mut window = self.detach(from_col, from_row);
                let col = to_col - usize::from(removes_column && from_col < to_col);
                let anchor_row = to_row - usize::from(from_col == to_col && from_row < to_row);
                let stack = &mut self.columns[col].windows;
                window.share = stack[anchor_row].share;
                stack.insert(row, window);
            }
        }
        self.maximised = None;
        self.focus = Some(id);
        true
    }

    /// Swaps window identity and content while preserving both slot sizes.
    fn swap(&mut self, (from_col, from_row): (usize, usize), (to_col, to_row): (usize, usize)) {
        match from_col.cmp(&to_col) {
            Ordering::Equal => {
                let stack = &mut self.columns[from_col].windows;
                let (first, second) = (from_row.min(to_row), from_row.max(to_row));
                let (before, after) = stack.split_at_mut(second);
                swap_slots(&mut before[first], &mut after[0]);
            }
            Ordering::Less => {
                let (before, after) = self.columns.split_at_mut(to_col);
                swap_slots(
                    &mut before[from_col].windows[from_row],
                    &mut after[0].windows[to_row],
                );
            }
            Ordering::Greater => self.swap((to_col, to_row), (from_col, from_row)),
        }
    }

    /// Detaches a slot and repairs a scroll anchor if its column vanishes.
    fn detach(&mut self, col: usize, row: usize) -> Window {
        let window = self.columns[col].windows.remove(row);
        if self.columns[col].windows.is_empty() {
            let removed = self.columns.remove(col);
            if self.scroll == Some(removed.id) {
                self.scroll = self
                    .columns
                    .get(col)
                    .or_else(|| self.columns.last())
                    .map(|column| column.id);
            }
        }
        window
    }

    /// Closes an existing slot and selects the next window using the preview's priority.
    fn close(&mut self, id: Uuid) -> Option<Content> {
        let (col, row) = self.locate(id)?;
        if self.focus == Some(id) {
            self.focus = self
                .neighbour(id, Direction::Down)
                .or_else(|| self.neighbour(id, Direction::Up))
                .or_else(|| {
                    col.checked_sub(1)
                        .and_then(|left| self.columns[left].windows.first())
                        .map(|w| w.id)
                })
                .or_else(|| self.columns.get(col + 1)?.windows.first().map(|w| w.id));
        }
        if self.maximised == Some(id) {
            self.maximised = None;
        }
        Some(self.detach(col, row).content)
    }

    /// Commits a completed resize if both anchors still refer to the same divider.
    fn resize(&mut self, divider: Divider, first: f64, second: Option<f64>) -> bool {
        if !super::geometry::valid_fraction(first) {
            return false;
        }
        let Some((col, row)) = self.divider_index(divider) else {
            return false;
        };
        if matches!(divider, Divider::Column(_)) {
            return second.is_none() && set_size(&mut self.columns[col].width, first);
        }
        let Some(second) = second.filter(|x| super::geometry::valid_fraction(*x)) else {
            return false;
        };
        if let Some(row) = row {
            let stack = &mut self.columns[col].windows;
            set_size(&mut stack[row].share, first) | set_size(&mut stack[row + 1].share, second)
        } else {
            set_size(&mut self.columns[col].width, first)
                | set_size(&mut self.columns[col + 1].width, second)
        }
    }

    /// Resolves the first side of a divider, plus a row for a stack divider.
    pub(super) fn divider_index(&self, divider: Divider) -> Option<(usize, Option<usize>)> {
        match divider {
            Divider::Column(id) => Some((self.column_index(id)?, None)),
            Divider::Columns([left, right]) => {
                let col = self.column_index(left)?;
                (self.columns.get(col + 1)?.id == right).then_some((col, None))
            }
            Divider::Stack([upper, lower]) => {
                let (col, row) = self.locate(upper)?;
                (self.columns[col].windows.get(row + 1)?.id == lower).then_some((col, Some(row)))
            }
        }
    }
}

/// Keeps repeated splits representable without creating a zero share.
fn half(value: f64) -> f64 {
    (value / 2.0).max(f64::MIN_POSITIVE)
}

/// Swaps content and identity but keeps relative height at each position.
fn swap_slots(first: &mut Window, second: &mut Window) {
    std::mem::swap(&mut first.share, &mut second.share);
    std::mem::swap(first, second);
}

/// Replaces a finite size and detects unchanged values exactly for autosave.
fn set_size(size: &mut f64, value: f64) -> bool {
    let changed = size.to_bits() != value.to_bits();
    *size = value;
    changed
}
