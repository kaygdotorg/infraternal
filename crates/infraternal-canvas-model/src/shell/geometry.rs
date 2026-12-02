//! Projects a saved arrangement into a local surface. Reuse a frame across
//! input events: the vectors only grow when the arrangement outgrows them.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Destination, Divider, Layout, Window};

/// A rectangle in logical pixels, relative to the layout surface.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    /// Left edge.
    pub x: f64,
    /// Top edge.
    pub y: f64,
    /// Horizontal size.
    pub width: f64,
    /// Vertical size.
    pub height: f64,
}

impl Rect {
    /// Tests half-open bounds so shared edges always have a single owner.
    fn contains(self, x: f64, y: f64) -> bool {
        self.x <= x && x < self.x + self.width && self.y <= y && y < self.y + self.height
    }

    /// Clips a highlight to the visible layout bounds, dropping empty intersections.
    fn intersect(self, clip: Self) -> Option<Self> {
        let x = self.x.max(clip.x);
        let y = self.y.max(clip.y);
        let width = (self.x + self.width).min(clip.x + clip.width) - x;
        let height = (self.y + self.height).min(clip.y + clip.height) - y;
        (width > 0.0 && height > 0.0).then_some(Self {
            x,
            y,
            width,
            height,
        })
    }
}

/// Local layout inputs. These values never change the saved arrangement.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Viewport {
    /// Available horizontal extent.
    pub width: f64,
    /// Available vertical extent.
    pub height: f64,
    /// Gap between adjacent windows or columns.
    pub gap: f64,
    /// Inset around the arranged windows.
    pub inset: f64,
    /// Default window minimum width in logical pixels.
    pub min_width: f64,
    /// Minimum height of each stacked window in logical pixels.
    pub min_height: f64,
    /// Compact mode shows only the focused window.
    pub compact: bool,
}

/// A transient override applied to the same placement path as a committed resize.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Resize {
    /// Stable divider identity.
    pub divider: Divider,
    /// First size in the arrangement's units.
    pub first: f64,
    /// Second size for paired dividers.
    pub second: Option<f64>,
}

impl Resize {
    /// Builds the committed edit from a released divider.
    #[must_use]
    pub fn operation(self) -> super::Operation {
        super::Operation::Resize {
            divider: self.divider,
            first: self.first,
            second: self.second,
        }
    }
}

/// One column and its snap point in strip coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct ColumnPlacement {
    /// Stable column identity.
    pub id: Uuid,
    /// Left edge within the unscrolled track.
    pub x: f64,
    /// Width in logical pixels.
    pub width: f64,
    /// Scroll offset aligned with this column, clamped to the track end.
    pub snap: f64,
    /// First window's position in the frame's placement list.
    #[serde(skip)]
    first: usize,
    /// Number of entries in this column.
    #[serde(skip)]
    count: usize,
}

/// One laid-out window.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Placement {
    /// Stable window identity.
    pub id: Uuid,
    /// Stable column identity.
    pub column: Uuid,
    /// Desired rectangle in unscrolled strip coordinates.
    pub rect: Rect,
}

/// Nearest legal scroll stop and the stable ID to save.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Snap {
    /// Column aligned at the stop.
    pub column: Uuid,
    /// Target scroll offset.
    pub offset: f64,
}

/// A local drag hit for the platform to animate and optionally commit.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Preview {
    /// The operation implied by the hit.
    pub target: DropTarget,
    /// Highlight in viewport coordinates.
    pub rect: Rect,
}

/// Distinguishes a layout hit from a window or workspace action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DropTarget {
    /// Insert, swap or replace within the current layout.
    Layout(Destination),
    /// Maximise the dragged window.
    Maximise,
    /// Add a reference to the workspace hit by the platform.
    Workspace(Uuid),
}

/// Sidebar hit supplied by a platform adapter, after its own hit test.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct WorkspaceHit {
    /// Existing workspace to receive the item.
    pub id: Uuid,
    /// Row bounds in the same coordinate space as the pointer.
    pub rect: Rect,
}

/// Current pointer input. A moved window carries its ID; a dragged item has none.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Pointer {
    /// Logical x in viewport coordinates.
    pub x: f64,
    /// Logical y in viewport coordinates.
    pub y: f64,
    /// Current scroll offset during the gesture.
    pub scroll: f64,
    /// Vertical offset of the stack under the pointer, in logical pixels.
    #[serde(default)]
    pub stack_scroll: f64,
    /// Moved window if the drag started in the layout.
    pub moving: Option<Uuid>,
    /// Height of the top-edge maximise zone in logical pixels.
    pub maximise_edge: f64,
    /// Sidebar drop target under the pointer, when supplied by the adapter.
    pub workspace: Option<WorkspaceHit>,
}

/// Reusable output buffers and local geometry for the current viewport.
#[derive(Debug, Default, Serialize)]
pub struct Frame {
    /// Track columns, left to right. Empty for a covering or compact window.
    pub columns: Vec<ColumnPlacement>,
    /// Windows in paint order. A covering or compact window is the only entry.
    pub windows: Vec<Placement>,
    /// Width beyond the viewport.
    pub overflow: f64,
    /// Scroll offset derived from the saved column anchor.
    pub scroll: f64,
    /// Surface used by the hit test.
    #[serde(skip)]
    surface: Rect,
    /// Edge inset used by the drop highlight.
    #[serde(skip)]
    inset: f64,
    /// Whether this surface is displaying one window at a time.
    #[serde(skip)]
    compact: bool,
}

/// Totals used to fit widths without allocating a scratch vector.
#[derive(Default)]
struct Widths {
    /// Requested fractions before minimum widths.
    wanted: f64,
    /// Summed minimums.
    floors: f64,
    /// Summed widths after clamping to minimums.
    total: f64,
}

impl Widths {
    /// Stretch a short row. If the requests fit but minimums push some columns
    /// over, recover the difference from space above the other minimums.
    fn fit(&self, space: f64, width: f64, floor: f64) -> f64 {
        if self.total < space && self.total > 0.0 {
            return width * (space / self.total);
        }
        if self.total > space && self.wanted <= 1.001 && self.floors <= space {
            return width - (self.total - space) * ((width - floor) / (self.total - self.floors));
        }
        width
    }
}

/// A divider resolved once per frame. Its indices never escape that frame.
#[derive(Default)]
struct Override(Option<(usize, Option<usize>, Resize)>);

impl Override {
    /// Returns a clamped width fraction for a column.
    fn width(&self, index: usize, original: f64) -> f64 {
        if let Some((column, None, resize)) = self.0 {
            if index == column {
                return fraction(resize.first);
            }
            if index == column + 1 {
                return fraction(resize.second.unwrap_or(original));
            }
        }
        fraction(original)
    }

    /// Returns the clamped share for a row.
    fn share(&self, column: usize, row: usize, original: f64) -> f64 {
        if let Some((at, Some(first), resize)) = self.0 {
            if at == column && row == first {
                return fraction(resize.first);
            }
            if at == column && row == first + 1 {
                return fraction(resize.second.unwrap_or(original));
            }
        }
        fraction(original)
    }
}

impl Frame {
    /// Allocates room before the first pointer move.
    #[must_use]
    pub fn with_capacity(columns: usize, windows: usize) -> Self {
        Self {
            columns: Vec::with_capacity(columns),
            windows: Vec::with_capacity(windows),
            ..Self::default()
        }
    }

    /// Projects an arrangement with the same width floor for each window.
    pub fn place(&mut self, layout: &Layout, viewport: Viewport) {
        self.place_with(layout, viewport, None, |_| viewport.min_width);
    }

    /// Projects the layout with section-specific floors and an optional live
    /// divider. The floor callback must return the same value for a given window.
    pub fn place_with(
        &mut self,
        layout: &Layout,
        viewport: Viewport,
        resize: Option<Resize>,
        min_width: impl Fn(&Window) -> f64,
    ) {
        self.columns.clear();
        self.windows.clear();
        self.overflow = 0.0;
        self.scroll = 0.0;
        self.surface = Rect {
            width: pixels(viewport.width),
            height: pixels(viewport.height),
            ..Rect::default()
        };
        self.inset = pixels(viewport.inset).min(self.surface.width.min(self.surface.height) / 2.0);
        self.compact = viewport.compact;
        let covering = if self.compact {
            layout.focus
        } else {
            layout.maximised
        };
        if let Some((column, row)) = covering.and_then(|id| layout.locate(id)) {
            let column = &layout.columns[column];
            self.windows.push(Placement {
                id: column.windows[row].id,
                column: column.id,
                rect: self.surface,
            });
            return;
        }
        let resize = Override(resize.and_then(|resize| {
            let paired = !matches!(resize.divider, Divider::Column(_));
            if !valid_fraction(resize.first)
                || paired != resize.second.is_some()
                || resize.second.is_some_and(|second| !valid_fraction(second))
            {
                return None;
            }
            let (col, row) = layout.divider_index(resize.divider)?;
            Some((col, row, resize))
        }));
        let gap = pixels(viewport.gap);
        let inner = self.inner();
        let space = (inner.width - gap * count(layout.columns.len().saturating_sub(1))).max(0.0);
        let floor = |column: &super::Column| {
            column
                .windows
                .iter()
                .map(|window| pixels(min_width(window)).min(inner.width))
                .fold(0.0, f64::max)
        };
        let mut widths = Widths::default();
        for (index, column) in layout.columns.iter().enumerate() {
            let min = floor(column);
            let wanted = resize.width(index, column.width);
            widths.wanted += wanted;
            widths.floors += min;
            widths.total += min.max(wanted * space);
        }
        let mut x = self.inset;
        for (index, column) in layout.columns.iter().enumerate() {
            let min = floor(column);
            let width = widths.fit(
                space,
                min.max(resize.width(index, column.width) * space),
                min,
            );
            let start = self.windows.len();
            self.place_stack(
                column,
                index,
                Rect { x, width, ..inner },
                gap,
                pixels(viewport.min_height),
                &resize,
            );
            self.columns.push(ColumnPlacement {
                id: column.id,
                x,
                width,
                snap: 0.0,
                first: start,
                count: self.windows.len() - start,
            });
            x += width + gap;
        }
        self.overflow = (x - gap + self.inset - self.surface.width).max(0.0);
        if self.overflow < 1e-9 {
            self.overflow = 0.0;
        }
        for column in &mut self.columns {
            column.snap = (column.x - self.inset).clamp(0.0, self.overflow);
            if Some(column.id) == layout.scroll {
                self.scroll = column.snap;
            }
        }
    }

    /// Places the stack top to bottom, keeping its windows at least the chosen
    /// height. The adapter clips or scrolls a stack whose minimums exceed the surface.
    fn place_stack(
        &mut self,
        column: &super::Column,
        index: usize,
        rect: Rect,
        gap: f64,
        floor: f64,
        resize: &Override,
    ) {
        let space = (rect.height - gap * count(column.windows.len().saturating_sub(1))).max(0.0);
        let share = |(row, window): (usize, &Window)| resize.share(index, row, window.share);
        let total: f64 = column.windows.iter().enumerate().map(share).sum();
        let raw = |portion: f64| space * (portion / total);
        let desired: f64 = column
            .windows
            .iter()
            .enumerate()
            .map(|entry| raw(share(entry)).max(floor))
            .sum();
        let floors = floor * count(column.windows.len());
        let mut y = rect.y;
        for (row, window) in column.windows.iter().enumerate() {
            let mut height = if floors >= space {
                floor
            } else {
                raw(share((row, window))).max(floor)
            };
            if desired > space && floors < space {
                height -= (desired - space) * ((height - floor) / (desired - floors));
            }
            self.windows.push(Placement {
                id: window.id,
                column: column.id,
                rect: Rect { y, height, ..rect },
            });
            y += height + gap;
        }
    }

    /// Returns the stop that reveals a focused window when normal columns are visible.
    #[must_use]
    pub fn focus_snap(&self, window: Uuid) -> Option<Snap> {
        let placement = self.windows.iter().find(|entry| entry.id == window)?;
        let column = self
            .columns
            .iter()
            .find(|column| column.id == placement.column)?;
        Some(Snap {
            column: column.id,
            offset: column.snap,
        })
    }

    /// Bounds live scroll without truncating a very wide track.
    fn clamp_scroll(&self, offset: f64) -> f64 {
        if offset.is_finite() {
            offset.clamp(0.0, self.overflow)
        } else {
            0.0
        }
    }

    /// Finds the nearest snap point, preferring the left one on a tie.
    #[must_use]
    pub fn nearest_snap(&self, offset: f64) -> Option<Snap> {
        let offset = self.clamp_scroll(offset);
        let column = self
            .columns
            .iter()
            .min_by(|a, b| (a.snap - offset).abs().total_cmp(&(b.snap - offset).abs()))?;
        Some(Snap {
            column: column.id,
            offset: column.snap,
        })
    }

    /// Finds the next distinct stop in a direction, or the nearest stop at the end.
    #[must_use]
    pub fn step_snap(&self, offset: f64, forward: bool) -> Option<Snap> {
        let offset = self.clamp_scroll(offset);
        let column = if forward {
            self.columns.iter().find(|column| column.snap > offset)
        } else {
            self.columns
                .iter()
                .rev()
                .find(|column| column.snap < offset)
        };
        column.map_or_else(
            || self.nearest_snap(offset),
            |column| {
                Some(Snap {
                    column: column.id,
                    offset: column.snap,
                })
            },
        )
    }

    /// Finds the current drop highlight without allocating or changing the view.
    /// Window hit tests and highlights use the same visible layout bounds.
    /// The adapter suppresses other hover and click actions while the drag is active (D423).
    #[must_use]
    pub fn preview(&self, pointer: Pointer) -> Option<Preview> {
        let Pointer {
            x,
            y,
            scroll,
            stack_scroll,
            moving,
            maximise_edge,
            workspace,
        } = pointer;
        if let Some(hit) = workspace.filter(|hit| hit.rect.contains(x, y)) {
            return Some(Preview {
                target: DropTarget::Workspace(hit.id),
                rect: hit.rect,
            });
        }
        if self.compact || !self.surface.contains(x, y) {
            return None;
        }
        if moving.is_some() && y < pixels(maximise_edge) {
            return Some(Preview {
                target: DropTarget::Maximise,
                rect: self.surface,
            });
        }
        if self.columns.is_empty() && !self.windows.is_empty() {
            return None;
        }
        let clip = self.inner();
        if !clip.contains(x, y) {
            return None;
        }
        let scroll = self.clamp_scroll(scroll);
        let track_x = x + scroll;
        for (index, column) in self.columns.iter().enumerate() {
            if track_x < column.x {
                return self.column_preview(index, moving, scroll);
            }
            if track_x >= column.x + column.width {
                continue;
            }
            let position = (track_x - column.x) / column.width;
            if !(0.22..=0.78).contains(&position) {
                return self.column_preview(index + usize::from(position > 0.5), moving, scroll);
            }
            let stack = &self.windows[column.first..column.first + column.count];
            let bottom = clip.y + clip.height;
            let overflow = stack.last().map_or(0.0, |window| {
                (window.rect.y + window.rect.height - bottom).max(0.0)
            });
            let stack_scroll = pixels(stack_scroll).min(overflow);
            let window = stack
                .iter()
                .find(|window| window.rect.contains(track_x, y + stack_scroll))?;
            if moving == Some(window.id) {
                return None;
            }
            let mut rect = window.rect;
            rect.x -= scroll;
            rect.y -= stack_scroll;
            let vertical = (y - rect.y) / rect.height;
            let destination = if vertical < 0.3 {
                rect.height /= 2.0;
                Destination::Above(window.id)
            } else if vertical > 0.7 {
                rect.height /= 2.0;
                rect.y += rect.height;
                Destination::Below(window.id)
            } else {
                Destination::Centre(window.id)
            };
            return Some(Preview {
                target: DropTarget::Layout(destination),
                rect: rect.intersect(clip)?,
            });
        }
        self.column_preview(self.columns.len(), moving, scroll)
    }

    /// Emits a stable insertion anchor and a highlight near the gap.
    fn column_preview(&self, index: usize, moving: Option<Uuid>, scroll: f64) -> Option<Preview> {
        let before = self.columns.get(index);
        let after = index
            .checked_sub(1)
            .and_then(|index| self.columns.get(index));
        if [before, after]
            .into_iter()
            .flatten()
            .any(|col| col.count == 1 && Some(self.windows[col.first].id) == moving)
        {
            return None;
        }
        let x = before
            .map(|col| col.x)
            .or_else(|| after.map(|col| col.x + col.width))
            .unwrap_or(self.inset);
        let inner = self.inner();
        let width = inner.width / 4.0;
        let rect = Rect {
            x: (x - scroll).clamp(inner.x, inner.x + inner.width - width),
            width,
            ..inner
        };
        let target = before.map_or(Destination::End, |col| Destination::Before(col.id));
        Some(Preview {
            target: DropTarget::Layout(target),
            rect,
        })
    }

    /// Usable rectangle after inset on every side.
    fn inner(&self) -> Rect {
        Rect {
            x: self.inset,
            y: self.inset,
            width: self.surface.width - self.inset * 2.0,
            height: self.surface.height - self.inset * 2.0,
        }
    }
}

/// Limits external logical dimensions before arithmetic.
fn pixels(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1e6)
    } else {
        0.0
    }
}

/// The supported positive range for ratios, including fractions from repeated splits.
pub(super) fn valid_fraction(value: f64) -> bool {
    (f64::MIN_POSITIVE..=1e6).contains(&value)
}

/// Bounds sizes from deserialized state before arithmetic.
fn fraction(value: f64) -> f64 {
    if valid_fraction(value) { value } else { 1.0 }
}

/// Converts practical collection sizes exactly to geometry units.
fn count(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}
