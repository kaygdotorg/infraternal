//! The versionless saved view and committed edits for the shared app shell.
//!
//! The app supplies stable IDs and resolves content references. The shell core
//! owns layout only. A close can request session handling from the app that
//! received the input. Loading and merging layouts never runs those effects.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Bounds saved layouts at the adapter boundary.
mod budget;
/// Applies committed edits and reports close effects.
mod edit;
/// Placement, scroll and drag queries on the current surface.
pub mod geometry;
/// Deterministic replay of edits from a common saved view.
pub mod merge;
/// Transient divider physics and snap targets.
pub mod spring;

pub use budget::{MAX_SAVED_VIEW_BYTES, SaveBudgetExceeded};
pub use edit::{Change, Destination, Divider, Edit, Operation, Split};

/// Fixed navigation destinations. Each section keeps its own arrangement.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    /// Terminal sessions.
    #[default]
    Console,
    /// Nodes and rules.
    Mesh,
    /// Containers and their tools.
    Containers,
    /// Virtual machines.
    VirtualMachines,
    /// Published services.
    Publish,
    /// Vaults and items.
    Secrets,
    /// Captured app windows.
    AppWindows,
    /// Application settings.
    Settings,
    /// Documentation.
    Docs,
}

/// Stable address of an arrangement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// A built-in destination.
    Section(Section),
    /// A named workspace.
    Workspace(Uuid),
}

impl Default for Place {
    /// Open Console when there is no saved view.
    fn default() -> Self {
        Self::Section(Section::Console)
    }
}

/// Resolves to a page or live item through its owning section's adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Content {
    /// Section that knows how to resolve this reference.
    pub section: Section,
    /// Adapter-defined type, such as terminal, details or logs.
    pub kind: String,
    /// Stable opaque reference. The encrypted store owns confidentiality.
    pub reference: String,
}

/// A single tiled window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Window {
    /// Stable identity independent of what the window displays.
    pub id: Uuid,
    /// Item shown in the window.
    pub content: Content,
    /// Relative vertical share within the column.
    pub share: f64,
}

/// A vertical stack, ordered from top to bottom.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Column {
    /// Stable identity for resize and scroll anchors.
    pub id: Uuid,
    /// Requested width as a fraction of the viewport's layout width.
    pub width: f64,
    /// Nonempty list of windows.
    pub windows: Vec<Window>,
}

/// An arrangement of columns ordered from left to right.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Layout {
    /// Columns in visual order.
    pub columns: Vec<Column>,
    /// Window that receives keyboard input.
    pub focus: Option<Uuid>,
    /// Window covering the arrangement until restored.
    pub maximised: Option<Uuid>,
    /// Last committed scroll snap anchor, independent of device width.
    pub scroll: Option<Uuid>,
}

/// A named arrangement that can contain items from any section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Workspace {
    /// Display name supplied by the app.
    pub name: String,
    /// Workspace's own view of its content references.
    pub layout: Layout,
}

/// The shared view to autosave after a committed change.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct View {
    /// Last opened location.
    pub current: Place,
    /// Committed layouts for sections that have been used.
    pub sections: BTreeMap<Section, Layout>,
    /// Named workspaces keyed by stable identity.
    pub workspaces: BTreeMap<Uuid, Workspace>,
}

/// A step of spatial focus navigation.
#[derive(Debug, Clone, Copy)]
pub enum Direction {
    /// Previous column.
    Left,
    /// Next column.
    Right,
    /// Previous window in this column.
    Up,
    /// Next window in this column.
    Down,
}

impl View {
    /// Checks the layout invariants at a storage or adapter boundary.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let current_exists = match self.current {
            Place::Section(_) => true,
            Place::Workspace(id) => self.workspaces.contains_key(&id),
        };
        current_exists
            && self.sections.values().all(Layout::is_valid)
            && self.workspaces.values().all(|workspace| {
                budget::valid_workspace_name(&workspace.name) && workspace.layout.is_valid()
            })
    }

    /// Returns the layout at a stable address, if it has been opened or created.
    #[must_use]
    pub fn layout(&self, place: Place) -> Option<&Layout> {
        match place {
            Place::Section(section) => self.sections.get(&section),
            Place::Workspace(id) => self.workspaces.get(&id).map(|workspace| &workspace.layout),
        }
    }

    /// Returns the current layout. An unopened section draws an empty view.
    #[must_use]
    pub fn active_layout(&self) -> &Layout {
        static EMPTY: Layout = Layout {
            columns: Vec::new(),
            focus: None,
            maximised: None,
            scroll: None,
        };
        self.layout(self.current).unwrap_or(&EMPTY)
    }

    /// Returns the ID the adapter uses to create or raise an app window (D423).
    #[must_use]
    pub fn app_window_key(&self, workspace: Uuid) -> Option<Uuid> {
        self.workspaces
            .contains_key(&workspace)
            .then_some(workspace)
    }
}

impl Layout {
    /// Checks unique identities, positive sizes and live focus before using a restored layout.
    fn is_valid(&self) -> bool {
        let mut columns = BTreeSet::new();
        let mut windows = BTreeSet::new();
        for column in &self.columns {
            if !columns.insert(column.id)
                || column.windows.is_empty()
                || !geometry::valid_fraction(column.width)
            {
                return false;
            }
            for window in &column.windows {
                if !windows.insert(window.id) || !geometry::valid_fraction(window.share) {
                    return false;
                }
            }
        }
        self.focus
            .map_or(windows.is_empty(), |id| windows.contains(&id))
            && self.maximised.is_none_or(|id| self.focus == Some(id))
            && self.scroll.is_none_or(|id| columns.contains(&id))
    }

    /// Iterates in column order, top to bottom within each stack.
    pub fn focus_order(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.columns
            .iter()
            .flat_map(|column| column.windows.iter().map(|window| window.id))
    }

    /// Finds the window's column and row.
    #[must_use]
    pub fn locate(&self, id: Uuid) -> Option<(usize, usize)> {
        self.columns.iter().enumerate().find_map(|(col, column)| {
            column
                .windows
                .iter()
                .position(|window| window.id == id)
                .map(|row| (col, row))
        })
    }

    /// Finds a window by its stable ID.
    #[must_use]
    pub fn window(&self, id: Uuid) -> Option<&Window> {
        let (col, row) = self.locate(id)?;
        Some(&self.columns[col].windows[row])
    }

    /// Finds the next spatial focus, staying on the nearest row in a shorter stack.
    #[must_use]
    pub fn neighbour(&self, id: Uuid, direction: Direction) -> Option<Uuid> {
        let (col, row) = self.locate(id)?;
        let (col, row) = match direction {
            Direction::Left => (col.checked_sub(1)?, row),
            Direction::Right => (col + 1, row),
            Direction::Up => (col, row.checked_sub(1)?),
            Direction::Down => (col, row + 1),
        };
        let windows = &self.columns.get(col)?.windows;
        let row = match direction {
            Direction::Left | Direction::Right => row.min(windows.len().checked_sub(1)?),
            Direction::Up | Direction::Down => row,
        };
        windows.get(row).map(|window| window.id)
    }

    /// Finds the next or previous window in the phone's linear navigation order.
    #[must_use]
    pub fn step(&self, id: Uuid, forward: bool) -> Option<Uuid> {
        let mut previous = None;
        let mut windows = self.focus_order();
        while let Some(window) = windows.next() {
            if window == id {
                return if forward { windows.next() } else { previous };
            }
            previous = Some(window);
        }
        None
    }
}
