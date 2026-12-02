/** Browser implementation behind the layout interface while the shared core binding is pending. */
import type {
  LayoutEdit, LayoutOperation, ShellArrangement, ShellColumn, ShellDestination, ShellDivider,
  ShellPlace, ShellTarget, ShellView, ShellWindow,
} from "./layout";

/** An operation with a new window identity, issued before a view begins mounting. */
export type Insertion = {
  readonly id: string;
  readonly column: string;
  readonly target: ShellTarget;
} & (
  | { readonly type: "jump"; readonly anchor: string | null }
  | { readonly type: "insert"; readonly to: ShellDestination }
  | { readonly type: "add" }
  | { readonly type: "split"; readonly anchor: string; readonly side: "right" | "down" }
);

/** Retarget one stable slot only if the old reference still owns it. */
export type Replacement = { readonly type: "replace"; readonly id: string; readonly from: ShellTarget; readonly target: ShellTarget };

/** New snapshot and any effect of the exact local edit that produced it. */
export interface ShellSnapshot { readonly view: ShellView; readonly closed?: ShellTarget }

/** Empty state for a section the person has not opened. */
export const emptyArrangement: ShellArrangement = { columns: [], focus: null, maximised: null, scroll: null };

/** Smallest possible ratio the Rust layout core accepts. */
const MIN_RATIO = 2.2250738585072014e-308;

/** Index of a window inside the flat set of columns. */
interface Position { readonly column: number; readonly row: number }

/** Resolve a stable window ID to its current indices. */
export function locate(layout: ShellArrangement, id: string): Position | undefined {
  for (const [column, stack] of layout.columns.entries()) {
    const row = stack.windows.findIndex((window) => window.id === id);
    if (row >= 0) return { column, row };
  }
  return undefined;
}

/** Compare stable view references field by field. */
export function sameTarget(left: ShellTarget, right: ShellTarget): boolean {
  return left.section === right.section && left.kind === right.kind && left.ref === right.ref;
}

/** A new arrangement is mutated privately before it becomes a published snapshot. */
type MutableArrangement = {
  columns: { id: string; width: number; windows: ShellWindow[] }[];
  focus: string | null;
  maximised: string | null;
  scroll: string | null;
};

/** Resolve the insertion index between columns, with no fallback for a missing anchor. */
function columnInsertion(columns: readonly ShellColumn[], to: ShellDestination): number | undefined {
  if (to.type === "end") return columns.length;
  if (to.type !== "before" && to.type !== "after") return undefined;
  const index = columns.findIndex(({ id }) => id === to.anchor);
  return index < 0 ? undefined : index + Number(to.type === "after");
}

/** Focus a window and uncover a different maximised window. */
function focus(layout: MutableArrangement, id: string): boolean {
  if (layout.focus === id) return false;
  layout.focus = id;
  layout.maximised = null;
  return true;
}

/** Insert a window into a slot or column and keep the destination's relative size. */
function insert(layout: MutableArrangement, window: ShellWindow, column: string, to: ShellDestination, width = 0.4): boolean {
  const index = columnInsertion(layout.columns, to);
  if (index !== undefined) {
    if (layout.columns.some(({ id }) => id === column)) return false;
    layout.columns.splice(index, 0, { id: column, width, windows: [window] });
  } else {
    if (to.type === "end") return false;
    const position = locate(layout, to.anchor);
    if (!position) return false;
    const stack = layout.columns[position.column]!.windows;
    const displaced = stack[position.row]!;
    if (to.type === "centre" && sameTarget(displaced.target, window.target)) return focus(layout, displaced.id);
    const covering = to.type === "centre" && displaced.id === layout.maximised;
    stack.splice(position.row + Number(to.type === "below"), Number(to.type === "centre"), { ...window, share: displaced.share });
    focus(layout, window.id);
    if (covering) layout.maximised = window.id;
    return true;
  }
  return focus(layout, window.id);
}

/** Apply an insertion using the stable anchor stored when the action began. */
function addWindow(layout: MutableArrangement, operation: Insertion, provisional: boolean): boolean {
  if (locate(layout, operation.id)) return false;
  const window: ShellWindow = {
    id: operation.id, target: operation.target, share: 1,
    ...(provisional ? { provisional: true } : {}),
  };
  if (operation.type === "insert") return insert(layout, window, operation.column, operation.to);
  const existing = layout.columns.flatMap((column) => column.windows).find(({ target }) => sameTarget(target, operation.target));
  if (operation.type === "jump") {
    if (existing) return focus(layout, existing.id);
    return insert(layout, window, operation.column, operation.anchor ? { type: "centre", anchor: operation.anchor } : { type: "end" });
  }
  if (operation.type === "add") {
    if (existing || layout.columns.some(({ id }) => id === operation.column)) return false;
    layout.columns.push({ id: operation.column, width: 0.34, windows: [window] });
    layout.focus ??= window.id;
    return true;
  }
  const at = locate(layout, operation.anchor);
  if (!at) return false;
  const column = layout.columns[at.column]!;
  if (operation.side === "right") {
    if (layout.columns.some(({ id }) => id === operation.column)) return false;
    column.width = Math.max(column.width / 2, MIN_RATIO);
    layout.columns.splice(at.column + 1, 0, { id: operation.column, width: column.width, windows: [window] });
  } else {
    const anchor = column.windows[at.row]!;
    const share = Math.max(anchor.share / 2, MIN_RATIO);
    column.windows.splice(at.row, 1, { ...anchor, share }, { ...window, share });
  }
  return focus(layout, window.id);
}

/** Remove one window and repair the scroll anchor when an empty column disappears. */
function detach(layout: MutableArrangement, at: Position): ShellWindow {
  const column = layout.columns[at.column]!;
  const [window] = column.windows.splice(at.row, 1);
  if (!column.windows.length) {
    layout.columns.splice(at.column, 1);
    if (layout.scroll === column.id) layout.scroll = (layout.columns[at.column] ?? layout.columns.at(-1))?.id ?? null;
  }
  return window!;
}

/** Remove an explicit close's slot, preserving the nearest remaining focus. */
function close(layout: MutableArrangement, at: Position): ShellTarget {
  const stack = layout.columns[at.column]!.windows;
  const window = stack[at.row]!;
  if (layout.focus === window.id) {
    layout.focus = (stack[at.row + 1] ?? stack[at.row - 1]
      ?? layout.columns[at.column - 1]?.windows[0] ?? layout.columns[at.column + 1]?.windows[0])?.id ?? null;
  }
  if (layout.maximised === window.id) layout.maximised = null;
  return detach(layout, at).target;
}

/** Move a window using existing anchors, swapping whole slots at a centre drop. */
function move(layout: MutableArrangement, id: string, columnId: string, to: ShellDestination): boolean {
  const at = locate(layout, id);
  if (!at) return false;
  const column = layout.columns[at.column]!;
  const index = columnInsertion(layout.columns, to);
  if (index !== undefined) {
    if (column.windows.length === 1) {
      if (index === at.column || index === at.column + 1) return false;
      layout.columns.splice(at.column, 1);
      layout.columns.splice(index - Number(at.column < index), 0, column);
    } else {
      if (layout.columns.some(({ id }) => id === columnId)) return false;
      const window = detach(layout, at);
      layout.columns.splice(index, 0, { id: columnId, width: 0.4, windows: [{ ...window, share: 1 }] });
    }
  } else {
    if (to.type === "end" || to.anchor === id) return false;
    const toAt = locate(layout, to.anchor);
    if (!toAt) return false;
    const target = layout.columns[toAt.column]!.windows;
    const anchor = target[toAt.row]!;
    if (to.type === "centre") {
      const window = column.windows[at.row]!;
      column.windows[at.row] = { ...anchor, share: window.share };
      target[toAt.row] = { ...window, share: anchor.share };
    } else {
      let row = toAt.row + Number(to.type === "below");
      if (target === column.windows && at.row < row) row--;
      if (target === column.windows && at.row === row) return false;
      target.splice(row, 0, { ...detach(layout, at), share: anchor.share });
    }
  }
  layout.focus = id;
  layout.maximised = null;
  return true;
}

/** Ratios accepted by both browser and shared layout models. */
function fraction(value: number | undefined): value is number {
  return value !== undefined && Number.isFinite(value) && value >= MIN_RATIO && value <= 1e6;
}

/** Commit a divider only if its two sides are still adjacent. */
function resize(layout: MutableArrangement, divider: ShellDivider, first: number, second?: number): boolean {
  if (!fraction(first)) return false;
  const index = layout.columns.findIndex(({ id }) => id === divider.first);
  const column = layout.columns[index];
  if (divider.type === "column") {
    if (!column || second !== undefined || column.width === first) return false;
    column.width = first;
    return true;
  }
  if (!fraction(second)) return false;
  if (divider.type === "columns") {
    const next = layout.columns[index + 1];
    if (!column || next?.id !== divider.second || (column.width === first && next.width === second)) return false;
    column.width = first;
    next.width = second;
    return true;
  }
  const at = locate(layout, divider.first);
  if (!at) return false;
  const stack = layout.columns[at.column]!.windows;
  const left = stack[at.row]!;
  const right = stack[at.row + 1];
  if (right?.id !== divider.second || (left.share === first && right.share === second)) return false;
  stack[at.row] = { ...left, share: first };
  stack[at.row + 1] = { ...right, share: second };
  return true;
}

/** Apply one operation to a private copy and return unchanged for stale or redundant edits. */
function applyArrangement(source: ShellArrangement, operation: LayoutOperation, provisional: boolean): { layout: ShellArrangement; closed?: ShellTarget } | undefined {
  const layout: MutableArrangement = { ...source, columns: source.columns.map((column) => ({ ...column, windows: [...column.windows] })) };
  switch (operation.type) {
    case "jump": case "insert": case "add": case "split":
      return addWindow(layout, operation, provisional) ? { layout } : undefined;
    case "replace": {
      const at = locate(layout, operation.id);
      if (!at) return undefined;
      const stack = layout.columns[at.column]!.windows;
      const before = stack[at.row]!;
      if (!sameTarget(before.target, operation.from) || sameTarget(before.target, operation.target)) return undefined;
      stack[at.row] = { id: before.id, share: before.share, target: operation.target };
      return { layout };
    }
    case "move": return move(layout, operation.id, operation.column, operation.to) ? { layout } : undefined;
    case "focus": return locate(layout, operation.id) && focus(layout, operation.id) ? { layout } : undefined;
    case "close": {
      const at = locate(layout, operation.id);
      return at ? { layout, closed: close(layout, at) } : undefined;
    }
    case "maximise":
      if (layout.maximised === operation.id || !locate(layout, operation.id)) return undefined;
      layout.focus = layout.maximised = operation.id;
      return { layout };
    case "restore":
      if (!layout.maximised) return undefined;
      layout.maximised = null;
      return { layout };
    case "scroll":
      if (layout.scroll === operation.id || !layout.columns.some(({ id }) => id === operation.id)) return undefined;
      layout.scroll = operation.id;
      return { layout };
    case "resize": return resize(layout, operation.divider, operation.first, operation.second) ? { layout } : undefined;
  }
}

/** Own-property lookup for addresses that can come from the URL. */
function entry<T>(table: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(table, key) ? table[key] : undefined;
}

/** Apply an arrangement edit at its original place, regardless of which place is open. */
function arrange(view: ShellView, place: ShellPlace, operation: LayoutOperation, provisional: boolean): ShellSnapshot | undefined {
  const workspace = "workspace" in place ? entry(view.workspaces, place.workspace) : undefined;
  if ("workspace" in place && !workspace) return undefined;
  if ("section" in place && operation.type === "add") return undefined;
  const previous = "section" in place ? entry(view.sections, place.section) : workspace?.layout;
  const next = applyArrangement(previous ?? emptyArrangement, operation, provisional);
  if (!next) return undefined;
  const updated = "section" in place
    ? { ...view, sections: { ...view.sections, [place.section]: next.layout } }
    : { ...view, workspaces: { ...view.workspaces, [place.workspace]: { name: workspace!.name, layout: next.layout } } };
  return next.closed ? { view: updated, closed: next.closed } : { view: updated };
}

/** Reduce an edit without touching its inputs or dispatching session effects from replay. */
export function applyEdit(view: ShellView, edit: LayoutEdit, provisional = false): ShellSnapshot | undefined {
  switch (edit.type) {
    case "arrange": return arrange(view, edit.place, edit.operation, provisional);
    case "open": {
      const place = edit.place;
      if ("section" in place && "section" in view.current && view.current.section === place.section) return undefined;
      if ("workspace" in place && (!entry(view.workspaces, place.workspace)
        || ("workspace" in view.current && place.workspace === view.current.workspace))) return undefined;
      return { view: { ...view, current: place } };
    }
    case "create": {
      if (!edit.name.trim() || entry(view.workspaces, edit.id)) return undefined;
      return { view: { ...view, workspaces: { ...view.workspaces, [edit.id]: { name: edit.name, layout: emptyArrangement } } } };
    }
    case "rename": {
      const workspace = entry(view.workspaces, edit.id);
      if (!workspace || !edit.name.trim() || workspace.name === edit.name) return undefined;
      return { view: { ...view, workspaces: { ...view.workspaces, [edit.id]: { ...workspace, name: edit.name } } } };
    }
    case "remove": {
      if (!entry(view.workspaces, edit.id)) return undefined;
      const workspaces = { ...view.workspaces };
      delete workspaces[edit.id];
      const current = "workspace" in view.current && view.current.workspace === edit.id ? { section: "console" } : view.current;
      return { view: { ...view, workspaces, current } };
    }
  }
}
