/** Projects the saved flat arrangement into strip coordinates and finds stable drag destinations. */
import type { ShellArrangement, ShellColumn, ShellDestination, ShellDivider, ShellWindow } from "./layout";

/** One logical rectangle, before the browser scroll and device-pixel rounding. */
export interface StripRect { readonly x: number; readonly y: number; readonly width: number; readonly height: number }

/**
 * The visible surface and minimum sizes the frame can accept. Windows always sit edge to edge, parted by hairlines (the
 * Lines edges, #803), so the strip has no gap between windows and no inset around them.
 */
export interface StripViewport {
  readonly width: number;
  readonly height: number;
  readonly minHeight: number;
  readonly compact: boolean;
  minWidth(window: ShellWindow): number;
}

/** An uncommitted divider value. Projection can show it without editing the saved view. */
export interface StripResize { readonly divider: ShellDivider; readonly first: number; readonly second?: number }

/** A window and its local rectangle inside the strip. */
export interface WindowBox { readonly window: ShellWindow; readonly rect: StripRect }

/** A placed stack and its nearest usable scroll offset. */
export interface ColumnBox {
  readonly id: string;
  readonly rect: StripRect;
  readonly windows: readonly WindowBox[];
  /** The scroll offset at which this column rests: always a column's left edge at the row's left edge (see `lastScreen`). */
  readonly snap: number;
  /**
   * How many pixels wider the column is drawn than its layout width, for display only: 0 except for the last column of a
   * row wider than the screen, which widens to fill the row's last screen (see `lastScreen`). Nothing saves it.
   */
  readonly widened: number;
}

/** The projected surface for one layout and viewport. Windows fill the whole surface, edge to edge. */
export interface StripFrame {
  readonly surface: StripRect;
  readonly columns: readonly ColumnBox[];
  readonly covering?: WindowBox;
  /** How far the row scrolls, in pixels: how much wider the drawn columns are than the screen. 0 when the row fits. */
  readonly overflow: number;
  readonly scroll: number;
}

/** The three kinds of drop handled by the arrangement or workspace commands. */
export type StripDrop =
  | { readonly type: "maximise" }
  | { readonly type: "workspace"; readonly id: string }
  | { readonly type: "layout"; readonly destination: ShellDestination };

/** A drag destination, its visible preview rectangle and the first column that steps aside for a new one. */
export interface StripPreview { readonly drop: StripDrop; readonly rect: StripRect; readonly part?: number }

/** Limit external logical sizes before multiplying. */
function pixels(value: number): number {
  return Number.isFinite(value) ? Math.max(0, Math.min(value, 1e6)) : 0;
}

/** Allocate sizes above the floors in the space available. */
function fit(wanted: readonly number[], floors: readonly number[], space: number, stretch: boolean, shrink: boolean): number[] {
  const total = wanted.reduce((sum, width) => sum + width, 0);
  if (stretch && total > 0 && total < space) return wanted.map((width) => width * (space / total));
  if (!shrink || total <= space) return [...wanted];
  const minimum = floors.reduce((sum, width) => sum + width, 0);
  if (minimum >= space) return [...floors];
  return wanted.map((width, i) => width - (total - space) * ((width - floors[i]!) / (total - minimum)));
}

/**
 * The row's last screen, for a row wider than the screen: the first column on it (the leftmost column from whose left edge
 * the last column shows whole) and how many pixels the last column widens by so the columns from there fill the screen.
 *
 * Why (#830, owner 2026-12-12, "Widen to fill"): a row rests with a column's left edge at its own left edge. Resting at the
 * row's plain end fell part-way through a column, which left the first visible window cut at the sidebar's edge with its
 * title hidden (vaults, a vault and a new login at 1440 px rested 118 px into the vaults list). Resting on a column edge
 * instead left a band of bare backdrop after the last window (235 px there). So the last window widens to fill that room.
 *
 * The widening is display only: layout widths are never changed by it and nothing saves it. It goes to the last window
 * alone, never shared out, so every other column is drawn at exactly its layout width. That keeps a drag on any other edge
 * one to one: the pointer's place is the column's drawn width and its saved width, before and after release, and the last
 * window takes up the difference (window-strip.on-demand.ts). A widened last window's own right edge is the screen's edge at
 * rest and has no handle of its own (see `hasTrailingHandle`).
 *
 * Rejected: stretching every column on the last screen in proportion (a drag on a stretched column drifted up to 148 px
 * from the pointer, since the stretch depended on the width being dragged; review of jsec-strip), shrinking earlier columns
 * (the person chose those widths), and leaving the room empty (the owner chose against it).
 */
function lastScreen(widths: readonly number[], space: number): { start: number; widen: number } {
  let start = widths.length - 1, last = widths[start] ?? 0;
  while (start > 0 && last + widths[start - 1]! <= space + 0.5) last += widths[--start]!;
  // A last column wider than the screen on its own has nothing to fill.
  return { start, widen: Math.max(0, space - last) };
}

/** Read a width or share using the matching live divider when its sides remain adjacent. */
function projectedSize(column: ShellColumn, next: ShellColumn | undefined, previous: ShellColumn | undefined, index: number, resize: StripResize | undefined): number {
  if (!resize) return column.width;
  const { divider, first, second } = resize;
  if (divider.type === "column" && column.id === divider.first) return first;
  if (divider.type === "columns") {
    if (column.id === divider.first && next?.id === divider.second) return first;
    if (index > 0 && previous?.id === divider.first && column.id === divider.second) return second ?? column.width;
  }
  return column.width;
}

/** Project a vertical stack, with overflow handled by its local scroll area. */
function stackBoxes(column: ShellColumn, area: StripRect, minHeight: number, resize: StripResize | undefined): WindowBox[] {
  const available = area.height;
  const divider = resize?.divider;
  const upper = divider?.type === "stack" ? column.windows.findIndex(({ id }) => id === divider.first) : -1;
  const paired = upper >= 0 && divider?.type === "stack" && column.windows[upper + 1]?.id === divider.second;
  const shares = column.windows.map((item, row) => {
    if (paired && row === upper) return resize!.first;
    if (paired && row === upper + 1) return resize!.second ?? item.share;
    return item.share;
  });
  const total = shares.reduce((sum, share) => sum + share, 0);
  const floors = shares.map(() => minHeight);
  const heights = fit(shares.map((share) => Math.max(minHeight, available * (share / total))), floors, available, false, true);
  let y = 0;
  return column.windows.map((window, index) => {
    const height = heights[index]!;
    const rect = { ...area, y: area.y + y, height };
    y += height;
    return { window, rect };
  });
}

/** Place each window once. A compact or maximised view has exactly one visible placement. */
export function projectStrip(layout: ShellArrangement, viewport: StripViewport, resize?: StripResize): StripFrame {
  const surface = { x: 0, y: 0, width: pixels(viewport.width), height: pixels(viewport.height) };
  const focused = viewport.compact ? layout.focus : layout.maximised;
  if (focused !== null) {
    for (const column of layout.columns) {
      const window = column.windows.find(({ id }) => id === focused);
      if (window) return { surface, covering: { window, rect: surface }, columns: [], overflow: 0, scroll: 0 };
    }
  }
  const available = surface.width;
  const floors = layout.columns.map(({ windows }) => windows.reduce((largest, window) => Math.max(largest, Math.min(surface.width, pixels(viewport.minWidth(window)))), 0));
  const weights = layout.columns.map((column, index) => projectedSize(column, layout.columns[index + 1], layout.columns[index - 1], index, resize));
  const fill = weights.reduce((sum, width) => sum + width, 0) <= 1.001
    && floors.reduce((sum, width) => sum + width, 0) <= available;
  const widths = fit(weights.map((weight, index) => Math.max(floors[index]!, available * weight)), floors, available, true, fill);
  const beyond = widths.reduce((sum, width) => sum + width, 0) - surface.width;
  // A row that fits does not scroll. In one wider than the screen the last window widens so its last screen is full, and
  // the row's end is then exactly that screen's first column edge: every rest is a column's edge.
  const last = beyond > 0.5 ? lastScreen(widths, surface.width) : undefined;
  const widen = (index: number): number => last && index === widths.length - 1 ? last.widen : 0;
  let x = surface.x;
  const placed = layout.columns.map((column, index) => {
    const rect = { ...surface, x, width: widths[index]! + widen(index) };
    x += rect.width;
    return { column, rect, index };
  });
  const overflow = last ? Math.max(0, x - surface.x - surface.width) : 0;
  const columns = placed.map(({ column, rect, index }): ColumnBox => ({
    id: column.id, rect, windows: stackBoxes(column, rect, pixels(viewport.minHeight), resize),
    snap: Math.max(0, Math.min(overflow, rect.x)), widened: widen(index),
  }));
  return { surface, columns, overflow, scroll: columns.find(({ id }) => id === layout.scroll)?.snap ?? 0 };
}

/**
 * Whether the last column's own right edge gets a handle: only in a row wider than the screen, and only when the last
 * column is at least a screen wide, so it sits alone on its last screen with nothing to widen. Dragging that edge then
 * changes the drawn width one to one, from a full screen upward.
 *
 * Every other last column has no handle of its own. A widened one would stop dead (no narrower width avoids bare backdrop).
 * One that shares its last screen exactly, with nothing widened (three half-screen columns), would jump: any wider and it
 * no longer fits beside its neighbour, so it sits alone and widens to the whole screen (a 16 px key step drew it 588 px
 * wider at 1440 px, review of jsec-strip round 3, #830). Its left edge is the previous column's handle, which tracks.
 */
export function hasTrailingHandle(frame: StripFrame): boolean {
  const last = frame.columns.at(-1);
  return frame.overflow >= 1 && last !== undefined && last.widened < 0.5 && last.rect.width >= frame.surface.width - 0.5;
}

/** Find the nearest column stop, preferring the first stop on an exact tie. */
export function nearestColumn(frame: StripFrame, offset: number): ColumnBox | undefined {
  return frame.columns.reduce<ColumnBox | undefined>((nearest, column) =>
    !nearest || Math.abs(column.snap - offset) < Math.abs(nearest.snap - offset) ? column : nearest, undefined);
}

/** Check a half-open rectangle so the next adjacent box owns its shared edge. */
function hit(rect: StripRect, x: number, y: number): boolean {
  return x >= rect.x && x < rect.x + rect.width && y >= rect.y && y < rect.y + rect.height;
}

/** Highlight where a whole column would land and refuse an unchanged single-window move. */
function columnPreview(frame: StripFrame, index: number, scroll: number, width: number, moving?: string): StripPreview | undefined {
  const before = frame.columns[index];
  const after = frame.columns[index - 1];
  if ([before, after].some((item) => item?.windows.length === 1 && item.windows[0]?.window.id === moving)) return undefined;
  const { surface } = frame;
  const next = before?.rect.x ?? (after ? after.rect.x + after.rect.width : surface.x);
  return {
    drop: { type: "layout", destination: before ? { type: "before", anchor: before.id } : { type: "end" } },
    part: index,
    rect: { ...surface, width, x: Math.max(surface.x, Math.min(next - scroll, surface.x + surface.width - width)) },
  };
}

/**
 * Query the committed frame without changing any saved sizes or window identities. With `edge`, in pixels, only that much
 * of a column's sides takes a drop: a floating card docks there and is only moved anywhere else.
 */
export function previewStrip(frame: StripFrame, x: number, y: number, scroll: number, scrollTop: (id: string) => number, moving?: string, width = frame.surface.width / 4, edge?: number): StripPreview | undefined {
  if (!hit(frame.surface, x, y)) return undefined;
  if (moving && y < 24) return { drop: { type: "maximise" }, rect: frame.surface };
  if (frame.covering) return undefined;
  const trackX = x + scroll;
  for (const [index, column] of frame.columns.entries()) {
    const rect = column.rect;
    if (trackX < rect.x) return columnPreview(frame, index, scroll, width, moving);
    if (trackX >= rect.x + rect.width) continue;
    const across = (trackX - rect.x) / rect.width;
    const zone = Math.min(0.22, (edge ?? Infinity) / rect.width);
    if (edge !== undefined && across >= zone && across <= 1 - zone) return undefined;
    if (across < zone || across > 1 - zone) return columnPreview(frame, index + Number(across > 0.5), scroll, width, moving);
    const top = scrollTop(column.id);
    const window = column.windows.find((item) => hit(item.rect, trackX, y + top));
    if (!window || window.window.id === moving) return undefined;
    const box = { ...window.rect, x: window.rect.x - scroll, y: window.rect.y - top };
    const down = (y - box.y) / box.height;
    const type = down < 0.3 ? "above" : down > 0.7 ? "below" : "centre";
    return {
      drop: { type: "layout", destination: { type, anchor: window.window.id } },
      rect: type === "centre" ? box : { ...box, y: box.y + (type === "below" ? box.height / 2 : 0), height: box.height / 2 },
    };
  }
  // Past the last column a floating card is only put down.
  return edge !== undefined ? undefined : columnPreview(frame, frame.columns.length, scroll, width, moving);
}
