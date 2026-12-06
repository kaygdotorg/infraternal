// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The rows of a window's menu that arrange it: wider, narrower, and a step in each direction. They do with a press what
 * a divider and a drag do with a pointer, so nobody needs to drag.
 */
import { ICONS } from "../../../../packages/ui/src/icons";
import type { RowAction } from "../../../../packages/ui/src/row-menu";
import { locate } from "./layout-model";
import type { Direction } from "./shell-keys";
import type { LayoutOperation, ShellArrangement, ShellDestination, ShellLayout } from "./layout";

/** How much of the row one press of "wider" or "narrower" adds or takes. */
const STEP = 1 / 12;
/** The narrowest and widest column a press can make, as a part of the row. */
const NARROWEST = 1 / 6, WIDEST = 1;

/** The rows for one window, in menu order. A row that would change nothing is left out. */
export function arrangeActions(layout: ShellLayout, id: string, moved: (id: string) => void): RowAction[] {
  const arrangement = layout.active();
  const at = locate(arrangement, id);
  if (!at) return [];
  const column = arrangement.columns[at.column]!;
  const apply = (operation: LayoutOperation): void => {
    if (layout.commit({ type: "arrange", place: layout.current().current, operation }).changed) moved(id);
  };
  const widen = (by: number): void => apply({
    type: "resize", divider: { type: "column", first: column.id }, first: Math.min(WIDEST, Math.max(NARROWEST, column.width + by)),
  });
  const move = (to: ShellDestination): void => apply({ type: "move", id, column: crypto.randomUUID(), to });
  const lone = column.windows.length === 1;
  const left = lone ? arrangement.columns[at.column - 1] : column;
  const right = lone ? arrangement.columns[at.column + 1] : column;
  const above = column.windows[at.row - 1];
  const below = column.windows[at.row + 1];
  return [
    ...(arrangement.columns.length > 1 ? [
      { id: "wider", label: "Make wider", icon: ICONS.wider, run: () => widen(STEP) },
      { id: "narrower", label: "Make narrower", icon: ICONS.narrower, run: () => widen(-STEP) },
    ] : []),
    ...(left ? [{ id: "left", label: "Move left", icon: ICONS.previous, run: () => move({ type: "before", anchor: left.id }) }] : []),
    ...(right ? [{ id: "right", label: "Move right", icon: ICONS.next, run: () => move({ type: "after", anchor: right.id }) }] : []),
    ...(above ? [{ id: "up", label: "Move up", icon: ICONS.up, run: () => move({ type: "above", anchor: above.id }) }] : []),
    ...(below ? [{ id: "down", label: "Move down", icon: ICONS.down, run: () => move({ type: "below", anchor: below.id }) }] : []),
  ];
}

/** The window in a direction: the one above or below in its stack, or the one at the same height in the next column. */
export function neighbour(arrangement: ShellArrangement, id: string, direction: Direction): string | undefined {
  const at = locate(arrangement, id);
  if (!at) return undefined;
  if (direction === "up" || direction === "down") return arrangement.columns[at.column]!.windows[at.row + (direction === "up" ? -1 : 1)]?.id;
  const next = arrangement.columns[at.column + (direction === "left" ? -1 : 1)]?.windows;
  return next?.[Math.min(at.row, next.length - 1)]?.id;
}
