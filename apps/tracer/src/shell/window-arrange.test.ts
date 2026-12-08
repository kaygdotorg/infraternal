// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The arrange rows of a window's menu (#691, item 23 of the J691p audit): Move left and Move right of a lone window swap it with the
 * column beside it, and at the row's end the row that would do nothing is not offered. The mockup re-inserted such a window before the last
 * column (j1752 fbf3058dfb); the product's rows never had that bug, and this test keeps it so.
 */
import { expect, test } from "bun:test";
import { createShellLayout, type ShellTarget } from "./layout";
import { arrangeActions } from "./window-arrange";

/** A terminal window's address, without mounting anything. */
const terminal = (ref: string): ShellTarget => ({ section: "console", kind: "terminal", ref });

/** A layout with three lone windows side by side, and their ids from left to right. */
function three(): { layout: ReturnType<typeof createShellLayout>; ids: () => string[] } {
  const layout = createShellLayout();
  layout.open(terminal("a"));
  layout.open(terminal("b"), "beside");
  layout.open(terminal("c"), "beside");
  return { layout, ids: () => layout.active().columns.map((column) => column.windows[0]!.id) };
}

/** The rows run without a page: none of them reads the row element they are given. */
const noRow = undefined as unknown as HTMLElement;

/** The ids of the menu rows offered for one window. */
const rows = (layout: ReturnType<typeof createShellLayout>, id: string): string[] => arrangeActions(layout, id, () => undefined).map((row) => row.id);

test("a lone window at either end of the row offers no move past that end", () => {
  const { layout, ids } = three();
  expect(ids()).toHaveLength(3);
  const [first, , last] = ids();
  expect(rows(layout, first!)).not.toContain("left");
  expect(rows(layout, first!)).toContain("right");
  expect(rows(layout, last!)).not.toContain("right");
  expect(rows(layout, last!)).toContain("left");
});

test("Move right and Move left of a lone window swap it with its neighbour, and back", () => {
  const { layout, ids } = three();
  const before = ids();
  const middle = before[1]!;
  arrangeActions(layout, middle, () => undefined).find((row) => row.id === "right")!.run(noRow);
  expect(ids()).toEqual([before[0]!, before[2]!, middle]);
  arrangeActions(layout, middle, () => undefined).find((row) => row.id === "left")!.run(noRow);
  expect(ids()).toEqual(before);
});
