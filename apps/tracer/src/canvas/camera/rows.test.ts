// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `follow` in a view of rows (camera/rows.on-demand.ts) waits for a column that is still scrolling to a window (#580, J1916).
 * The camera can come to rest before the group's scroll spring does; reading the row the group is passing then handed the
 * active window to that row and pulled the camera to its end, so the window the person opened went off screen.
 */
import { expect, test } from "bun:test";
import type { Ctx, ViewRec, WinRec } from "../context";
import { createRows } from "./rows.on-demand";

/** A drawn box: only the fields `follow` reads. */
const box = (top: number, left: number) => ({ top, left, bottom: top + 100, right: left + 100, width: 100, height: 100 });

/**
 * One Settings-like view with two rows of one window each. The stage is 200 px tall, so row 1 ("passing") is drawn in the
 * middle while the active window ("opened", row 2) is still below the screen, as when the group is half-way through its scroll.
 * `scrolling` says whether the group still carries its scroll spring's mark.
 */
function fixture(scrolling: boolean): { follow: () => void; activated: string[]; flown: number } {
  const content = {} as HTMLElement;
  const card = (id: string, top: number) => ({ id, root: { getBoundingClientRect: () => box(top, 0), offsetLeft: 0, offsetWidth: 100, offsetParent: content } });
  const passing = card("passing", 50), opened = card("opened", 400);
  const c = {
    view: { layout: "tiled", cols: [{ group: "g", wins: [{ id: "passing", row: 0 }, { id: "opened", row: 1 }] }] },
    content,
    el: { querySelector: (selector: string) => (scrolling && selector === "[data-wheel]" ? {} : null) },
    wins: new Map<string, unknown>(),
  } as unknown as ViewRec;
  const rec = (k: { id: string; root: unknown }) => ({ model: { id: k.id }, owner: c, card: { root: k.root } }) as unknown as WinRec;
  const recs = { passing: rec(passing), opened: rec(opened) };
  c.wins.set("passing", recs.passing); c.wins.set("opened", recs.opened);
  const activated: string[] = [];
  let flown = 0;
  const cx = {
    camera: { isMoving: false, cam: { cx: 50 } },
    state: { currentView: "settings", canvasLock: true, activeWin: recs.opened, snapIdx: 0, metrics: { narrow: false } },
    views: new Map([["settings", c]]),
    stage: { getBoundingClientRect: () => ({ top: 0, height: 200, left: 0, right: 200, bottom: 200 }) },
    view: { contentRect: () => ({ x: 0, y: 0, w: 100, h: 200 }) },
    win: { setActive: (r: WinRec) => activated.push(r.model.id) },
  } as unknown as Ctx;
  const rows = createRows(cx, () => ({ lefts: [0], owners: [0], view: 100, cy: 100, z: 1 }) as never, () => { flown++; });
  return { follow: rows.follow, activated, get flown() { return flown; } };
}

test("follow leaves the active window alone while its group is still scrolling to it", () => {
  const f = fixture(true);
  f.follow();
  expect(f.activated).toEqual([]);
  expect(f.flown).toBe(0);
});

test("follow hands the active window to the window in view once nothing scrolls (D323)", () => {
  const f = fixture(false);
  f.follow();
  expect(f.activated).toEqual(["passing"]);
});
