/** Keeps delayed palette selections attached to the window selected before the action chunk loads (#194). */
import { expect, test } from "bun:test";
import type { Ctx, WinRec } from "../context";
const previousMatchMedia = globalThis.matchMedia;
globalThis.matchMedia = (() => ({ matches: false })) as unknown as typeof matchMedia;
const { dispatchCanvasAction, openSettings } = await import("./palette-actions.on-demand");
if (previousMatchMedia) globalThis.matchMedia = previousMatchMedia;
else Reflect.deleteProperty(globalThis, "matchMedia");

test.each(["split:right", "new:below", "close"])("a deferred %s selection retains its original window", (action) => {
  const selected = { model: { id: "selected", kind: "terminal" }, owner: { wins: new Map() } } as unknown as WinRec;
  selected.owner.wins.set(selected.model.id, selected);
  const current = { model: { id: "current", kind: "terminal" } } as WinRec;
  const targets: WinRec[] = [];
  const cx = { state: { activeWin: current }, core: {}, views: new Map(), win: {
    split: (rec: WinRec) => targets.push(rec), newWindow: (rec: WinRec) => targets.push(rec), closeKey: (rec: WinRec) => targets.push(rec),
  } } as unknown as Ctx;
  // Passing the captured target reproduces a focus change during the pending chunk load.
  Reflect.apply(dispatchCanvasAction, undefined, [cx, { action: `canvas:${action}` }, selected]);
  expect(targets).toEqual([selected]);
  targets.length = 0;
  selected.owner.wins.delete(selected.model.id);
  dispatchCanvasAction(cx, { action: `canvas:${action}` }, selected);
  expect(targets).toEqual([]);
});

test("a rename row flies to the Mesh and asks its card for the name field, with the host's own name", () => {
  const flown: string[] = [], asked: string[] = [];
  const cx = { state: {}, core: {}, views: new Map(), nav: { flyView: (id: string) => flown.push(id) }, mesh: { graph: () => ({ beginRename: (id: string) => asked.push(id) }) } } as unknown as Ctx;
  dispatchCanvasAction(cx, { action: `canvas:rename:${encodeURIComponent("build:01 é")}` }, undefined);
  expect(flown).toEqual(["mesh"]);
  expect(asked).toEqual(["build:01 é"]);
});

/**
 * #580 (J1916): the Settings view can be rebuilt while a Settings row waits for its lookup chunk (a window appears once the
 * server answers, `settings-rows/rebuild.ts`). The row must open the rebuilt window. Opening the removed one left the camera
 * where it was and the real window parked off screen, so the press showed nothing.
 */
test("a Settings row opens the rebuilt window when the view is rebuilt during its lookup", async () => {
  const removed = { model: { id: "s-you-apps" }, label: "removed" } as unknown as WinRec;
  const rebuilt = { model: { id: "s-you-apps" }, label: "rebuilt" } as unknown as WinRec;
  const views = new Map([["settings", { wins: new Map([["s-you-apps", removed]]) }]]);
  let release!: () => void;
  const loaded = new Promise<void>((resolve) => { release = resolve; });
  const active: WinRec[] = [], flown: WinRec[] = [];
  const cx = {
    views,
    adapters: { settings: { outline: { rows: () => [], locate: async () => { await loaded; return { windowId: "s-you-apps" }; } } } },
    win: { setActive: (rec: WinRec) => active.push(rec) },
    nav: { focusWindow: (rec: WinRec) => flown.push(rec) },
  } as unknown as Ctx;
  const opening = openSettings(cx, "you.apps", "pointer");
  // The rebuild lands while the lookup is still loading, as `cx.view.replace("settings")` does: a new record under the same id.
  views.set("settings", { wins: new Map([["s-you-apps", rebuilt]]) });
  release();
  await opening;
  expect(active.length).toBe(1);
  expect(active[0]).toBe(rebuilt);
  expect(flown.length).toBe(1);
  expect(flown[0]).toBe(rebuilt);
});
