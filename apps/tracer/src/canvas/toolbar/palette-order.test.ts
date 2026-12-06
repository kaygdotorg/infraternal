/**
 * Canvas actions apply in the order the person sent them (#775). A Settings action waits for its target to be located (an
 * on-demand chunk) before it moves the camera, so a newer action sent meanwhile used to finish first and then be overridden by
 * the older one. These tests send actions through the real `tracer:canvas-action` handler with the real navigation (`createNav`:
 * its `begin`, `hold`, `flyView` and `focusWindow`), and hold each wait open until the newer action has applied, so the order is
 * fixed by the test and not by timing luck. The same handler serves desktop and phone; the phone only made the lookup slow
 * enough to lose the race in practice.
 */
import { afterAll, expect, test } from "bun:test";
import type { Ctx, ViewRec, WinRec } from "../context";

/** The globals this file replaces, put back after the last test. */
const realWindow = globalThis.window;
/** The real `matchMedia`, if the runner has one. */
const realMatchMedia = globalThis.matchMedia;
/** Stands in for `window`: the palette listens on it and the tests dispatch on it. */
const events = new EventTarget();
globalThis.window = Object.assign(events, { setTimeout: globalThis.setTimeout.bind(globalThis), clearTimeout: globalThis.clearTimeout.bind(globalThis) }) as unknown as Window & typeof globalThis;
globalThis.matchMedia = (() => ({ matches: false, addEventListener: () => {} })) as unknown as typeof matchMedia;
const { installPalette } = await import("./palette");
const { createNav } = await import("../camera/lock");
// The action chunk loads before the first event, so each test controls only its own waits.
await import("./palette-actions.on-demand");
afterAll(() => {
  if (realWindow) globalThis.window = realWindow; else Reflect.deleteProperty(globalThis, "window");
  if (realMatchMedia) globalThis.matchMedia = realMatchMedia; else Reflect.deleteProperty(globalThis, "matchMedia");
});

/**
 * A test canvas: `log` records, in order, each window made active (`active:<id>`), each camera flight with the view it is for
 * (`fly:<view>`) and each app window made (`made:<value>`). `finishLookups` ends every open Settings lookup, newest first (the
 * older one finishing last, as in the failing phone run of #775); `finishAppWindows` ends the app-window loads.
 */
interface Rig { cx: Ctx; log: string[]; finishLookups(): void; finishAppWindows(): void; dispose(): void }

/** Builds a canvas of three plain views (Settings with two windows, Console, Mesh) around the real navigation. */
function rig(): Rig {
  const log: string[] = [];
  const abort = new AbortController();
  const view = (id: string): ViewRec => ({ view: { id, layout: "free", cols: [] }, wins: new Map<string, WinRec>() }) as unknown as ViewRec;
  const views = new Map(["settings", "console", "mesh"].map((id) => [id, view(id)]));
  const settings = views.get("settings")!;
  for (const id of ["s-machines-new-machines", "s-machines-updates"]) settings.wins.set(id, { model: { id, kind: "settings" }, owner: settings } as unknown as WinRec);
  let lookups: Array<() => void> = [], appLoads: Array<() => void> = [];
  const outline = {
    rows: () => [{ id: "machines" }],
    // The lookup stays open until the test ends it, the way the on-demand `locate` chunk does on a slow phone.
    locate: (target: string) => new Promise((resolve) => {
      lookups.push(() => resolve({ windowId: target === "machines" ? "s-machines-new-machines" : "s-machines-updates" }));
    }),
    reveal: () => {},
  };
  const state = { canvasLock: true, currentView: "console", snapIdx: 0, activeWin: undefined as WinRec | undefined, metrics: { narrow: false, minW: 0, maxW: 0, colW: 400 } };
  const inert = { toggleAttribute: () => {}, addEventListener: () => {} };
  const cx = {
    signal: abort.signal, state, views, world: inert, viewport: inert,
    camera: { cam: { cx: 0, cy: 0, z: 1 }, vw: 1000, vh: 800, flyTo: () => { log.push(`fly:${state.currentView}`); } },
    pill: { paint: () => {} },
    core: { addPaletteProvider: () => () => {}, refreshPalette: () => {}, toast: { show: () => {} } },
    adapters: { sessions: { onChange: () => () => {} }, settings: { outline } },
    win: { setActive: (rec: WinRec | undefined) => { state.activeWin = rec; if (rec) log.push(`active:${rec.model.id}`); } },
    inputLock: { toggle: () => {} },
    // An app window opens in Console and the camera goes to it, the way the app-window runtime does.
    appWindows: {
      load: () => new Promise((resolve) => {
        appLoads.push(() => resolve({
          openFromPalette: (value: string) => {
            const console = views.get("console")!;
            const rec = { model: { id: `a-${value}`, kind: "app" }, owner: console } as unknown as WinRec;
            console.wins.set(rec.model.id, rec);
            log.push(`made:${value}`);
            cx.win.setActive(rec);
            cx.nav.focusWindow(rec);
          },
        }));
      }),
    },
  } as unknown as Ctx;
  cx.nav = createNav(cx);
  const dispose = installPalette(cx);
  return {
    cx, log,
    finishLookups: () => { const run = lookups.reverse(); lookups = []; for (const r of run) r(); },
    finishAppWindows: () => { const run = appLoads; appLoads = []; for (const r of run) r(); },
    dispose: () => { dispose(); abort.abort(); },
  };
}

/** Sends one canvas action the way the palette and the preview do. */
const send = (action: string): void => { window.dispatchEvent(new CustomEvent("tracer:canvas-action", { detail: { action, source: "keyboard" } })); };
/** Lets every queued chunk load and continuation run. */
const drain = async (): Promise<void> => { for (let i = 0; i < 20; i++) await Promise.resolve(); await new Promise((r) => setTimeout(r, 0)); };

test("the real navigation: a check is true until a newer navigation begins, and held moves do not fly", () => {
  const r = rig();
  try {
    const first = r.cx.nav.begin();
    expect(first()).toBe(true);
    const second = r.cx.nav.begin();
    expect(first()).toBe(false);
    expect(second()).toBe(true);
    r.cx.nav.hold(() => { r.cx.nav.flyView("mesh"); r.cx.nav.showOverview(); });
    expect(r.log).toEqual([]);
    expect(r.cx.state.currentView).toBe("console");
    r.cx.nav.flyView("mesh");
    expect(r.log).toEqual(["fly:mesh"]);
  } finally { r.dispose(); }
});

test("a newer Settings action wins over an older one whose lookup finishes later", async () => {
  const r = rig();
  try {
    send("canvas:settings:machines");
    await drain();
    send("canvas:settings:machines.updates");
    await drain();
    r.finishLookups();
    await drain();
    expect(r.log).toEqual(["active:s-machines-updates", "fly:settings"]);
  } finally { r.dispose(); }
});

test("a view action sent after a Settings action is not overridden when the lookup finishes", async () => {
  const r = rig();
  try {
    send("canvas:settings:machines");
    send("canvas:view:mesh");
    await drain();
    expect(r.log).toEqual(["fly:mesh"]);
    r.finishLookups();
    await drain();
    expect(r.log).toEqual(["fly:mesh"]);
    expect(r.cx.state.currentView).toBe("mesh");
  } finally { r.dispose(); }
});

test("an action that moves nothing does not cancel a pending Settings action", async () => {
  const r = rig();
  try {
    send("canvas:settings:machines.updates");
    send("canvas:inputlock");
    await drain();
    r.finishLookups();
    await drain();
    expect(r.log).toEqual(["active:s-machines-updates", "fly:settings"]);
  } finally { r.dispose(); }
});

test("create, then navigate: the window is made, but the camera and the active window stay with the newer navigation", async () => {
  const r = rig();
  try {
    send("canvas:appwin:mac/terminal");
    send("canvas:view:mesh");
    await drain();
    expect(r.log).toEqual(["fly:mesh"]);
    r.finishAppWindows();
    await drain();
    expect(r.log).toEqual(["fly:mesh", "made:mac/terminal", "active:a-mac/terminal"]);
    expect(r.cx.views.get("console")!.wins.has("a-mac/terminal")).toBe(true);
    expect(r.cx.state.currentView).toBe("mesh");
    expect(r.cx.state.activeWin).toBeUndefined();
  } finally { r.dispose(); }
});

test("create on its own still flies to the new window", async () => {
  const r = rig();
  try {
    send("canvas:appwin:mac/terminal");
    await drain();
    r.finishAppWindows();
    await drain();
    expect(r.log).toEqual(["made:mac/terminal", "active:a-mac/terminal", "fly:console"]);
  } finally { r.dispose(); }
});
