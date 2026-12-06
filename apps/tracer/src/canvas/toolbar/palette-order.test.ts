/**
 * Canvas actions apply in the order the person sent them (#775). A Settings action waits for its target to be located (an
 * on-demand chunk) before it moves the camera, so a newer action sent meanwhile used to finish first and then be overridden by
 * the older one. These tests send two actions through the real `tracer:canvas-action` handler and hold the Settings lookup
 * open until the newer action has applied, so the order is fixed by the test and not by timing luck. The same handler serves
 * desktop and phone; the phone only made the lookup slow enough to lose the race in practice.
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
globalThis.matchMedia = (() => ({ matches: false })) as unknown as typeof matchMedia;
const { installPalette } = await import("./palette");
// The action chunk loads before the first event, so each test controls only the Settings lookup.
await import("./palette-actions.on-demand");
afterAll(() => {
  if (realWindow) globalThis.window = realWindow; else Reflect.deleteProperty(globalThis, "window");
  if (realMatchMedia) globalThis.matchMedia = realMatchMedia; else Reflect.deleteProperty(globalThis, "matchMedia");
});

/** A test canvas: the camera moves it saw, a way to finish every open Settings lookup (newest first), and its teardown. */
interface Rig { moves: string[]; resolveLocate(): void; dispose(): void }

/** A canvas with a Settings view of two windows and a Console view; `moves` records every camera move in order. */
function rig(): Rig {
  const moves: string[] = [];
  const abort = new AbortController();
  const settings = { view: { id: "settings" }, wins: new Map<string, WinRec>() } as unknown as ViewRec;
  for (const id of ["s-machines-new-machines", "s-machines-updates"]) settings.wins.set(id, { model: { id, kind: "settings" }, owner: settings } as unknown as WinRec);
  let pending: Array<() => void> = [];
  const outline = {
    rows: () => [{ id: "machines" }],
    // The lookup stays open until the test releases it, the way the on-demand `locate` chunk does on a slow phone.
    locate: (target: string) => new Promise((resolve) => {
      pending.push(() => resolve({ windowId: target === "machines" ? "s-machines-new-machines" : "s-machines-updates" }));
    }),
    reveal: () => {},
  };
  let seq = 0;
  const cx = {
    signal: abort.signal, state: {}, views: new Map([["settings", settings]]),
    core: { addPaletteProvider: () => () => {}, refreshPalette: () => {}, toast: { show: () => {} } },
    adapters: { sessions: { onChange: () => () => {} }, settings: { outline } },
    win: { setActive: () => {} }, inputLock: { toggle: () => {} },
    nav: {
      begin: () => { const mine = ++seq; return () => mine === seq; },
      focusWindow: (rec: WinRec) => moves.push(rec.model.id),
      flyView: (id: string) => moves.push(`view:${id}`),
      showOverview: () => moves.push("overview"),
    },
  } as unknown as Ctx;
  const dispose = installPalette(cx);
  return {
    moves,
    // Newest first: the older lookup finishes last, as in the failing phone run of #775.
    resolveLocate: () => { const run = pending.reverse(); pending = []; for (const r of run) r(); },
    dispose: () => { dispose(); abort.abort(); },
  };
}

/** Sends one canvas action the way the palette and the preview do. */
const send = (action: string): void => { window.dispatchEvent(new CustomEvent("tracer:canvas-action", { detail: { action, source: "keyboard" } })); };
/** Lets every queued chunk load and continuation run. */
const drain = async (): Promise<void> => { for (let i = 0; i < 20; i++) await Promise.resolve(); await new Promise((r) => setTimeout(r, 0)); };

test("a newer Settings action wins over an older one whose lookup finishes later", async () => {
  const r = rig();
  try {
    send("canvas:settings:machines");
    await drain();
    send("canvas:settings:machines.updates");
    await drain();
    r.resolveLocate();
    await drain();
    expect(r.moves.at(-1)).toBe("s-machines-updates");
    expect(r.moves).not.toContain("s-machines-new-machines");
  } finally { r.dispose(); }
});

test("a view action sent after a Settings action is not overridden when the lookup finishes", async () => {
  const r = rig();
  try {
    send("canvas:settings:machines");
    send("canvas:view:console");
    await drain();
    expect(r.moves).toEqual(["view:console"]);
    r.resolveLocate();
    await drain();
    expect(r.moves).toEqual(["view:console"]);
  } finally { r.dispose(); }
});

test("an action that moves nothing does not cancel a pending Settings action", async () => {
  const r = rig();
  try {
    send("canvas:settings:machines.updates");
    send("canvas:inputlock");
    await drain();
    r.resolveLocate();
    await drain();
    expect(r.moves).toEqual(["s-machines-updates"]);
  } finally { r.dispose(); }
});
