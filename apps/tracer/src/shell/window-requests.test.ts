/** Guards D493 on the device side: a window request places the window and never moves the keys. */
import { afterAll, beforeAll, expect, test } from "bun:test";
import type { MuxConnection } from "../connection";
import { createShellLayout, windowOrder } from "./layout";
import { terminalTarget } from "./sections/console-targets";
import { offscreenSide, startWindowRequests } from "./window-requests.on-demand";

/** The server's own host, as terminal targets name it. */
const HOST = "embedded";
/** The session the command runs in. */
const FIRST = "11111111-1111-4111-8111-111111111111";
/** The session the command puts on screen. */
const SIDE = "22222222-2222-4222-8222-222222222222";

/** A stage that accepts listeners. */
const quiet = { addEventListener() {}, removeEventListener() {} };

/**
 * A tiny element double with just what the edge badge touches: a parent chain for `closest`, children in order (the
 * chevron is a child named "svg" so the order of name and chevron can be read), listeners that honour an abort signal,
 * and focus. Layout comes from the observer stub below, not from these elements.
 */
class FakeElement {
  children: FakeElement[] = [];
  parent: FakeElement | undefined;
  dataset: Record<string, string> = {};
  attributes = new Map<string, string>();
  listeners = new Map<string, Set<(event: unknown) => void>>();
  type = "";
  className = "";
  tabIndex = 0;
  disabled = false;
  textContent = "";
  /** False once the element is taken out of the page (a closed window, a removed badge). */
  connected = true;
  /** The options of the last `focus` call, to check that the row was not scrolled. */
  focusedWith: unknown;
  #html = "";
  /** Builds an element that answers `closest` for each of `selectors`. */
  constructor(readonly tag = "div", readonly selectors: readonly string[] = []) {}
  /** The parent, under the name the module reads. */
  get parentElement(): FakeElement | null { return this.parent ?? null; }
  /** Whether the element is still on the page. */
  get isConnected(): boolean { return this.connected; }
  /** The markup last set. */
  get innerHTML(): string { return this.#html; }
  /** Setting markup replaces the children with one "svg" child holding it, as the chevron is. */
  set innerHTML(value: string) { this.#html = value; this.children = []; this.append(new FakeElement("svg")); }
  /** Itself or the nearest parent made with `selector`. */
  closest(selector: string): FakeElement | null {
    for (let at: FakeElement | undefined = this; at; at = at.parent) if (at.selectors.includes(selector)) return at;
    return null;
  }
  /** Adds children at the end. */
  append(...children: FakeElement[]): void { for (const child of children) { child.remove(); child.parent = this; this.children.push(child); } }
  /** Adds children at the start. */
  prepend(...children: FakeElement[]): void { for (const child of children.reverse()) { child.remove(); child.parent = this; this.children.unshift(child); } }
  /** Takes the element out of its parent and the page. */
  remove(): void {
    if (this.parent) this.parent.children = this.parent.children.filter((child) => child !== this);
    this.parent = undefined;
    if (this.tag === "button") this.connected = false;
  }
  /** Stores an attribute for the test to read back. */
  setAttribute(name: string, value: string): void { this.attributes.set(name, value); }
  /** Registers a listener; an aborted signal takes it away, as in a browser. */
  addEventListener(name: string, listener: (event: unknown) => void, options?: { signal?: AbortSignal }): void {
    const set = this.listeners.get(name) ?? new Set();
    set.add(listener);
    this.listeners.set(name, set);
    options?.signal?.addEventListener("abort", () => set.delete(listener));
  }
  /** Calls every listener for `name` with `event`. */
  fire(name: string, event: Record<string, unknown> = {}): void {
    for (const listener of [...this.listeners.get(name) ?? []]) listener({ preventDefault() {}, ...event });
  }
  /** Makes this the document's focused element and keeps the options. */
  focus(options?: unknown): void { fake.document.activeElement = this; this.focusedWith = options; }
}

/** An IntersectionObserver double: a test reports where the observed box is, against a 1000 px wide row. */
class FakeObserver {
  static all: FakeObserver[] = [];
  target: FakeElement | undefined;
  disconnected = false;
  /** Records the callback and options, and the observer itself for the test to find. */
  constructor(readonly report: (entries: unknown[]) => void, readonly options: { root: FakeElement; threshold: number[] }) { FakeObserver.all.push(this); }
  /** Remembers the one box being watched. */
  observe(target: FakeElement): void { this.target = target; }
  /** Marks the observer stopped. */
  disconnect(): void { this.disconnected = true; }
  /** Says the observed 400 px box now starts at `left` in a row from 0 to 1000. */
  at(left: number): void { this.report([{ boundingClientRect: { left, width: 400 }, rootBounds: { left: 0, width: 1000 } }]); }
}

/** The globals the module reads, with frames and timers that run only when a test says so. */
const fake = {
  frames: [] as Array<() => void>,
  timers: new Map<number, () => void>(),
  nextTimer: 1,
  /** When false, a frame runs at once, which is what the placement tests want. */
  holdFrames: false,
  document: {
    ...quiet, visibilityState: "visible", activeElement: null as FakeElement | null,
    createElement: (tag: string) => new FakeElement(tag),
  },
};
/** Runs every waiting frame. */
const flushFrames = (): void => { for (const run of fake.frames.splice(0)) run(); };
/** Runs every waiting timer. */
const flushTimers = (): void => { for (const [id, run] of [...fake.timers]) { fake.timers.delete(id); run(); } };

// Set only while this file runs, so other test files still see no DOM.
beforeAll(() => {
  Object.assign(globalThis, {
    document: fake.document,
    window: {
      setTimeout: (run: () => void) => { const id = fake.nextTimer++; fake.timers.set(id, run); return id; },
      clearTimeout: (id: number) => { fake.timers.delete(id); },
    },
    requestAnimationFrame: (run: () => void) => { if (fake.holdFrames) fake.frames.push(run); else run(); return 0; },
    IntersectionObserver: FakeObserver,
  });
});
afterAll(() => { for (const name of ["document", "window", "requestAnimationFrame", "IntersectionObserver"]) delete (globalThis as Record<string, unknown>)[name]; });

/** A connection that delivers events by hand and records what the device answers. */
function fixture(options: { tiles?: boolean; phone?: boolean } = {}) {
  let deliver: ((event: Record<string, unknown>) => void) | undefined;
  const calls: Array<{ action: string; input: Record<string, unknown> }> = [];
  const connection = {
    subscribe(_filter: { topic: string }, onEvent: (event: Record<string, unknown>) => void) { deliver = onEvent; return Object.assign(() => undefined, { resync() {} }); },
    call(action: string, input: Record<string, unknown>) { calls.push({ action, input }); return Promise.resolve({}); },
  } as unknown as MuxConnection;
  const layout = createShellLayout();
  layout.open(terminalTarget(HOST, FIRST));
  const focused: string[] = [];
  const said: string[] = [];
  const revealed: string[] = [];
  // The page the badge lives in: the app root, the main area, the row, and one column per window.
  const root = new FakeElement("div", options.phone ? [".sh-root", ".sh-root[data-phone]"] : [".sh-root"]);
  const main = new FakeElement("main");
  const strip = new FakeElement("div", [".sh-window-strip"]);
  root.append(main);
  main.append(strip);
  const tiles = new Map<string, FakeElement>();
  /** The window's element in its own column, made the first time it is asked for. */
  const tile = (id: string): FakeElement => {
    let found = tiles.get(id);
    if (!found) {
      const column = new FakeElement("div", [".sh-column"]);
      strip.append(column);
      found = new FakeElement("section");
      column.append(found);
      tiles.set(id, found);
    }
    return found;
  };
  FakeObserver.all = [];
  const stop = startWindowRequests({
    connection, layout, stage: quiet as unknown as HTMLElement, focus: (id) => focused.push(id),
    tile: (id) => (options.tiles ? tile(id) : undefined) as unknown as HTMLElement | undefined,
    reveal: (id) => revealed.push(id), say: (message) => said.push(message), title: () => "session",
  });
  /** The badges on the page, leaving ones included. */
  const badges = (): FakeElement[] => main.children.filter((child) => child.className.includes("sh-arrival"));
  const request = (fields: Record<string, unknown>) => {
    deliver!({ type: "windows.request", id: calls.length + 1, host: HOST, session: SIDE, name: "side", ...fields });
    return calls.at(-1)!.input.reply as { code: number; message: string; data: Record<string, unknown> };
  };
  return { layout, request, focused, said, stop, revealed, badges, tiles };
}

test("open beside places the window after the caller's column and keeps the keys where they were", () => {
  const { layout, request, focused, said, stop } = fixture();
  const keys = layout.active().focus;
  const reply = request({ verb: "open", place: { side: "beside", session: FIRST }, note: "tests running" });
  expect(reply.code).toBe(0);
  const order = windowOrder(layout.active());
  expect(order.map(({ target }) => target.ref)).toEqual([`${HOST}/${FIRST}`, `${HOST}/${SIDE}`]);
  expect(layout.active().columns).toHaveLength(2);
  expect(layout.active().focus).toBe(keys);
  expect(focused).toEqual([]);
  expect(said).toEqual(["side: tests running"]);
  stop();
});

test("open below stacks under the caller, and only focus moves the keys", () => {
  const { layout, request, focused, stop } = fixture();
  const keys = layout.active().focus;
  expect(request({ verb: "open", place: { side: "below", session: FIRST } }).code).toBe(0);
  expect(layout.active().columns).toHaveLength(1);
  expect(layout.active().focus).toBe(keys);
  expect(request({ verb: "focus" }).code).toBe(0);
  expect(focused).toHaveLength(1);
  expect(focused[0]).not.toBe(keys);
  stop();
});

test("list, close and a missing window answer in the CLI shape", () => {
  const { layout, request, stop } = fixture();
  expect(request({ verb: "close" }).code).toBe(4);
  request({ verb: "open" });
  const listed = request({ verb: "list", session: "" });
  expect(listed.code).toBe(0);
  expect((listed.data.windows as unknown[]).length).toBe(2);
  expect(request({ verb: "close" }).code).toBe(0);
  expect(windowOrder(layout.active())).toHaveLength(1);
  expect(request({ verb: "open", workspace: "nowhere" }).code).toBe(4);
  stop();
});

test("a window counts as out of sight only when most of it is past an edge, and the badge points at that edge", () => {
  const row = { left: 100, width: 1000 };
  expect(offscreenSide({ left: 300, width: 400 }, row)).toBeUndefined();
  // Half inside still counts as seen; the person can see where it went.
  expect(offscreenSide({ left: 900, width: 400 }, row)).toBeUndefined();
  expect(offscreenSide({ left: 1000, width: 400 }, row)).toBe("right");
  expect(offscreenSide({ left: 1200, width: 400 }, row)).toBe("right");
  expect(offscreenSide({ left: -500, width: 400 }, row)).toBe("left");
  // A window on another phone page has no box: nothing to point at.
  expect(offscreenSide({ left: 0, width: 0 }, row)).toBeUndefined();
});

/** A third session, for an arrival after the first. */
const THIRD = "33333333-3333-4333-8333-333333333333";
/** A fourth session, for the arrival that takes over the badge. */
const FOURTH = "44444444-4444-4444-8444-444444444444";

test("an out-of-sight window gets a badge that follows its side and goes once the window is seen", () => {
  const { request, badges, stop, revealed, focused } = fixture({ tiles: true });
  expect(request({ verb: "open", place: { side: "beside", session: FIRST } }).code).toBe(0);
  const [observer] = FakeObserver.all;
  // It watches the window against the row, with a report every tenth of its area.
  expect(observer!.target!.tag).toBe("section");
  expect(observer!.options.root.selectors).toContain(".sh-window-strip");
  expect(observer!.options.threshold).toHaveLength(11);
  observer!.at(1200);
  const [badge] = badges();
  expect(badge!.dataset.side).toBe("right");
  expect(badge!.attributes.get("aria-label")).toBe("Show side");
  expect(badge!.children.map((child) => child.tag)).toEqual(["span", "svg"]);
  // The window went behind the other edge: the chevron and the name swap round.
  observer!.at(-500);
  expect(badges()).toHaveLength(1);
  expect(badge!.dataset.side).toBe("left");
  expect(badge!.children.map((child) => child.tag)).toEqual(["svg", "span"]);
  // Seen: the badge fades out, cannot be reached any more, and the observer stops.
  observer!.at(300);
  expect(badge!.dataset.leaving).toBe("");
  expect(badge!.disabled).toBe(true);
  expect(badge!.tabIndex).toBe(-1);
  expect(observer!.disconnected).toBe(true);
  flushTimers();
  expect(badges()).toHaveLength(0);
  expect(revealed).toEqual([]);
  expect(fake.timers.size).toBe(0);
  expect(focused).toEqual([]);
  stop();
});

test("a newer out-of-sight arrival replaces the badge at once; one that lands in sight leaves it", () => {
  const { request, badges, stop } = fixture({ tiles: true });
  request({ verb: "open" });
  FakeObserver.all[0]!.at(1200);
  const [first] = badges();
  request({ verb: "open", session: THIRD, name: "third" });
  // In sight while the row is still placing it: the watch waits for the row to settle, then ends; the earlier badge stays.
  FakeObserver.all[1]!.at(300);
  expect(FakeObserver.all[1]!.disconnected).toBe(false);
  flushTimers();
  expect(FakeObserver.all[1]!.disconnected).toBe(true);
  expect(badges()).toEqual([first!]);
  expect(first!.dataset.leaving).toBeUndefined();
  request({ verb: "open", session: FOURTH, name: "fourth" });
  FakeObserver.all[2]!.at(1300);
  // No overlap: the earlier badge is gone without a fade, and only the newest shows.
  expect(badges()).toHaveLength(1);
  expect(badges()[0]!.attributes.get("aria-label")).toBe("Show fourth");
  expect(first!.isConnected).toBe(false);
  expect(FakeObserver.all[0]!.disconnected).toBe(true);
  stop();
  expect(badges()).toHaveLength(0);
});

test("a click shows the window without the keys, and a badge reached by Tab gives the keys back without scrolling", () => {
  const { request, badges, stop, revealed, focused } = fixture({ tiles: true });
  request({ verb: "open" });
  FakeObserver.all[0]!.at(1200);
  const [badge] = badges();
  const terminal = new FakeElement("textarea");
  badge!.fire("focus", { relatedTarget: terminal });
  fake.document.activeElement = badge!;
  badge!.fire("click");
  expect(revealed).toHaveLength(1);
  expect(focused).toEqual([]);
  expect(fake.document.activeElement).toBe(terminal);
  expect(terminal.focusedWith).toEqual({ preventScroll: true });
  expect(badge!.disabled).toBe(true);
  stop();
});

test("a closed window ends its badge", () => {
  const { request, badges, stop, tiles } = fixture({ tiles: true });
  request({ verb: "open" });
  FakeObserver.all[0]!.at(1200);
  const [badge] = badges();
  for (const tile of tiles.values()) tile.connected = false;
  expect(request({ verb: "close" }).code).toBe(0);
  expect(badge!.dataset.leaving).toBe("");
  expect(FakeObserver.all[0]!.disconnected).toBe(true);
  stop();
});

test("stopping before the next frame places no badge and no highlight", () => {
  const { request, badges, stop, tiles } = fixture({ tiles: true });
  fake.holdFrames = true;
  try {
    expect(request({ verb: "open" }).code).toBe(0);
    stop();
    flushFrames();
  } finally {
    fake.holdFrames = false;
  }
  expect(FakeObserver.all).toHaveLength(0);
  expect(badges()).toHaveLength(0);
  for (const tile of tiles.values()) expect(tile.dataset.arrived).toBeUndefined();
});

test("a phone shows the new window as the next page, with no badge", () => {
  const { request, badges, stop } = fixture({ tiles: true, phone: true });
  expect(request({ verb: "open" }).code).toBe(0);
  expect(FakeObserver.all).toHaveLength(0);
  expect(badges()).toHaveLength(0);
  stop();
});

test("a window first seen in sight while the row settles still gets its badge if it ends up out of sight", () => {
  const { request, badges, stop } = fixture({ tiles: true });
  request({ verb: "open" });
  const [observer] = FakeObserver.all;
  observer!.at(300);
  observer!.at(1200);
  expect(badges()).toHaveLength(1);
  // The settle timer does not end a watch whose window is out of sight.
  flushTimers();
  expect(badges()).toHaveLength(1);
  expect(observer!.disconnected).toBe(false);
  stop();
});
