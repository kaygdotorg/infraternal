// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shell palette's worker adapter. The ⌘K group that lists devices is named Devices (D469 as amended 2026-12-11, #955), and a
 * person who types the old word "host" or "machine" still finds its rows through hidden search words that are never shown. An
 * open paints its rows at once and keeps one worker from open to open (#1090).
 */
import { expect, test } from "bun:test";
import type { PaletteEntry } from "./core-screen";
import { createPaletteIndex, idleTask, type IndexedPaletteHost, mountIndexedPalette, PALETTE_NO_MATCH } from "./palette-index";
import type { SearchIndex, SearchRow } from "./search-contract";

test("the Devices group carries the old words for search only", async () => {
  let rows: readonly SearchRow[] = [];
  const index = { replace: async (next: readonly SearchRow[]) => { rows = next; }, search: async () => undefined, cancel() {}, close() {} } as SearchIndex;
  const palette = createPaletteIndex(index, (entry) => entry.label);
  const entries: PaletteEntry[] = [
    { group: "Devices", glyph: "+", label: "Add devices", hint: "" },
    { group: "Window", glyph: "", label: "Close window", hint: "" },
  ];
  palette.replace(entries);
  expect(rows[0]!.group).toBe("Devices");
  expect(rows[0]!.title).toBe("Add devices");
  expect(rows[0]!.text).toContain(" host hosts");
  expect(rows[0]!.text).toContain(" machine machines");
  expect(rows[1]!.text).not.toContain("host");
});

test("the palette's no-match line names devices, not hosts", () => {
  expect(PALETTE_NO_MATCH).toBe("No matching devices, sessions or actions.");
});

/** A fake palette host that records each paint, and a fake catalogue that counts its opens, searches and closes. */
function fixture(whenIdle: (run: () => void) => () => void = () => () => {}) {
  const paints: { labels: string[]; status: string | undefined }[] = [];
  const counts = { created: 0, searched: 0, closed: 0, cancelled: 0 };
  const host: IndexedPaletteHost = {
    results: { scrollTop: 0, setAttribute() {}, removeAttribute() {}, addEventListener() {}, removeEventListener() {} } as unknown as HTMLElement,
    paint: (rows, _hasQuery, _preserve, status) => { paints.push({ labels: rows.map((row) => row.label), status }); },
    select() {},
    hidden: () => false,
    query: () => "",
    selected: () => ({ index: 0, action: undefined }),
  };
  const create = (): SearchIndex => {
    counts.created++;
    return {
      replace: async () => {},
      search: async () => { counts.searched++; return { ids: [], more: false, count: async () => 0 }; },
      cancel() { counts.cancelled++; },
      close() { counts.closed++; },
    };
  };
  return { paints, counts, palette: mountIndexedPalette(host, create, (entry) => entry.label, whenIdle) };
}

/** The rows of an open with nothing typed, one of them shown only for a query. */
const OPEN_ROWS: PaletteEntry[] = [
  { group: "Go to", glyph: "", label: "Console", hint: "" },
  { group: "Go to", glyph: "", label: "Hidden", hint: "", queryOnly: true },
  { group: "Devices", glyph: "", label: "build-01", hint: "" },
];

/**
 * An open paints its rows on the same turn, never "Searching…" first (#1090): with nothing typed, the list is every row that is
 * not query-only, in order, which is what the worker would answer.
 */
test("an open with nothing typed paints its rows at once without asking the worker", () => {
  const { paints, counts, palette } = fixture();
  palette.replace(OPEN_ROWS);
  palette.render("");
  expect(paints).toEqual([{ labels: ["Console", "build-01"], status: undefined }]);
  expect(counts.searched).toBe(0);
  // The worker starts with the open, so it is loading while the person reads the list.
  expect(counts.created).toBe(1);
});

/** Closing the palette keeps the worker for the next open; only disposing the mount releases it (#1090). */
test("the worker outlives a close and is released on dispose", async () => {
  const { counts, palette } = fixture();
  for (let open = 0; open < 3; open++) {
    palette.replace(OPEN_ROWS);
    palette.render("");
    palette.render("cons");
    await Promise.resolve();
    palette.close();
  }
  expect(counts.created).toBe(1);
  expect(counts.closed).toBe(0);
  expect(counts.searched).toBe(3);
  palette.dispose();
  expect(counts.closed).toBe(1);
});

/** A typed query still goes to the worker and shows "Searching…" until it answers. */
test("a typed query asks the worker", () => {
  const { paints, counts, palette } = fixture();
  palette.replace(OPEN_ROWS);
  palette.render("build");
  expect(paints.at(-1)).toEqual({ labels: [], status: "Searching…" });
  expect(palette.pending).toBe(true);
  return Promise.resolve().then(() => expect(counts.searched).toBe(1));
});

/** The worker starts when the page is first idle, so the first word typed on a fresh page does not wait for it (#1090). */
test("the worker starts at idle before the first open, and a dispose cancels a pending start", () => {
  let idle: (() => void) | undefined;
  const warm = fixture((run) => { idle = run; return () => { idle = undefined; }; });
  expect(warm.counts.created).toBe(0);
  idle!();
  expect(warm.counts.created).toBe(1);
  warm.palette.replace(OPEN_ROWS);
  warm.palette.render("");
  expect(warm.counts.created).toBe(1);
  const cancelled = fixture((run) => { idle = run; return () => { idle = undefined; }; });
  cancelled.palette.dispose();
  expect(idle).toBeUndefined();
  expect(cancelled.counts.created).toBe(0);
});

/** Closing the palette, or clearing the field, stops the worker's work on a query nobody waits for any more (#1090 review). */
test("a close or a cleared field cancels the query in the worker", () => {
  const { counts, palette } = fixture();
  palette.replace(OPEN_ROWS);
  palette.render("build");
  const before = counts.cancelled;
  palette.render("");
  expect(counts.cancelled).toBe(before + 1);
  palette.render("build");
  palette.close();
  expect(counts.cancelled).toBe(before + 2);
});

/**
 * Fake page globals for `idleTask`: a document still loading, a load event, frames and tasks that run only when the test says.
 * `idle` says whether the browser has an idle callback. Restores the real globals when done.
 */
function withPage(idle: boolean, body: (page: { load(): void; frame(): void; task(): void; idleNow(): void }) => void): void {
  const g = globalThis as Record<string, unknown>;
  const names = ["document", "addEventListener", "removeEventListener", "requestAnimationFrame", "cancelAnimationFrame", "setTimeout", "clearTimeout", "requestIdleCallback", "cancelIdleCallback"];
  const saved = new Map(names.map((name) => [name, Object.getOwnPropertyDescriptor(g, name)]));
  const queue = { load: [] as (() => void)[], frame: [] as (() => void)[], task: [] as (() => void)[], idle: [] as (() => void)[] };
  const drain = (list: (() => void)[]): void => { for (const run of list.splice(0)) run(); };
  const define = (name: string, value: unknown): void => { Object.defineProperty(g, name, { value, configurable: true, writable: true }); };
  define("document", { readyState: "loading" });
  define("addEventListener", (_type: string, run: () => void) => { queue.load.push(run); });
  define("removeEventListener", () => {});
  define("requestAnimationFrame", (run: () => void) => queue.frame.push(run));
  define("cancelAnimationFrame", () => {});
  define("setTimeout", (run: () => void) => queue.task.push(run));
  define("clearTimeout", () => {});
  define("requestIdleCallback", idle ? (run: () => void) => queue.idle.push(run) : undefined);
  define("cancelIdleCallback", () => {});
  try {
    body({ load: () => drain(queue.load), frame: () => drain(queue.frame), task: () => drain(queue.task), idleNow: () => drain(queue.idle) });
  } finally {
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(g, name, descriptor);
      else delete g[name];
    }
  }
}

/**
 * The worker's idle start waits for the page to load and paint a frame (#1090 review), with and without an idle callback:
 * without one it used to run on the very next task, during the shell's mount and before its first paint.
 */
for (const idle of [true, false]) {
  test(`the idle start waits for load and a painted frame${idle ? "" : ", with no idle callback"}`, () => {
    withPage(idle, (page) => {
      let ran = 0;
      idleTask(() => { ran++; });
      // An idle moment during the mount, before the page has loaded, must not start it.
      page.task();
      page.frame();
      page.idleNow();
      expect(ran).toBe(0);
      page.load();
      page.task();
      page.idleNow();
      expect(ran).toBe(0);
      page.frame();
      page.idleNow();
      expect(ran).toBe(0);
      page.task();
      if (idle) { expect(ran).toBe(0); page.idleNow(); }
      expect(ran).toBe(1);
    });
  });
}
