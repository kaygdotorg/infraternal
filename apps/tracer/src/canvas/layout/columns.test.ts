// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A column's "scrolling to a window" mark (`data-wheel`, layout/columns.ts) always clears once the scroll is where it was
 * sent (#580, J1916). The rows view's `follow` waits while it is set, so a mark left behind stopped it for good.
 * Animation frames are driven by hand here.
 */
import { afterAll, expect, test } from "bun:test";

// The globals this file stands in for; the other files of the suite run in the same process and get them back.
const original = { matchMedia: globalThis.matchMedia, raf: globalThis.requestAnimationFrame, caf: globalThis.cancelAnimationFrame, dpr: (globalThis as { devicePixelRatio?: number }).devicePixelRatio, now: performance.now.bind(performance) };
afterAll(() => {
  globalThis.matchMedia = original.matchMedia;
  globalThis.requestAnimationFrame = original.raf;
  globalThis.cancelAnimationFrame = original.caf;
  Object.assign(globalThis, { devicePixelRatio: original.dpr });
  performance.now = original.now;
});
let frames: FrameRequestCallback[] = [];
let clock = 0;
globalThis.matchMedia = (() => ({ matches: false, addEventListener() {} })) as unknown as typeof matchMedia;
globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => { frames.push(cb); return frames.length; }) as typeof requestAnimationFrame;
globalThis.cancelAnimationFrame = (() => {}) as typeof cancelAnimationFrame;
Object.assign(globalThis, { devicePixelRatio: 1 });
performance.now = () => clock;
const { SCROLL_REST, scrollColumn } = await import("./columns");

/** Runs animation frames 16 ms apart until none is pending. */
function settle(): void {
  for (let i = 0; i < 200 && frames.length; i++) { clock += 16; const now = frames; frames = []; for (const cb of now) cb(clock); }
}

/** A plain column that scrolls by itself: 2000 px of windows in a 500 px box. Counts its rest events. */
function column(): { el: HTMLElement; rests: () => number } {
  let rests = 0;
  const el = {
    dataset: {} as DOMStringMap, scrollTop: 0, scrollHeight: 2000, clientHeight: 500,
    closest: () => null,
    dispatchEvent: (e: Event) => { if (e.type === SCROLL_REST) rests++; return true; },
  } as unknown as HTMLElement;
  return { el, rests: () => rests };
}

test("a step clears its mark on arrival and says so", () => {
  const { el, rests } = column();
  scrollColumn(el, 400);
  expect(el.dataset.wheel).toBe("");
  settle();
  expect(el.scrollTop).toBe(400);
  expect(el.dataset.wheel).toBeUndefined();
  expect(rests()).toBe(1);
});

test("a column moved elsewhere since its last step and sent where it already is keeps no mark", () => {
  const { el, rests } = column();
  scrollColumn(el, 400);
  settle();
  // Something else (the person's own scroll, a rebuild) puts it at the top; then a step sends it to the top.
  el.scrollTop = 0;
  scrollColumn(el, 0);
  settle();
  expect(el.dataset.wheel).toBeUndefined();
  expect(el.scrollTop).toBe(0);
  expect(rests()).toBe(1);
});

test("a step from a moved column starts where it is and still clears its mark", () => {
  const { el } = column();
  scrollColumn(el, 400);
  settle();
  el.scrollTop = 100;
  scrollColumn(el, 0);
  expect(el.dataset.wheel).toBe("");
  settle();
  expect(el.scrollTop).toBe(0);
  expect(el.dataset.wheel).toBeUndefined();
});
