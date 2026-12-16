// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Covers `followPaneHeight` (#1059), which keeps the setup and recovery cards' viewports as tall as their panes. A
 * stand-in ResizeObserver hands it size reports, and the viewport records each height with the transition in force
 * when it was set, so the test sees which changes glide and which jump.
 */
import { afterEach, beforeEach, expect, test } from "bun:test";
import { followPaneHeight } from "./auth-viewport";

/** One height the viewport took, with whether a glide was allowed at that moment. */
interface HeightSet { height: string; glides: boolean }

/** The callback of the one stand-in observer, and whether it was disconnected. */
let observer: { report?: (entries: unknown[]) => void; disconnected: boolean };
/** The browser's own ResizeObserver, put back after each test. */
const realObserver = globalThis.ResizeObserver;

beforeEach(() => {
  observer = { disconnected: false };
  globalThis.ResizeObserver = class {
    constructor(callback: (entries: unknown[]) => void) { observer.report = callback; }
    observe(): void {}
    disconnect(): void { observer.disconnected = true; }
  } as unknown as typeof ResizeObserver;
});
afterEach(() => { globalThis.ResizeObserver = realObserver; });

/** A viewport stand-in that logs every height it is given. */
function viewport(): { element: HTMLElement; sets: HeightSet[] } {
  const sets: HeightSet[] = [];
  let transition = "";
  const style = {
    get transition() { return transition; },
    set transition(value: string) { transition = value; },
    set height(value: string) { sets.push({ height: value, glides: transition !== "none" }); },
  };
  return { element: { style, offsetHeight: 0 } as unknown as HTMLElement, sets };
}

/** Hands the observer one size report of the pane. */
function report(inlineSize: number, blockSize: number): void {
  observer.report!([{ borderBoxSize: [{ inlineSize, blockSize }] }]);
}

test("a re-flow from a new width takes its height at once, and a content change at the same width glides", () => {
  const { element, sets } = viewport();
  followPaneHeight(element, {} as HTMLElement);
  report(1000, 334);
  report(1000, 371.5);
  // The desktop turns into a phone: the command takes two lines, and the height must not glide there.
  report(304, 349.34375);
  expect(sets).toEqual([
    { height: "334px", glides: true },
    { height: "371.5px", glides: true },
    { height: "349.34375px", glides: false },
  ]);
  expect(element.style.transition).toBe("");
});

test("the height is the pane's exact layout size, fractions kept", () => {
  const { element, sets } = viewport();
  followPaneHeight(element, {} as HTMLElement);
  report(304, 349.34375);
  expect(sets.at(-1)!.height).toBe("349.34375px");
});

test("a card that left the page stops following and changes nothing", () => {
  const { element, sets } = viewport();
  followPaneHeight(element, {} as HTMLElement, () => false);
  report(304, 400);
  expect(sets).toEqual([]);
  expect(observer.disconnected).toBe(true);
});
