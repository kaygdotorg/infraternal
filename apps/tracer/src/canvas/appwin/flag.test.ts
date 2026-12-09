// SPDX-License-Identifier: AGPL-3.0-only
/** The per-browser Screen sharing switch is on until the person turns it off (#580, JSCREEN-FIX). */
import { beforeEach, expect, test } from "bun:test";
import { appWindowsWanted, readAppWindowsPref, writeAppWindowsPref } from "./flag";

/** A minimal `localStorage` so the switch can be read and written outside a browser. */
class FakeStorage {
  private map = new Map<string, string>();
  /** The stored value, or `null`, as a browser answers. */
  getItem(k: string): string | null { return this.map.get(k) ?? null; }
  /** Stores one value. */
  setItem(k: string, v: string): void { this.map.set(k, v); }
}
/** The globals the switch reads: storage and the window it announces changes on. */
const g = globalThis as unknown as { localStorage: unknown; window: unknown };
/** How many change events the switch fired since the test began. */
let events = 0;
beforeEach(() => {
  g.localStorage = new FakeStorage();
  events = 0;
  g.window = { dispatchEvent: () => { events += 1; return true; } };
});

test("a browser that never touched the switch wants screen sharing", () => {
  expect(readAppWindowsPref()).toBe(true);
  expect(appWindowsWanted()).toBe(true);
});

test("turning the switch off is remembered and announced, and turning it on again restores it", () => {
  writeAppWindowsPref(false);
  expect(readAppWindowsPref()).toBe(false);
  expect(appWindowsWanted()).toBe(false);
  writeAppWindowsPref(true);
  expect(readAppWindowsPref()).toBe(true);
  expect(events).toBe(2);
});

test("a browser whose storage is blocked still gets screen sharing", () => {
  g.localStorage = { getItem() { throw new Error("blocked"); }, setItem() { throw new Error("blocked"); } };
  expect(readAppWindowsPref()).toBe(true);
});
