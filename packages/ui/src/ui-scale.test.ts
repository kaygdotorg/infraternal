/** UI size (#283): the slider's range, old-base size conversion, and the keys that store it. */
import { afterEach, beforeEach, expect, test } from "bun:test";
import { clampUiSize, migrateLegacy, migratePreviousUiBase, readUiSize, setUiSize } from "./ui-scale";

let store: Map<string, string>;
let style: Map<string, string>;
let events: string[];

/**
 * The browser globals these stubs replace. All files of `bun test src` share one process and its order of files follows
 * the directory listing, so a stub left behind breaks whichever file runs next and reads `document` (#798, gate #6166:
 * glass-rules saw this `documentElement` with no `hasAttribute`).
 */
const stubbed = ["localStorage", "document", "window"] as const;
/** Each stubbed global's own descriptor from before the test (`undefined` when it had none), restored after it. */
let saved: Map<string, PropertyDescriptor | undefined>;

afterEach(() => {
  const g = globalThis as unknown as Record<string, unknown>;
  for (const name of stubbed) {
    const before = saved.get(name);
    if (before) Object.defineProperty(g, name, before);
    else delete g[name];
  }
});

beforeEach(() => {
  store = new Map();
  style = new Map();
  events = [];
  const g = globalThis as unknown as Record<string, unknown>;
  saved = new Map(stubbed.map((name) => [name, Object.getOwnPropertyDescriptor(g, name)]));
  g.localStorage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => { store.set(k, v); }, removeItem: (k: string) => { store.delete(k); } };
  g.document = { documentElement: { style: { setProperty: (k: string, v: string) => { style.set(k, v); }, removeProperty: (k: string) => { style.delete(k); }, getPropertyValue: (k: string) => style.get(k) ?? "" } } };
  g.window = { dispatchEvent: (e: { type: string }) => { events.push(e.type); return true; }, addEventListener: () => undefined };
});

test("sizes snap to the 5 % steps and stay between 50 and 150", () => {
  expect([clampUiSize(97), clampUiSize(102.4), clampUiSize(10), clampUiSize(400), clampUiSize(55)]).toEqual([95, 100, 50, 150, 55]);
});

test("a pre-base size remains a percentage of 16 px", () => {
  expect(migrateLegacy(110)).toBe(110);
  expect(migrateLegacy(120)).toBe(120);
  expect(migrateLegacy(130)).toBe(130);
  expect(migrateLegacy(150)).toBe(150);
  expect(migrateLegacy(75)).toBe(75);
  // Below the slider's floor and above its ceiling: the nearest end.
  expect(migrateLegacy(50)).toBe(50);
  expect(migrateLegacy(200)).toBe(150);
});

test("a pre-base 100 % was the default, so it stays the new default", () => {
  expect(migrateLegacy(100)).toBe(100);
});

test("a size saved against the old desktop base keeps its displayed pixels", () => {
  expect(migratePreviousUiBase(90)).toBe(100);
  expect(migratePreviousUiBase(100)).toBe(110);
  expect(migratePreviousUiBase(95)).toBe(105);
  expect(migratePreviousUiBase(50)).toBe(55);
  expect(migratePreviousUiBase(150)).toBe(150);
  expect(migratePreviousUiBase(200)).toBe(150);
});

test("nothing stored, or nonsense, is the standard size", () => {
  expect(readUiSize()).toBe(100);
  store.set("tracer.ui-size.v2", "abc");
  expect(readUiSize()).toBe(100);
  store.set("tracer.ui-size.v2", "-5");
  expect(readUiSize()).toBe(100);
});

test("the new key is read as it is (to the step), and wins over an old one", () => {
  store.set("tracer.ui-size.v3", "120");
  store.set("tracer.ui-size.v2", "150");
  expect(readUiSize()).toBe(120);
  expect(store.get("tracer.ui-size.v2")).toBe("150");
});

test("an old key is migrated once: written under the new key, then gone", () => {
  store.set("tracer.ui-size", "120");
  expect(readUiSize()).toBe(120);
  expect(store.get("tracer.ui-size.v3")).toBe("120");
  expect(store.has("tracer.ui-size")).toBe(false);
  expect(readUiSize()).toBe(120);
});

test("an old key that is not a number is ignored", () => {
  store.set("tracer.ui-size", "wide");
  expect(readUiSize()).toBe(100);
});

test("a size saved against the old desktop base keeps the pixels it showed", () => {
  store.set("tracer.ui-size.v2", "90");
  expect(readUiSize()).toBe(100);
  expect(store.get("tracer.ui-size.v3")).toBe("100");
  expect(store.has("tracer.ui-size.v2")).toBe(false);

  store = new Map([["tracer.ui-size.v2", "100"]]);
  expect(readUiSize()).toBe(110);
  expect(store.get("tracer.ui-size.v3")).toBe("110");

  store = new Map([["tracer.ui-size.v2", "150"]]);
  expect(readUiSize()).toBe(150);
  store = new Map([["tracer.ui-size.v2", "50"]]);
  expect(readUiSize()).toBe(55);
});

test("setting a size remembers it, paints it and says so; the standard size leaves no property", () => {
  expect(setUiSize(120)).toBe(120);
  expect(store.get("tracer.ui-size.v3")).toBe("120");
  expect(style.get("--ui-scale")).toBe("1.2");
  expect(events).toEqual(["tracer:ui-size"]);
  expect(setUiSize(97)).toBe(95);
  expect(style.get("--ui-scale")).toBe("0.95");
  expect(setUiSize(100)).toBe(100);
  expect(style.has("--ui-scale")).toBe(false);
});
