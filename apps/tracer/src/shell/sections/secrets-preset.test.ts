// SPDX-License-Identifier: AGPL-3.0-only
/**
 * This device's Secrets preset in the tab's IndexedDB (#830, D503): a new device starts on Balanced, a preset that goes
 * missing or bad afterwards is Careful with nothing written, storage that will not open is Careful, and every write
 * compares and writes in one transaction.
 */
import { afterAll, beforeEach, expect, test } from "bun:test";
import { installFakeIndexedDb } from "../../../test/fake-indexeddb";
import { createKvStore, type KvStore } from "../../kv-store";
import { loosenPreset, onPresetChange, readPreset, tightenPreset } from "./secrets-preset";

/**
 * The global IndexedDB as this file found it, put back when the file ends. In the gate every test file shares one process,
 * and a double left installed here would be the one a later file's sign-in opens and keeps (#830).
 */
const originalIndexedDb = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
afterAll(() => {
  if (originalIndexedDb) Object.defineProperty(globalThis, "indexedDB", originalIndexedDb);
  else delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
});

/** The writes and deletes each test's store saw, in order. */
let writes: string[] = [];
/** A fresh database for each test. */
let store: KvStore;

beforeEach(() => {
  writes = [];
  installFakeIndexedDb((kind, key) => { if (kind !== "get") writes.push(`${kind} ${key}`); });
  store = createKvStore("infraternal-secrets-preset", "test storage");
});

test("a new device starts on Balanced and stores it with its marker", async () => {
  expect(await readPreset(store)).toEqual({ preset: "balanced" });
  expect(writes).toEqual(["put preset", "put device"]);
  expect(await store.read("preset")).toEqual({ v: 1, preset: "balanced", switches: {} });
  writes = [];
  expect(await readPreset(store)).toEqual({ preset: "balanced" });
  expect(writes).toEqual([]);
});

test("a preset that went missing after the device started is Careful, and nothing is written over it", async () => {
  await readPreset(store);
  await store.readModifyWrite<void>((kv, done) => { kv.delete("preset"); done(undefined); });
  writes = [];
  expect(await readPreset(store)).toEqual({ preset: "careful", fallback: "missing" });
  expect(await readPreset(store)).toEqual({ preset: "careful", fallback: "missing" });
  expect(writes).toEqual([]);
  expect(await store.read("preset")).toBeUndefined();
});

test("an unreadable record is Careful for the whole record, and nothing is written over it", async () => {
  for (const bad of [
    { v: 1, preset: "lax", switches: {} },
    { v: 2, preset: "relaxed", switches: {} },
    { v: 1, preset: "relaxed", switches: { vault: "no" } },
    { v: 1, preset: "relaxed" },
    { v: 1, preset: "relaxed", switches: {}, extra: true },
    "relaxed",
  ]) {
    await store.write("preset", bad);
    writes = [];
    expect(await readPreset(store)).toEqual({ preset: "careful", fallback: "unreadable" });
    expect(writes).toEqual([]);
    expect(await store.read("preset")).toEqual(bad);
  }
});

test("storage that will not open is Careful and is not read as a new device", async () => {
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = {
    open: () => {
      const request: { error: Error; onerror?: () => void } = { error: new Error("blocked") };
      setTimeout(() => request.onerror?.(), 0);
      return request;
    },
  };
  const broken = createKvStore("infraternal-secrets-preset", "test storage");
  expect(await readPreset(broken)).toEqual({ preset: "careful", fallback: "unavailable" });
  await expect(tightenPreset("careful", broken)).rejects.toThrow();
});

test("tightening is written at once, with no prompt", async () => {
  await store.write("preset", { v: 1, preset: "relaxed", switches: { work: true } });
  expect(await tightenPreset("careful", store)).toBe("changed");
  expect(await store.read("preset")).toEqual({ v: 1, preset: "careful", switches: { work: true } });
});

test("tightening never loosens what another tab stored", async () => {
  await store.write("preset", { v: 1, preset: "careful", switches: {} });
  // This tab still shows Relaxed and the person picks Balanced: stricter for them, looser than what is stored.
  expect(await tightenPreset("balanced", store)).toBe("stale");
  expect((await readPreset(store)).preset).toBe("careful");
});

test("leaving a fail-closed Careful is a loosening; only Careful is written over it by a tightening", async () => {
  await readPreset(store);
  await store.write("preset", "garbage");
  expect(await tightenPreset("balanced", store)).toBe("stale");
  expect(await store.read("preset")).toBe("garbage");
  expect(await tightenPreset("careful", store)).toBe("changed");
  expect(await readPreset(store)).toEqual({ preset: "careful" });
});

test("a loosening is written only when the stored preset still equals its from", async () => {
  await store.write("preset", { v: 1, preset: "careful", switches: {} });
  expect(await loosenPreset("balanced", "relaxed", store)).toBe("stale");
  expect((await readPreset(store)).preset).toBe("careful");
  expect(await loosenPreset("careful", "relaxed", store)).toBe("changed");
  expect((await readPreset(store)).preset).toBe("relaxed");
});

test("switches that are not a plain object make the whole record unreadable", async () => {
  await readPreset(store);
  for (const switches of [new Map([["vault", true]]), new Date(0), new Uint8Array(1)]) {
    await store.write("preset", { v: 1, preset: "relaxed", switches });
    writes = [];
    expect(await readPreset(store)).toEqual({ preset: "careful", fallback: "unreadable" });
    expect(writes).toEqual([]);
  }
});

test("a write that changed the preset is announced to this page once; a stale one is not", async () => {
  const heard: string[] = [];
  const stop = onPresetChange(() => { heard.push("changed"); });
  expect(await readPreset(store)).toEqual({ preset: "balanced" });
  expect(await tightenPreset("careful", store)).toBe("changed");
  expect(heard).toEqual(["changed"]);
  expect(await tightenPreset("balanced", store)).toBe("stale");
  expect(await loosenPreset("balanced", "relaxed", store)).toBe("stale");
  expect(await loosenPreset("careful", "balanced", store)).toBe("changed");
  // Give the page's own channel message the chance to arrive: it must not be heard a second time.
  for (let turn = 0; turn < 10; turn += 1) await Promise.resolve();
  expect(heard).toEqual(["changed", "changed"]);
  stop();
  expect(await tightenPreset("careful", store)).toBe("changed");
  expect(heard).toEqual(["changed", "changed"]);
});
