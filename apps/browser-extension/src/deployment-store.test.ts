// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The chosen server lives in the extension's own database, and `storage.local` (which content scripts can write) never
 * decides it (#830, #801, docs/design/extension-auth.md Appendix C): the one-time move out of `storage.local`, the
 * database winning, writes to `storage.local` after the move, and a database that will not open.
 */
import { beforeEach, expect, test } from "bun:test";
import { installFakeIndexedDb, type FakeIndexedDb } from "../../tracer/test/fake-indexeddb";
import { createDeploymentStore, type DeploymentApi, type DeploymentStore } from "./deployment-store";

/** `storage.local` as the browser holds it. A content script can write here whenever it likes. */
const local = new Map<string, unknown>();
/** Host grants the browser holds for the extension. */
const grants = new Set<string>();
/** Whether the bridge's page script is registered. */
let scriptRegistered = false;
/** While true, the browser's grant check rejects instead of answering. */
let containsFails = false;

/**
 * The browser as the store sees it: plain doubles passed in, never a module mock, so nothing here leaks into another
 * spec file run in the same process (#830 Neon r2 P2-2).
 */
const browser: DeploymentApi = {
  exactPortGrants: true,
  legacy: {
    async get(key) { return local.has(key) ? { [key]: local.get(key) } : {}; },
    async remove(key) { local.delete(key); },
  },
  scripting: {
    async getRegisteredContentScripts() { return scriptRegistered ? [{ matches: [...grants] }] : []; },
    async unregisterContentScripts() { scriptRegistered = false; },
    async registerContentScripts() { scriptRegistered = true; },
    async executeScript() { return undefined; },
  },
  permissions: {
    async remove({ origins }) { for (const o of origins) grants.delete(o); return true; },
    async contains({ origins }) {
      if (containsFails) throw new Error("permissions unavailable");
      return origins.every((o) => grants.has(o));
    },
  },
  tabs: { async query() { return []; } },
  runtime: { connect: () => ({ disconnect() {} }) },
};

/** The store of the current test, fresh with its own cache, as one extension context has. */
let store: DeploymentStore;

/** The server chosen first in these tests. */
const A = "https://a.example.test";
/** The other server: a later choice, or the origin a content script plants in storage.local. */
const B = "https://b.example.test";
/** The fresh database of the current test. */
let db: FakeIndexedDb;

/** The exact-port host grant Chromium holds for `origin` once the person allowed it. */
const grantOf = (origin: string): string => `${origin}:443/*`;

beforeEach(() => {
  db = installFakeIndexedDb();
  local.clear();
  grants.clear();
  scriptRegistered = false;
  containsFails = false;
  store = createDeploymentStore(browser);
});

/** What the next `readDeployment` call in a context with no cached read (a woken worker) answers. */
async function readFresh(): Promise<string | undefined> {
  store.forgetCachedDeployment();
  return (await store.readDeployment())?.origin;
}

test("a choice saved by an older version moves into the database once, and the old key goes (#830)", async () => {
  local.set("deployment", A);
  grants.add(grantOf(A));
  expect(await readFresh()).toBe(A);
  expect(db.peek("settings", "deployment")).toBe(A);
  expect(db.peek("settings", "deployment-migrated")).toBe(true);
  expect(local.has("deployment")).toBe(false);
});

test("a damaged old value is not moved, and is removed all the same (#830)", async () => {
  local.set("deployment", "http://a.example.test");
  expect(await readFresh()).toBeUndefined();
  expect(db.peek("settings", "deployment")).toBeUndefined();
  expect(local.has("deployment")).toBe(false);
});

test("a value already in the database wins over storage.local, and the stale storage.local value is removed (#830)", async () => {
  await store.saveDeployment(A);
  local.set("deployment", B);
  expect(await readFresh()).toBe(A);
  expect(db.peek("settings", "deployment")).toBe(A);
  expect(local.has("deployment")).toBe(false);
});

test("a content script writing storage.local after the move changes nothing, even after a cache reset (#830)", async () => {
  local.set("deployment", A);
  grants.add(grantOf(A));
  expect(await readFresh()).toBe(A);
  // The page has taken over its content script and points the extension at another server.
  local.set("deployment", B);
  expect(await readFresh()).toBe(A);
  // Not read, so not touched either: the extension no longer looks at storage.local for the choice.
  expect(local.get("deployment")).toBe(B);
  // Forgetting the choice does not reopen the move: the planted value is still not taken as a choice.
  await store.clearDeployment();
  expect(await readFresh()).toBeUndefined();
  expect(db.peek("settings", "deployment")).toBeUndefined();
});

test("forgetting a server removes its choice and its grant even with another origin planted in storage.local (#830)", async () => {
  await store.saveDeployment(A);
  expect(await readFresh()).toBe(A);
  const chosen = (await store.readDeployment())!;
  grants.add(chosen.grant.origins[0]!);
  scriptRegistered = true;
  // Before this change, the forget read storage.local again, took B as "a newer choice" and kept A's grant.
  local.set("deployment", B);
  await store.forgetDeployment(chosen);
  expect(db.peek("settings", "deployment")).toBeUndefined();
  expect(grants.size).toBe(0);
  expect(scriptRegistered).toBe(false);
  expect(await readFresh()).toBeUndefined();
});

test("a database that will not open means no server: no fallback to storage.local and nothing written (#830)", async () => {
  local.set("deployment", A);
  grants.add(grantOf(A));
  db.failOpen(true);
  expect(await readFresh()).toBeUndefined();
  // Read with the cache as it is: a failed read is not remembered as "none".
  expect((await store.readDeployment())?.origin).toBeUndefined();
  // The old value is neither used nor removed, and no fresh state is written over the store that failed.
  expect(local.get("deployment")).toBe(A);
  expect(await store.saveDeployment(B).then(() => "saved", () => "refused")).toBe("refused");
  expect(await store.readDeployment()).toBeUndefined();
  db.failOpen(false);
  // Once the database opens again, the next read asks it: the move happens now, and B was never stored.
  expect((await store.readDeployment())?.origin).toBe(A);
  expect(db.peek("settings", "deployment")).toBe(A);
});

test("an old value with no host grant is not adopted, and the old key still goes (#830 Neon P2-1)", async () => {
  // Planted by a content script before the update: the person never allowed this server, so it is not their choice.
  local.set("deployment", "https://attacker.example");
  expect(await readFresh()).toBeUndefined();
  expect(db.peek("settings", "deployment")).toBeUndefined();
  expect(db.peek("settings", "deployment-migrated")).toBe(true);
  expect(local.has("deployment")).toBe(false);
});

test("a grant check that rejects counts as no grant: nothing adopted, the move still finishes (#830 Neon P2-1)", async () => {
  local.set("deployment", A);
  grants.add(grantOf(A));
  containsFails = true;
  expect(await readFresh()).toBeUndefined();
  expect(db.peek("settings", "deployment")).toBeUndefined();
  expect(db.peek("settings", "deployment-migrated")).toBe(true);
  expect(local.has("deployment")).toBe(false);
});

test("the strict read reports a database that will not open, writes nothing, and tries again next time (#830 Neon P2-2)", async () => {
  await store.saveDeployment(A);
  store.forgetCachedDeployment();
  db.failOpen(true);
  expect(await store.readDeploymentStrict().then(() => "read", () => "refused")).toBe("refused");
  // The lenient read, for fail-closed checks only, reads the same failure as "none".
  expect(await store.readDeployment()).toBeUndefined();
  db.failOpen(false);
  expect((await store.readDeploymentStrict())?.origin).toBe(A);
  expect(db.peek("settings", "deployment")).toBe(A);
});
