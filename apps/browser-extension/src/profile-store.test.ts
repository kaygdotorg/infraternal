// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The link key belongs to one server (#801, Neon; docs/design/extension-auth.md Appendix C): a key saved while one
 * server was chosen is never current once another is, a key from before this rule (with no server) is never current,
 * and choosing a new server drops the key in the very transaction that saves the choice.
 */
import { beforeEach, expect, test } from "bun:test";
import { installFakeIndexedDb, type FakeIndexedDb } from "../../tracer/test/fake-indexeddb";
import { createDeploymentStore, type DeploymentApi, type DeploymentStore } from "./deployment-store";
import { transaction } from "./extension-db";
import { readProfile, saveProfile, type Profile } from "./profile-store";

/**
 * The browser as the chosen-server store sees it, as plain doubles: these tests only save and read the choice, so no
 * grant, script or tab is ever asked for. No module mock, so nothing leaks into other spec files in the same process.
 */
const browser: DeploymentApi = {
  exactPortGrants: true,
  legacy: { async get() { return {}; }, async remove() {} },
  scripting: {
    async getRegisteredContentScripts() { return []; },
    async unregisterContentScripts() {},
    async registerContentScripts() {},
    async executeScript() { return undefined; },
  },
  permissions: { async remove() { return true; }, async contains() { return true; } },
  tabs: { async query() { return []; } },
  runtime: { connect: () => ({ disconnect() {} }) },
};

/** The server chosen first. */
const A = "https://a.example.test";
/** The server chosen next. */
const B = "https://b.example.test";

/** The fresh database of the current test. */
let db: FakeIndexedDb;
/** The chosen-server store of the current test, as the setup page has it. */
let deployments: DeploymentStore;

beforeEach(() => {
  db = installFakeIndexedDb();
  deployments = createDeploymentStore(browser);
});

/** A link key made while `origin` was chosen. The sealed seed is a stand-in: nothing here decrypts it. */
function keyFor(origin: string, id?: string): Profile {
  return {
    key: { wrapKey: {} as CryptoKey, nonce: new Uint8Array(12), ciphertext: new ArrayBuffer(32) },
    publicKey: `public-key-for-${origin}`,
    origin,
    ...(id === undefined ? {} : { id }),
    paused: false,
  };
}

/** Writes the chosen origin directly, the way a worker that has not yet heard of a change still sees the store. */
async function writeChoiceOnly(origin: string): Promise<void> {
  await transaction("settings", "readwrite", (store) => store.put(origin, "deployment"));
}

test("a link key saved while A was chosen is absent once B is chosen, and the read deletes nothing (#801)", async () => {
  await deployments.saveDeployment(A);
  await saveProfile(keyFor(A, "p1"));
  expect((await readProfile())?.publicKey).toBe(`public-key-for-${A}`);
  // B written without the clear: a key for A left in place (a worker that saved it late) must still not count.
  await writeChoiceOnly(B);
  expect(await readProfile()).toBeUndefined();
  // A read stays a read: the key is still stored, only not current.
  expect((db.peek("profile", "current") as Profile | undefined)?.origin).toBe(A);
});

test("a link key from before this rule, with no server, is absent: the person pairs once more (#801)", async () => {
  await deployments.saveDeployment(A);
  const { origin: _origin, ...legacy } = keyFor(A, "p1");
  await transaction("profile", "readwrite", (store) => store.put(legacy, "current"));
  expect(await readProfile()).toBeUndefined();
  expect(db.peek("profile", "current")).toBeDefined();
});

test("a link key with no server chosen at all is absent (#801)", async () => {
  await saveProfile(keyFor(A, "p1"));
  expect(await readProfile()).toBeUndefined();
});

test("choosing another server removes the link key in the same transaction that saves the choice (#801)", async () => {
  await deployments.saveDeployment(A);
  await saveProfile(keyFor(A, "p1"));
  const before = db.transactions().length;
  await deployments.saveDeployment(B);
  expect(db.peek("settings", "deployment")).toBe(B);
  expect(db.peek("profile", "current")).toBeUndefined();
  // One transaction, over both stores, did it: nobody can see B next to A's key.
  const writes = db.transactions().slice(before);
  expect(writes).toEqual([["settings", "profile"]]);
});

test("a save of the new choice that aborts keeps both the old server and its link key (#801)", async () => {
  await deployments.saveDeployment(A);
  await saveProfile(keyFor(A, "p1"));
  // The removal of the key fails, after the new origin was already written in the same transaction.
  db.failNext("delete", "profile", "current");
  expect(await deployments.saveDeployment(B).then(() => "saved", () => "refused")).toBe("refused");
  expect(db.peek("settings", "deployment")).toBe(A);
  expect((db.peek("profile", "current") as Profile | undefined)?.origin).toBe(A);
  deployments.forgetCachedDeployment();
  expect((await deployments.readDeploymentStrict())?.origin).toBe(A);
  expect((await readProfile())?.id).toBe("p1");
});

test("a save whose write of the origin fails keeps the old server and its link key too (#801)", async () => {
  await deployments.saveDeployment(A);
  await saveProfile(keyFor(A, "p1"));
  db.failNext("put", "settings", "deployment");
  expect(await deployments.saveDeployment(B).then(() => "saved", () => "refused")).toBe("refused");
  expect(db.peek("settings", "deployment")).toBe(A);
  expect((await readProfile())?.id).toBe("p1");
});

test("choosing the same server again keeps the link key (#801)", async () => {
  await deployments.saveDeployment(A);
  await saveProfile(keyFor(A, "p1"));
  await deployments.saveDeployment(`${A}/`);
  expect(db.peek("settings", "deployment")).toBe(A);
  expect((await readProfile())?.id).toBe("p1");
});

test("removing the choice removes the link key in the same transaction (#801)", async () => {
  await deployments.saveDeployment(A);
  await saveProfile(keyFor(A, "p1"));
  const before = db.transactions().length;
  await deployments.clearDeployment();
  expect(db.peek("settings", "deployment")).toBeUndefined();
  expect(db.peek("profile", "current")).toBeUndefined();
  expect(db.transactions().slice(before)).toEqual([["settings", "profile"]]);
  // Choosing A again does not bring the old key back.
  await deployments.saveDeployment(A);
  expect(await readProfile()).toBeUndefined();
});
