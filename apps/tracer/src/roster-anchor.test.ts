// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Roster anchor storage and sealing tests (#580 JPIN, D449): the sealed copy opens only for its
 * account, anchors for another roster never replace the trusted one, floors only rise, and a
 * sign-in adopts the account's sealed anchor and re-seals a higher local floor.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";

/** Requests the module sent to the server, in order. */
const posted: Array<{ action: string; body: unknown }> = [];
/** The real `fetch`, put back after these tests. */
const realFetch = globalThis.fetch;

beforeAll(() => {
  // `post` calls `fetch("/auth/<action>")`; answer every call with `{ok: true}` and record it.
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    posted.push({ action: String(url).replace("/auth/", ""), body: JSON.parse(String(init?.body)) });
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; });

/**
 * A minimal in-memory IndexedDB: one database, object stores of structured-cloned values. Like the
 * real one, transactions run one at a time in creation order, requests answer in order, and a
 * transaction commits once it has no request left (requests placed in `onsuccess` keep it open).
 */
function installFakeIndexedDb(): void {
  const stores = new Map<string, Map<string, unknown>>();
  let queue: Promise<void> = Promise.resolve();
  const db = {
    createObjectStore: (name: string) => { stores.set(name, new Map()); },
    transaction: (name: string) => {
      const map = stores.get(name)!;
      const turn = queue;
      let release!: () => void;
      queue = new Promise((resolve) => { release = resolve; });
      const tx: { oncomplete?: () => void; onerror?: () => void; onabort?: () => void; error: null; objectStore: (n: string) => unknown } = {
        error: null,
        objectStore: () => store,
      };
      let pending = 1; // the transaction's own start, so an empty one still commits
      const settle = (): void => {
        pending -= 1;
        if (pending === 0) setTimeout(() => { if (pending === 0) { tx.oncomplete?.(); release(); } }, 0);
      };
      const request = (run: (request: { result?: unknown }) => void) => {
        const req: { result?: unknown; onsuccess?: () => void } = {};
        pending += 1;
        void turn.then(() => queueMicrotask(() => { run(req); req.onsuccess?.(); settle(); }));
        return req;
      };
      const store = {
        get: (key: string) => request((req) => { req.result = structuredClone(map.get(key)); }),
        put: (value: unknown, key: string) => request(() => { map.set(key, structuredClone(value)); }),
        delete: (key: string) => request(() => { map.delete(key); }),
      };
      void turn.then(settle);
      return tx;
    },
  };
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = {
    open: () => {
      const request: { result: typeof db; onupgradeneeded?: () => void; onsuccess?: () => void } = { result: db };
      setTimeout(() => { if (stores.size === 0) request.onupgradeneeded?.(); request.onsuccess?.(); }, 0);
      return request;
    },
  };
}

/** An anchor for roster `id` (first byte after the marker) with `floor`. */
function anchor(id: number, floor: number): Uint8Array {
  const out = new Uint8Array(108);
  out.set([0x49, 0x52, 0x50, 0x31]);
  out.fill(id, 4, 100);
  new DataView(out.buffer).setBigUint64(100, BigInt(floor));
  return out;
}

/** An HKDF base from a fixed 32-byte account key, as sign-in makes it. */
function base(byte = 7): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", new Uint8Array(32).fill(byte), "HKDF", false, ["deriveKey"]);
}

/** A fresh copy of the module with an empty database for each test. */
async function load(): Promise<typeof import("./roster-anchor.on-demand")> {
  installFakeIndexedDb();
  posted.length = 0;
  return import(`./roster-anchor.on-demand?fresh=${Math.random()}`);
}

describe("roster anchor (#580 JPIN)", () => {
  let roster: typeof import("./roster-anchor.on-demand");
  beforeEach(async () => { roster = await load(); });

  test("a sealed anchor opens only with the same account key and account", async () => {
    const key = await roster.deriveSealKey(await base(), "alice");
    const sealed = await roster.sealAnchor(key, "alice", anchor(1, 5));
    expect(atob(sealed).length).toBe(136);
    expect(await roster.unsealAnchor(key, "alice", sealed)).toEqual(anchor(1, 5));
    await expect(roster.unsealAnchor(key, "bob", sealed)).rejects.toThrow();
    const otherKey = await roster.deriveSealKey(await base(8), "alice");
    await expect(roster.unsealAnchor(otherKey, "alice", sealed)).rejects.toThrow();
  });

  test("floors only rise, and an anchor for another roster never replaces the trusted one", async () => {
    expect(await roster.trustedAnchor()).toBeUndefined();
    expect(await roster.adoptAnchor(anchor(1, 4))).toBe(true);
    expect(await roster.adoptAnchor(anchor(1, 2))).toBe(true);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 4));
    expect(await roster.adoptAnchor(anchor(1, 9))).toBe(true);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 9));
    expect(await roster.adoptAnchor(anchor(2, 50))).toBe(false);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 9));
  });

  test("a pin code from a trusted device becomes the anchor of a browser without one", async () => {
    const other = await load();
    await other.adoptAnchor(anchor(3, 6));
    const code = await other.anchorCode();
    expect(code?.startsWith("irp1:")).toBe(true);
    roster = await load();
    expect(await roster.adoptAnchorCode(code!)).toBe(true);
    expect(await roster.trustedAnchor()).toEqual(anchor(3, 6));
  });

  test("sign-in adopts the account's sealed anchor on a new browser, with no extra step", async () => {
    const key = await roster.deriveSealKey(await base(), "alice");
    const sealed = await roster.sealAnchor(key, "alice", anchor(1, 3));
    await roster.rememberRosterKey(await base(), "alice", sealed);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 3));
    expect(posted).toEqual([]); // the account already holds this floor
  });

  test("sign-in re-seals a higher local floor, and a verified roster seals its new floor once", async () => {
    await roster.adoptAnchor(anchor(1, 8));
    const key = await roster.deriveSealKey(await base(), "alice");
    await roster.rememberRosterKey(await base(), "alice", await roster.sealAnchor(key, "alice", anchor(1, 3)));
    expect(posted.map((p) => p.action)).toEqual(["roster-anchor-save"]);
    const sent = (posted[0]!.body as { sealed: string }).sealed;
    expect(await roster.unsealAnchor(key, "alice", sent)).toEqual(anchor(1, 8));

    const saved = { anchor: anchor(1, 10), checkpoint: new Uint8Array([1]), pin: new Uint8Array([2]), generation: 10 };
    await roster.keepVerifiedRoster(saved);
    await roster.keepVerifiedRoster(saved);
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(posted.map((p) => p.action)).toEqual(["roster-anchor-save", "roster-anchor-save"]);
    expect(await roster.savedRoster()).toEqual(saved);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 10));
  });

  test("a sealed anchor for another roster is neither adopted nor overwritten", async () => {
    await roster.adoptAnchor(anchor(1, 8));
    const key = await roster.deriveSealKey(await base(), "alice");
    await roster.rememberRosterKey(await base(), "alice", await roster.sealAnchor(key, "alice", anchor(2, 3)));
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 8));
    expect(posted).toEqual([]);
  });

  test("concurrent raises keep the highest floor whatever order they land in (#580 review P2.6)", async () => {
    const results = await Promise.all([roster.adoptAnchor(anchor(1, 9)), roster.adoptAnchor(anchor(1, 4)), roster.adoptAnchor(anchor(1, 7))]);
    expect(results).toEqual([true, true, true]);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 9));
  });

  test("a check that verified an older generation never replaces a newer saved copy (#580 review P2.6)", async () => {
    const newer = { anchor: anchor(1, 10), checkpoint: new Uint8Array([10]), pin: new Uint8Array([10]), generation: 10 };
    const older = { anchor: anchor(1, 7), checkpoint: new Uint8Array([7]), pin: new Uint8Array([7]), generation: 7 };
    await Promise.all([roster.keepVerifiedRoster(newer), roster.keepVerifiedRoster(older)]);
    expect(await roster.savedRoster()).toEqual(newer);
    await roster.keepVerifiedRoster(older);
    expect(await roster.savedRoster()).toEqual(newer);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 10));
  });

  test("a verified copy of another roster than the trusted one is not saved", async () => {
    await roster.adoptAnchor(anchor(1, 3));
    await roster.keepVerifiedRoster({ anchor: anchor(2, 9), checkpoint: new Uint8Array([1]), pin: new Uint8Array([2]), generation: 9 });
    expect(await roster.savedRoster()).toBeUndefined();
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 3));
  });
});
