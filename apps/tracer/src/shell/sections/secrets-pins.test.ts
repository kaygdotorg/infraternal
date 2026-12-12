// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The device's vault pins (#830, P1-3): the generation only rises, the binding never changes, and the IndexedDB store keeps
 * both across a new store object (a reload) under the account and vault.
 *
 * Bun has no IndexedDB, so the stored pins run over a small stand-in that keeps the parts this file uses (open with an
 * upgrade, one object store with a key path, get and put requests, and a transaction's completion) with the browser's order
 * of events.
 */
import { expect, test } from "bun:test";
import { BindingChanged, createIndexedDbPins, createMemoryPins, raised } from "./secrets-pins";

/** Two key bindings: 64 hex digits each, as the module names them. */
const B1 = "1".repeat(64), B2 = "2".repeat(64);
/** The account and vault every pin in these tests belongs to. */
const ACCOUNT = "account-1", VAULT = `vault_${"a".repeat(32)}`;

/** A stand-in IndexedDB: one database of stores of rows by key path, with requests answered after the caller's turn. */
function fakeIndexedDb(): IDBFactory {
  const databases = new Map<string, Map<string, Map<string, unknown>>>();
  const later = (fn: () => void) => queueMicrotask(fn);
  /** A request that succeeds with `run()`'s result after the caller has set its handlers. */
  const request = <T>(run: () => T): IDBRequest<T> => {
    const req = {} as { result: T; onsuccess?: () => void; onerror?: () => void; error: unknown };
    setTimeout(() => { req.result = run(); req.onsuccess?.(); });
    return req as unknown as IDBRequest<T>;
  };
  return {
    open(name: string) {
      const req = {} as { result: unknown; onupgradeneeded?: () => void; onsuccess?: () => void };
      later(() => {
        const fresh = !databases.has(name);
        const stores = databases.get(name) ?? new Map<string, Map<string, unknown>>();
        databases.set(name, stores);
        const db = {
          createObjectStore: (store: string) => { stores.set(store, new Map()); },
          transaction(store: string) {
            const rows = stores.get(store)!;
            let pending = 0;
            const tx = { oncomplete: undefined as undefined | (() => void), onerror: undefined, onabort: undefined, error: null,
              objectStore: () => ({
                get: (key: string) => { pending += 1; return request(() => { pending -= 1; return rows.get(key); }); },
                put: (row: { id: string }) => { pending += 1; return request(() => { pending -= 1; rows.set(row.id, structuredClone(row)); setTimeout(() => { if (!pending) tx.oncomplete?.(); }); return row.id; }); },
              }) };
            return tx;
          },
        };
        req.result = db;
        if (fresh) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req as unknown as IDBOpenDBRequest;
    },
  } as unknown as IDBFactory;
}

test("a pin's generation only rises and its binding is set once", () => {
  expect(raised(undefined, { binding: B1, generation: 3 })).toEqual({ binding: B1, generation: 3 });
  expect(raised({ binding: B1, generation: 5 }, { binding: B1, generation: 2 })).toEqual({ binding: B1, generation: 5 });
  expect(raised({ binding: B1, generation: 5 }, { binding: B1, generation: 9 })).toEqual({ binding: B1, generation: 9 });
  expect(() => raised({ binding: B1, generation: 5 }, { binding: B2, generation: 9 })).toThrow(BindingChanged);
  expect(() => raised(undefined, { binding: "", generation: 1 })).toThrow();
});

test("memory pins keep accounts apart", async () => {
  const pins = createMemoryPins();
  await pins.raise(ACCOUNT, VAULT, { binding: B1, generation: 4 });
  expect(await pins.get(ACCOUNT, VAULT)).toEqual({ binding: B1, generation: 4 });
  expect(await pins.get("account-2", VAULT)).toBeUndefined();
});

test("stored pins outlive the store object, as across a reload, and never go down", async () => {
  const factory = fakeIndexedDb();
  const first = createIndexedDbPins(factory);
  await first.raise(ACCOUNT, VAULT, { binding: B1, generation: 7 });
  const afterReload = createIndexedDbPins(factory);
  expect(await afterReload.get(ACCOUNT, VAULT)).toEqual({ binding: B1, generation: 7 });
  await afterReload.raise(ACCOUNT, VAULT, { binding: B1, generation: 2 });
  expect(await createIndexedDbPins(factory).get(ACCOUNT, VAULT)).toEqual({ binding: B1, generation: 7 });
  await expect(afterReload.raise(ACCOUNT, VAULT, { binding: B2, generation: 8 })).rejects.toThrow(BindingChanged);
  expect(await createIndexedDbPins(factory).get(ACCOUNT, VAULT)).toEqual({ binding: B1, generation: 7 });
});
