// SPDX-License-Identifier: AGPL-3.0-only
/**
 * An in-memory IndexedDB for unit tests of code that keeps state in the browser's database
 * (the roster pin, #580 JPIN). It implements only what that code uses: one database per install,
 * object stores, and get, put and delete.
 */

/**
 * A minimal in-memory IndexedDB: one database, object stores of structured-cloned values. Like the
 * real one, transactions run one at a time in creation order, requests answer in order, and a
 * transaction commits once it has no request left (requests placed in `onsuccess` keep it open).
 * `onRequest` sees each request as it runs, for tests that check what was stored and when.
 *
 * The returned `wipe` plays the browser clearing the origin's storage (site data cleared, eviction,
 * a `Clear-Site-Data` answer): every store is emptied and open handles get their `close` event, so
 * the next open starts from an empty database.
 */
export function installFakeIndexedDb(onRequest?: (kind: "get" | "put" | "delete", key: string) => void): { wipe(): void } {
  const stores = new Map<string, Map<string, unknown>>();
  let queue: Promise<void> = Promise.resolve();
  const db: {
    onclose: (() => void) | null;
    onversionchange: (() => void) | null;
    close(): void;
    createObjectStore(name: string): void;
    transaction(name: string): unknown;
  } = {
    onclose: null,
    onversionchange: null,
    close() {},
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
        get: (key: string) => request((req) => { onRequest?.("get", key); req.result = structuredClone(map.get(key)); }),
        put: (value: unknown, key: string) => request(() => { onRequest?.("put", key); map.set(key, structuredClone(value)); }),
        delete: (key: string) => request(() => { onRequest?.("delete", key); map.delete(key); }),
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
  return {
    wipe() {
      stores.clear();
      db.onclose?.();
    },
  };
}

