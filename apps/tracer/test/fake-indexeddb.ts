// SPDX-License-Identifier: AGPL-3.0-only
/**
 * An in-memory IndexedDB for unit tests of code that keeps state in the browser's database
 * (the roster pin, #580 JPIN; the extension's chosen server and link key, #830, #801). It implements
 * only what that code uses: one database per install, a version with upgrades, object stores, get,
 * put and delete, transactions over one or several stores, and aborts that undo what a transaction
 * wrote.
 */

/** Closes every handle of the fake installed last, so the next install starts clean. */
let retirePrevious: (() => void) | undefined;

/** What a test can do to the fake database after installing it. */
export interface FakeIndexedDb {
  /**
   * While `failing` is true, every open fails the way a broken or blocked profile store does: the
   * request reports an error and never succeeds. The stored data stays, so a later open sees it.
   */
  failOpen(failing: boolean): void;
  /** The value under `key` in `store`, read directly (undefined when absent), for assertions. */
  peek(store: string, key: string): unknown;
  /**
   * While `blocked` is true, every open reports `onblocked` (another tab holds an older version open) and neither
   * succeeds nor fails; turning it off lets those opens finish.
   */
  blockOpen(blocked: boolean): void;
  /** Tells the open handle a newer version wants the database, as another context's upgrade does. */
  fireVersionChange(): void;
  /** How many times a handle was closed. */
  closes(): number;
  /**
   * Makes the next request of `kind` on `key` in `store` fail, as a real write does when the
   * browser refuses it (quota, a value it cannot clone). Like the real one, the failure aborts the
   * whole transaction and undoes every write it made, in every store it spans. Only that one
   * request fails; later ones succeed again.
   */
  failNext(kind: "get" | "put" | "delete", store: string, key: string): void;
  /** The store names of each transaction, in the order they were created, for tests of atomicity. */
  transactions(): readonly (readonly string[])[];
  /**
   * Plays the browser clearing the origin's storage: every store is emptied, the version goes back
   * to 0 so the next open runs its upgrade again, and the open handle gets its `close` event.
   */
  wipe(): void;
}

/**
 * A minimal in-memory IndexedDB: one database, object stores of structured-cloned values. Like the
 * real one, transactions run one at a time in creation order, requests answer in order, and a
 * transaction commits once it has no request left (requests placed in `onsuccess` keep it open).
 * An abort, by `abort()` or by a failed request, undoes the transaction's writes in all its stores
 * and calls `onabort` instead of `oncomplete`.
 * Opening with a higher version than the stored one runs `onupgradeneeded` with the old version.
 * `onRequest` sees each request as it runs, for tests that check what was stored and when.
 *
 * The returned `wipe` plays the browser clearing the origin's storage (site data cleared, eviction,
 * a `Clear-Site-Data` answer): every store is emptied and open handles get their `close` event, so
 * the next open starts from an empty database.
 *
 * Installing a new fake closes every handle of the one before it, the way a fresh browser profile
 * would: a module that cached a handle (`kv-store.ts` caches one per store) drops it and opens the
 * new, empty database, instead of reading what an earlier test file left in the old one.
 */
export function installFakeIndexedDb(onRequest?: (kind: "get" | "put" | "delete", key: string) => void): FakeIndexedDb {
  retirePrevious?.();
  /** Every `close` listener a caller set on the handle: each store caller sets its own. */
  const closeListeners = new Set<() => void>();
  const closeAll = (): void => { for (const listener of [...closeListeners]) listener(); };
  retirePrevious = closeAll;
  const stores = new Map<string, Map<string, unknown>>();
  let version = 0;
  let failing = false;
  let blocked = false;
  let closeCount = 0;
  /** Requests set to fail once (`failNext`). */
  const failingRequests: { kind: string; store: string; key: string }[] = [];
  /** The scope of every transaction created so far (`transactions`). */
  const opened: string[][] = [];
  /** Opens waiting behind a block, finished when it lifts. */
  const waiting: (() => void)[] = [];
  let queue: Promise<void> = Promise.resolve();
  const db = {
    objectStoreNames: { contains: (name: string) => stores.has(name) },
    /** Each assignment adds a listener (the real handle is one per open; this fake shares one). */
    set onclose(listener: (() => void) | null) { if (listener) closeListeners.add(listener); },
    get onclose(): (() => void) | null { return closeAll; },
    createObjectStore: (name: string) => { stores.set(name, new Map()); },
    onversionchange: undefined as (() => void) | undefined,
    close: () => { closeCount += 1; },
    transaction: (names: string | readonly string[]) => {
      const scope = typeof names === "string" ? [names] : [...names];
      opened.push(scope);
      const turn = queue;
      let release!: () => void;
      queue = new Promise((resolve) => { release = resolve; });
      /** Each written key's value before this transaction first wrote it, so an abort can put it back. */
      const undo: { map: Map<string, unknown>; key: string; had: boolean; value: unknown }[] = [];
      let finished = false;
      const tx: {
        oncomplete?: () => void; onerror?: () => void; onabort?: () => void; error: DOMException | null;
        objectStore: (n: string) => unknown; abort: () => void;
      } = {
        error: null,
        objectStore: (n: string) => {
          if (!scope.includes(n)) throw new DOMException(`${n} is not in this transaction's scope`, "NotFoundError");
          return storeOf(n);
        },
        abort: () => {
          if (finished) throw new DOMException("The transaction has finished", "InvalidStateError");
          finished = true;
          for (const { map, key, had, value } of undo.reverse()) {
            if (had) map.set(key, value); else map.delete(key);
          }
          setTimeout(() => { tx.onabort?.(); release(); }, 0);
        },
      };
      let pending = 1; // the transaction's own start, so an empty one still commits
      const settle = (): void => {
        pending -= 1;
        if (pending === 0) {
          setTimeout(() => {
            if (pending === 0 && !finished) { finished = true; tx.oncomplete?.(); release(); }
          }, 0);
        }
      };
      /** Remembers a key's value before its first write in this transaction. */
      const remember = (map: Map<string, unknown>, key: string): void => {
        if (!undo.some((entry) => entry.map === map && entry.key === key)) {
          undo.push({ map, key, had: map.has(key), value: map.get(key) });
        }
      };
      const request = (kind: "get" | "put" | "delete", name: string, key: string, run: (request: { result?: unknown }) => void) => {
        const req: { result?: unknown; error?: DOMException; onsuccess?: () => void; onerror?: () => void } = {};
        pending += 1;
        void turn.then(() => queueMicrotask(() => {
          if (finished) return;
          const fail = failingRequests.findIndex((f) => f.kind === kind && f.store === name && f.key === key);
          if (fail >= 0) {
            failingRequests.splice(fail, 1);
            req.error = new DOMException(`The ${kind} of ${key} failed`, "UnknownError");
            tx.error = req.error;
            req.onerror?.();
            tx.abort();
            return;
          }
          run(req);
          req.onsuccess?.();
          settle();
        }));
        return req;
      };
      const storeOf = (name: string) => {
        const map = stores.get(name)!;
        return {
          get: (key: string) => request("get", name, key, (req) => { onRequest?.("get", key); req.result = structuredClone(map.get(key)); }),
          put: (value: unknown, key: string) => request("put", name, key, () => {
            onRequest?.("put", key);
            remember(map, key);
            map.set(key, structuredClone(value));
          }),
          delete: (key: string) => request("delete", name, key, () => {
            onRequest?.("delete", key);
            remember(map, key);
            map.delete(key);
          }),
        };
      };
      void turn.then(settle);
      return tx;
    },
  };
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = {
    open: (_name: string, wanted = 1) => {
      const request: {
        result: typeof db; error: DOMException | null;
        onupgradeneeded?: (event: { oldVersion: number }) => void; onsuccess?: () => void; onerror?: () => void;
        onblocked?: () => void;
      } = { result: db, error: null };
      const finish = (): void => {
        if (failing) {
          request.error = new DOMException("The profile's database cannot be opened.", "UnknownError");
          request.onerror?.();
          return;
        }
        if (wanted > version) {
          const oldVersion = version;
          version = wanted;
          request.onupgradeneeded?.({ oldVersion });
        }
        request.onsuccess?.();
      };
      setTimeout(() => {
        if (blocked) { request.onblocked?.(); waiting.push(finish); return; }
        finish();
      }, 0);
      return request;
    },
  };
  return {
    failOpen: (now) => { failing = now; },
    peek: (store, key) => structuredClone(stores.get(store)?.get(key)),
    blockOpen: (now) => {
      blocked = now;
      if (!now) for (const run of waiting.splice(0)) setTimeout(run, 0);
    },
    fireVersionChange: () => db.onversionchange?.(),
    closes: () => closeCount,
    failNext: (kind, store, key) => { failingRequests.push({ kind, store, key }); },
    transactions: () => opened.map((scope) => [...scope]),
    wipe: () => {
      stores.clear();
      version = 0;
      closeAll();
    },
  };
}
