// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A small key-value store in this origin's IndexedDB: one database with one object store, for state
 * a browser keeps for itself and never sends anywhere (the roster pin, this device's Secrets preset).
 *
 * Each store opens its database once per page and keeps the connection until the browser closes it or
 * another context deletes the database. A failed or closed connection is forgotten, so the next call
 * opens again instead of failing for the rest of the page's life.
 *
 * Use {@link KvStore.readModifyWrite} whenever a value is written because of what was read: it puts
 * the read and the write in one readwrite transaction, so two tabs (or two calls in one tab) can never
 * interleave them. IndexedDB runs readwrite transactions on one store one at a time.
 *
 *   const store = createKvStore("infraternal-example", "example storage");
 *   await store.write("seen", true);
 *   const seen = await store.read<boolean>("seen");
 */

/** The name of the one object store every {@link createKvStore} database holds. */
const STORE = "kv";

/** One database's reads and writes. Every method rejects when IndexedDB cannot be opened or the request fails. */
export interface KvStore {
  /** Reads one value; `undefined` when the key has none. */
  read<T>(key: string): Promise<T | undefined>;
  /** Writes one value and resolves once its transaction has committed. */
  write(key: string, value: unknown): Promise<void>;
  /**
   * Reads and writes in one readwrite transaction. `body` places its requests on `store` (further requests go in their
   * `onsuccess`, which keeps the transaction open) and reports its answer through `done`; the promise settles once the
   * transaction commits, so a resolved answer means every write `body` made is stored.
   */
  readModifyWrite<T>(body: (store: IDBObjectStore, done: (result: T) => void) => void): Promise<T>;
}

/**
 * Makes the store for database `name`. Nothing is opened until the first call. `what` names the data in error messages
 * ("roster storage"), which never carry a value.
 */
export function createKvStore(name: string, what: string): KvStore {
  /** The open database, opened once per page and forgotten when the browser closes it. */
  let database: Promise<IDBDatabase> | undefined;

  /**
   * Opens (and creates on first use) the database.
   *
   * The handle is cached, but never past its life (#893, plan r6 §3): when the browser closes it (site data cleared, the
   * storage evicted) or another context deletes the database (`versionchange`), the cache is dropped, so the next call
   * opens a fresh, empty database. A caller that lost its data therefore reads "nothing stored" (the roster pin then
   * refuses; the Secrets preset starts over as a new device on Balanced, as after a reload) instead of failing on a dead
   * handle or reading a stale one.
   */
  const open = (): Promise<IDBDatabase> => {
    if (database) return database;
    const opening: Promise<IDBDatabase> = new Promise((resolve, reject) => {
      const request = indexedDB.open(name, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE);
      request.onsuccess = () => {
        const db = request.result;
        const forget = (): void => { if (database === opening) database = undefined; };
        db.onclose = forget;
        db.onversionchange = () => { forget(); db.close(); };
        resolve(db);
      };
      request.onerror = () => reject(request.error ?? new Error(`${what} unavailable`));
    });
    database = opening;
    opening.catch(() => { if (database === opening) database = undefined; });
    return opening;
  };

  return {
    async read<T>(key: string): Promise<T | undefined> {
      const db = await open();
      return new Promise((resolve, reject) => {
        const request = db.transaction(STORE, "readonly").objectStore(STORE).get(key);
        request.onsuccess = () => resolve(request.result as T | undefined);
        request.onerror = () => reject(request.error ?? new Error(`${what} read failed`));
      });
    },
    async write(key: string, value: unknown): Promise<void> {
      const db = await open();
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(value, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error(`${what} write failed`));
        tx.onabort = () => reject(tx.error ?? new Error(`${what} write aborted`));
      });
    },
    async readModifyWrite<T>(body: (store: IDBObjectStore, done: (result: T) => void) => void): Promise<T> {
      const db = await open();
      return new Promise<T>((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        let result: T | undefined;
        tx.oncomplete = () => resolve(result as T);
        tx.onerror = () => reject(tx.error ?? new Error(`${what} update failed`));
        tx.onabort = () => reject(tx.error ?? new Error(`${what} update aborted`));
        body(tx.objectStore(STORE), (value) => { result = value; });
      });
    },
  };
}
