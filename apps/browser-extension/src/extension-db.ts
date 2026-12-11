// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's own database: where every piece of trust-relevant extension state lives (#830, #801,
 * docs/design/extension-auth.md Appendix C).
 *
 * Why IndexedDB and not `storage.local`: a content script runs inside the page's origin, so the IndexedDB it can open
 * is the page's, never this one, while `storage.local` is shared with content scripts. Chromium can close
 * `storage.local` to them (`setAccessLevel`), but Firefox cannot, and a signature over a `storage.local` value would
 * need a key that has to be kept somewhere too. So the extension's origin is the boundary, and this file is its one
 * door.
 *
 * Use `transaction` from extension contexts only: the worker and extension pages such as the setup page. A content
 * script that called it would read and write the page's database instead.
 *
 * Invariants:
 * - Each call opens the database, runs one transaction, waits until it is committed and closes the handle, so an idle
 *   worker holds nothing open and an upgrade is never blocked for long by an old handle.
 * - A database that will not open, or whose open stays blocked by an older version (`OPEN_BLOCKED_MS`), rejects the
 *   call. Callers verify, sign and approve nothing then, never read the failure as "nothing stored", and never write
 *   fresh state in its place (Appendix C, fails closed).
 */

/** The database's name; it predates the second store, so it keeps the name it got when it held only the profile. */
const DB_NAME = "infraternal-browser-peer-composite";

/**
 * The schema version. 1 had only `profile`; 2 adds `settings`. An upgrade creates the stores that are missing and
 * never touches data already stored.
 */
const DB_VERSION = 2;

/**
 * The object stores, by what they hold:
 * - `profile`: the link key and its paused state (`profile.ts`), under the key "current".
 * - `settings`: small extension choices such as the chosen server (`deployment.ts`), each under its own key.
 */
export type ExtensionStore = "profile" | "settings";

/** The key of the chosen server's origin in the `settings` store (`deployment-store.ts`). */
export const CHOICE_KEY = "deployment";

/** The key of the one link key in the `profile` store (`profile-store.ts`). */
export const PROFILE_KEY = "current";

/** Every store this version of the extension expects, so an upgrade from any older version creates what is missing. */
const STORES: readonly ExtensionStore[] = ["profile", "settings"];

/**
 * How long an open may stay blocked before it fails: another context (an older worker, or a setup page from before an
 * update) holds the database open at an older version. Long enough for that context to close its handle at the next
 * `versionchange`, short enough that a caller fails closed instead of waiting with a page port open.
 */
export const OPEN_BLOCKED_MS = 5_000;

/**
 * Opens the database at the current version, creating any missing store. Rejects when the browser refuses it, or when
 * the open stays blocked for `OPEN_BLOCKED_MS`; a caller then fails closed as for any open error, never hangs.
 *
 * Every handle closes itself when another context asks for a newer version (`onversionchange`), so this extension's
 * own upgrade is never blocked by a handle of this extension for longer than one transaction.
 */
function openDatabase(): Promise<IDBDatabase> {
  return new Promise<IDBDatabase>((resolve, reject) => {
    const opening = indexedDB.open(DB_NAME, DB_VERSION);
    let deadline: ReturnType<typeof setTimeout> | undefined;
    let gaveUp = false;
    /** Stops the blocked-open deadline, once the open has an answer. */
    const settle = (): void => {
      if (deadline !== undefined) clearTimeout(deadline);
      deadline = undefined;
    };
    opening.onupgradeneeded = () => {
      for (const store of STORES) {
        if (!opening.result.objectStoreNames.contains(store)) opening.result.createObjectStore(store);
      }
    };
    opening.onblocked = () => {
      deadline ??= setTimeout(() => {
        gaveUp = true;
        reject(new DOMException("The extension's database stayed blocked by an older version", "TimeoutError"));
      }, OPEN_BLOCKED_MS);
    };
    opening.onsuccess = () => {
      settle();
      const db = opening.result;
      // The caller already failed closed: an open that finishes after the deadline is closed again, never used.
      if (gaveUp) { db.close(); return; }
      db.onversionchange = () => db.close();
      resolve(db);
    };
    opening.onerror = () => {
      settle();
      reject(opening.error ?? new Error("The extension's database did not open"));
    };
  });
}

/**
 * Runs one transaction on `store` and resolves with the result of the request `request` returns, once the transaction
 * has committed. Requests placed from that request's `onsuccess` (a read, then a write that depends on it) run in the
 * same transaction, so nothing else can slip in between them.
 *
 * An abort of `signal` aborts the transaction; nothing it wrote is kept. A database that will not open, or a
 * transaction that aborts, rejects.
 */
export function transaction<T>(
  store: ExtensionStore,
  mode: IDBTransactionMode,
  request: (store: IDBObjectStore) => IDBRequest<T>,
  signal?: AbortSignal,
): Promise<T> {
  return transactionAcross([store], mode, (tx) => request(tx.objectStore(store)), signal);
}

/**
 * Runs one transaction over several `stores`, for a change that must be seen whole or not at all: the new chosen server
 * and the removal of the old server's link key (#801). `request` gets the transaction and reaches each store through
 * `tx.objectStore`; otherwise it behaves exactly as `transaction`. Any request that fails aborts the whole transaction,
 * and an abort undoes its writes in every store.
 */
export async function transactionAcross<T>(
  stores: readonly ExtensionStore[],
  mode: IDBTransactionMode,
  request: (tx: IDBTransaction) => IDBRequest<T>,
  signal?: AbortSignal,
): Promise<T> {
  const db = await openDatabase();
  try {
    signal?.throwIfAborted();
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(stores, mode);
      const operation = request(tx);
      const abort = () => {
        // A completed transaction is final. Its completion callback removes this listener.
        try { tx.abort(); } catch { /* already finished */ }
      };
      signal?.addEventListener("abort", abort, { once: true });
      tx.oncomplete = () => {
        signal?.removeEventListener("abort", abort);
        resolve(operation.result);
      };
      tx.onabort = () => {
        signal?.removeEventListener("abort", abort);
        reject(tx.error ?? signal?.reason ?? new DOMException("The transaction was aborted", "AbortError"));
      };
    });
  } finally {
    db.close();
  }
}
