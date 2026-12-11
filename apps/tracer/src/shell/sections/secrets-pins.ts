// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What this device remembers about each vault it has opened, so a host cannot roll a vault back across a reload (#830, P1-3,
 * contracts/secrets.md §6).
 *
 * For each account and vault the device keeps two things, neither of them secret:
 * - the key binding the vault opened with (the SHA-256 the wrap names, authenticated when the module opens the wrap). A later
 *   open must name the same one, so a wrap of another key is refused;
 * - the highest generation seen. A later open refuses anything older, so a host that serves an old copy of a vault (to undo
 *   a change, or bring back a deleted secret) is caught even after the page reloads.
 *
 * Both only ever move one way: the binding is set once and never replaced, and the generation only rises. A raise that would
 * lower it keeps the higher one; a raise with another binding is refused and changes nothing.
 *
 * The device's own storage is IndexedDB, opened the way `canvas/themes/pictures.ts` opens its database. A device where it
 * cannot be opened (a private window that refuses it) gets a refusal from every call, and the source keeps vaults closed
 * rather than open them without the check.
 */

/** What the device remembers of one vault. */
export interface VaultPin {
  /** The key binding the vault opened with: 64 lowercase hex digits. */
  readonly binding: string;
  /** The highest generation this device has seen. */
  readonly generation: number;
}

/** The device's pins, per account and vault. Every call rejects when the device's storage cannot answer. */
export interface VaultPins {
  /** The pin of one vault, or undefined when this device has never opened it. */
  get(accountId: string, vaultId: string): Promise<VaultPin | undefined>;
  /**
   * Records that the vault was seen at `pin`. The generation only rises; the binding is kept from the first record, and a
   * record with another binding rejects without changing anything.
   */
  raise(accountId: string, vaultId: string, pin: VaultPin): Promise<void>;
}

/** The refusal when a vault comes back under another key binding than this device recorded. */
export class BindingChanged extends Error {
  /** A refusal; nothing was recorded. */
  constructor() { super("the vault's key binding is not the one this device recorded"); this.name = "BindingChanged"; }
}

/** The pin `next` makes of `current`: the higher generation, the first binding. Throws when the bindings differ. */
export function raised(current: VaultPin | undefined, next: VaultPin): VaultPin {
  if (!/^[0-9a-f]{64}$/.test(next.binding) || !Number.isSafeInteger(next.generation) || next.generation < 0) throw new Error("not a pin");
  if (!current) return { binding: next.binding, generation: next.generation };
  if (current.binding !== next.binding) throw new BindingChanged();
  return { binding: current.binding, generation: Math.max(current.generation, next.generation) };
}

/** The key one vault's pin is kept under: the account and the vault, so two accounts on one device never share a pin. */
const keyOf = (accountId: string, vaultId: string): string => `${accountId}|${vaultId}`;

/** Pins held in memory only: for tests, and as the shape the stored ones follow. */
export function createMemoryPins(): VaultPins & { readonly entries: ReadonlyMap<string, VaultPin> } {
  const entries = new Map<string, VaultPin>();
  return {
    entries,
    get: async (accountId, vaultId) => entries.get(keyOf(accountId, vaultId)),
    async raise(accountId, vaultId, pin) {
      const key = keyOf(accountId, vaultId);
      entries.set(key, raised(entries.get(key), pin));
    },
  };
}

/** The database and store names on the device. */
const DB = "infraternal-secrets-pins", STORE = "pins";
/** One stored row: the key and the pin. */
interface Row extends VaultPin { id: string }

/**
 * Pins kept in this device's IndexedDB. `factory` is the page's `indexedDB` unless a test passes its own.
 */
export function createIndexedDbPins(factory: IDBFactory = indexedDB): VaultPins {
  /** The open database, once it is ready; forgotten after a failure so the next call tries again. */
  let opened: Promise<IDBDatabase> | undefined;
  const db = (): Promise<IDBDatabase> => (opened ??= new Promise((resolve, reject) => {
    const request = factory.open(DB, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: "id" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => { opened = undefined; reject(request.error); };
  }));
  /** The answer of one request. */
  const done = <T>(request: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => { request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); });
  /** A pin read back from a row, refused when it is not one this file wrote. */
  const pinOf = (row: Row | undefined): VaultPin | undefined => (row ? raised(undefined, { binding: row.binding, generation: row.generation }) : undefined);
  return {
    async get(accountId, vaultId) {
      const store = (await db()).transaction(STORE, "readonly").objectStore(STORE);
      return pinOf(await done(store.get(keyOf(accountId, vaultId)) as IDBRequest<Row | undefined>));
    },
    async raise(accountId, vaultId, pin) {
      // Read and write in one transaction, so two tabs raising the same pin cannot lower it between them.
      const transaction = (await db()).transaction(STORE, "readwrite");
      const store = transaction.objectStore(STORE);
      const id = keyOf(accountId, vaultId);
      const next = raised(pinOf(await done(store.get(id) as IDBRequest<Row | undefined>)), pin);
      await done(store.put({ id, ...next } satisfies Row));
      await new Promise<void>((resolve, reject) => { transaction.oncomplete = () => resolve(); transaction.onerror = () => reject(transaction.error); transaction.onabort = () => reject(transaction.error); });
    },
  };
}
