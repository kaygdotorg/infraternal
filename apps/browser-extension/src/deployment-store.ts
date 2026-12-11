// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Where the chosen server is kept, and every read and write of it (#580, #830, #801). `deployment.ts` wires this to the
 * browser; this file takes the browser's APIs as an argument (`DeploymentApi`), so its tests use plain doubles and no
 * process-wide module mock that would leak into other spec files run in the same process.
 *
 * The choice lives in the extension's own database (`extension-db.ts`, store `settings`), not in `storage.local`: content
 * scripts can write `storage.local`, and Firefox cannot close it to them, so a page that took over its content script
 * could otherwise point the extension at another server (docs/design/extension-auth.md Appendix C).
 *
 * Invariants:
 * - Nothing reads `storage.local` for the choice after the one-time move out of it (`loadOrigin`), and the move takes
 *   an old value only if the browser still holds its host grant.
 * - A database that will not open makes `readDeploymentStrict` reject; it is never read as "nothing chosen" where that
 *   would write or delete anything. `readDeployment` answers "none" then, for read-only checks that fail closed.
 * - Forgetting a server removes its choice, page script and grant (`forgetChoice`), even when the store fails.
 * - The link key belongs to one server (#801, `profile-store.ts`). Every write that changes or removes the chosen origin
 *   also removes the link key, in the same transaction over `settings` and `profile` (`changeChoice`), so no context
 *   ever reads a new choice next to the old server's key. Saving the origin already chosen keeps the key.
 */
import { EXTENSION_CHANNEL, CHOICE_NOTICE, deploymentOrigin, hostPattern } from "./channel";
import { CHOICE_KEY, PROFILE_KEY, transaction, transactionAcross } from "./extension-db";
import { exclusive, forgetChoice, syncBridgeScript, type ScriptRegistry } from "./registration";

/** The key of the chosen origin, both in the `settings` store and in the old `storage.local` home it migrates from. */
const KEY = CHOICE_KEY;

/**
 * The key of the "migration done" mark in the `settings` store. Once it is set, `storage.local` is never read again,
 * so a value a content script writes there later (or after the choice is forgotten) is never taken as a choice.
 */
const MIGRATED = "deployment-migrated";

/**
 * The name of the channel on which extension contexts tell each other "the choice was written, read it again". A
 * BroadcastChannel is scoped to its origin: only the worker and extension pages share this one, never a content script,
 * which runs in the page's origin. It only drops a cached read; the worker's reaction to a change (closing ports and
 * dropping the link key) comes from `CHOICE_NOTICE`, which also wakes a sleeping worker.
 */
export const CACHE_CHANNEL = "infraternal-deployment";

/** A chosen server: its exact origin and the browser host grant that covers it. */
export interface Deployment {
  readonly origin: string;
  readonly grant: { readonly origins: string[] };
}

/** The browser APIs the store uses. `deployment.ts` passes the real ones; tests pass doubles. */
export interface DeploymentApi {
  /** Chromium can limit a host grant to one port; Firefox grants a host across ports (`hostPattern`). */
  readonly exactPortGrants: boolean;
  /** The old home of the choice (`storage.local`), read and cleared once by the move out of it. */
  readonly legacy: {
    get(key: string): Promise<Record<string, unknown>>;
    remove(key: string): Promise<void>;
  };
  /** The browser's host grants. */
  readonly permissions: {
    contains(details: { origins: string[] }): Promise<boolean>;
    remove(details: { origins: string[] }): Promise<boolean>;
  };
  /** Registering the page script, and running it once in a tab that is already open. */
  readonly scripting: ScriptRegistry & {
    executeScript(details: { target: { tabId: number }; files: string[] }): Promise<unknown>;
  };
  /** Finding the chosen server's open tabs. */
  readonly tabs: { query(details: { url: string[] }): Promise<{ id?: number; incognito?: boolean }[]> };
  /** Opening the notice port to the worker (`announceChoice`). */
  readonly runtime: { connect(details: { name: string }): { disconnect(): void } };
  /** The channel other extension contexts drop their cached read on (`CACHE_CHANNEL`); none in tests. */
  readonly cacheChannel?: { postMessage(message: unknown): void; addEventListener(type: "message", listener: () => void): void };
}

/** Everything a context does with the chosen server. See each member's documentation inside `createDeploymentStore`. */
export type DeploymentStore = ReturnType<typeof createDeploymentStore>;

/**
 * Makes the chosen-server store for one context (the worker or the setup page) over `api`. Each store keeps its own
 * cached read; stores in other contexts learn of a write through `api.cacheChannel`.
 */
export function createDeploymentStore(api: DeploymentApi) {
  /**
   * Saving, forgetting and installing the bridge each take an exclusive turn, in this context and (with Web Locks)
   * against the setup page and the worker alike, so none of them acts on a choice another one is changing.
   */
  const inTurn = exclusive("infraternal-deployment");

  /** A stored value as a server, or undefined when none is saved or the value is damaged. */
  function storedDeployment(value: unknown): Deployment | undefined {
    if (typeof value !== "string") return undefined;
    try { return deploymentFor(deploymentOrigin(value)); } catch { return undefined; }
  }

  /** The deployment for an origin that already passed `deploymentOrigin`. */
  function deploymentFor(origin: string): Deployment {
    return { origin, grant: { origins: [hostPattern(origin, api.exactPortGrants)] } };
  }

  /**
   * Reads the chosen origin from the extension's database, moving a choice made by an older version out of
   * `storage.local` the first time (#830, extension-auth.md Appendix C).
   *
   * The move happens once per install: in one transaction it keeps a value already in the database (that always wins),
   * otherwise takes the old value if it is a valid origin whose host grant the browser still holds, and sets the
   * `MIGRATED` mark either way. Only then is the old key removed. From the mark on, `storage.local` is not read again.
   *
   * Rejects when the database will not open or the transaction fails. It never falls back to `storage.local` then, and
   * it writes nothing.
   */
  async function loadOrigin(): Promise<unknown> {
    // One transaction for the usual case: the mark, then the value.
    let saved: unknown;
    const migrated = await transaction("settings", "readonly", (store) => {
      const mark = store.get(MIGRATED);
      mark.onsuccess = () => {
        if (mark.result !== true) return;
        const value = store.get(KEY);
        value.onsuccess = () => { saved = value.result; };
      };
      return mark;
    });
    if (migrated === true) return saved;
    // Not migrated yet. Read the old home first: the database transaction must not wait on another API, or it commits.
    const legacy = await api.legacy.get(KEY).then((items) => items[KEY], () => undefined);
    // A content script could have planted any origin there before this update. Only an origin the person really allowed
    // (the browser still holds its host grant) was their choice; anything else is dropped, so the setup page never offers
    // a planted server for a grant. Asked before the transaction, for the same reason as the read above.
    const candidate = storedDeployment(legacy);
    const old = candidate && await api.permissions.contains(candidate.grant).catch(() => false) ? candidate : undefined;
    let origin: unknown;
    await transaction("settings", "readwrite", (store) => {
      const current = store.get(KEY);
      current.onsuccess = () => {
        origin = current.result;
        if (origin === undefined && old) { origin = old.origin; store.put(old.origin, KEY); }
        store.put(true, MIGRATED);
      };
      return current;
    });
    // Committed. A stale old value goes whether or not it was taken; failing to remove it only leaves junk nobody reads.
    if (legacy !== undefined) await api.legacy.remove(KEY).catch(() => {});
    return origin;
  }

  /** The worker keeps the last read in memory so a terminal port is admitted without a storage round trip. */
  let cached: Promise<Deployment | undefined> | undefined;

  /**
   * The chosen server, or undefined before setup; rejects when the extension's database will not open (or its read
   * fails). A damaged value reads as "not chosen".
   *
   * Use it wherever "no server" would lead to a write or a delete: the setup page and the worker's reaction to a changed
   * choice. Appendix C says an open error is never read as empty, because acting on "empty" would write fresh state over
   * the store, or drop the link key over a failure that may pass. A failed read is not cached: the next call tries again.
   */
  function readDeploymentStrict(): Promise<Deployment | undefined> {
    if (cached) return cached;
    const read = loadOrigin().then(storedDeployment);
    cached = read;
    read.catch(() => { if (cached === read) cached = undefined; });
    return read;
  }

  /**
   * The chosen server, or undefined before setup or when the database will not open.
   *
   * For read-only checks that fail closed: admitting a page port, answering a page's question about the choice, and
   * putting the bridge in place. There, "no server" means "verify, sign and approve nothing", which is the right answer
   * for a store that failed too (Appendix C). Anything that writes or deletes on "no server" uses `readDeploymentStrict`.
   */
  function readDeployment(): Promise<Deployment | undefined> {
    return readDeploymentStrict().catch(() => undefined);
  }

  /**
   * Drops this context's cached read, so the next `readDeployment` or `readDeploymentStrict` asks the database again. The
   * worker calls it when an extension page says the choice changed (`CHOICE_NOTICE`).
   */
  function forgetCachedDeployment(): void {
    cached = undefined;
  }

  /** The cache channel of this context (`CACHE_CHANNEL`), when the caller gave one. */
  const cacheChannel = api.cacheChannel;
  // Another extension context wrote the choice: read it again next time.
  cacheChannel?.addEventListener("message", () => { cached = undefined; });

  /** Tells the other extension contexts that the choice was written, so none of them keeps an old cached read. */
  function choiceWritten(): void {
    cacheChannel?.postMessage("changed");
  }

  /**
   * Tells the worker that the setup page changed the chosen server, so it closes the old server's ports, drops the link
   * key and installs the bridge for the new choice. A port is used because opening one wakes a sleeping worker. The
   * worker reads the choice from the database itself; the notice carries nothing it would have to trust.
   */
  function announceChoice(): void {
    api.runtime.connect({ name: CHOICE_NOTICE }).disconnect();
  }

  /**
   * Sets the chosen origin to `origin`, or removes it when `origin` is undefined, and in the same transaction removes the
   * link key, unless the stored origin already is `origin` (#801, Neon). One transaction over both stores, so a reader
   * sees either the old origin with its key or the new origin with none, never the new origin with the old key, and an
   * abort (a refused write, a failed delete) leaves both as they were.
   */
  function changeChoice(origin: string | undefined): Promise<unknown> {
    return transactionAcross(["settings", "profile"], "readwrite", (tx) => {
      const settings = tx.objectStore("settings");
      const current = settings.get(KEY);
      current.onsuccess = () => {
        if (origin !== undefined && current.result === origin) return;
        if (origin === undefined) settings.delete(KEY);
        else settings.put(origin, KEY);
        tx.objectStore("profile").delete(PROFILE_KEY);
      };
      return current;
    });
  }

  /**
   * Saves the chosen server. Call only after the browser granted its host access. A different server than the one
   * stored removes the link key in the same transaction (`changeChoice`); the same server again keeps it.
   */
  function saveDeployment(origin: string): Promise<Deployment> {
    const deployment = deploymentFor(deploymentOrigin(origin));
    return inTurn(async () => {
      try {
        await changeChoice(deployment.origin);
      } catch (error) {
        cached = undefined;
        throw error;
      }
      cached = Promise.resolve(deployment);
      choiceWritten();
      return deployment;
    });
  }

  /**
   * Removes the saved choice and the link key, in one transaction (`changeChoice`), but no grant and no page script. For
   * a switch between two servers that share one host grant (Firefox grants a host across ports), where the grant and
   * the script must stay for the new choice.
   */
  function clearDeployment(): Promise<void> {
    return inTurn(async () => {
      try {
        await changeChoice(undefined);
      } finally {
        cached = undefined;
        choiceWritten();
      }
    });
  }

  /**
   * The saved choice as `forgetChoice` sees it: a key/value view of the database's `settings` store. Removing the choice
   * removes the link key with it (`changeChoice`), so a server forgotten and later chosen again never gets its old key
   * back.
   */
  const choiceStore = {
    get: async (key: string): Promise<Record<string, unknown>> => ({ [key]: await transaction("settings", "readonly", (store) => store.get(key)) }),
    remove: async (_key: string): Promise<void> => { await changeChoice(undefined); },
  };

  /**
   * Forgets a server: the saved choice, the page script registered for it and its host grant, but nothing a newer choice
   * saved meanwhile needs (`forgetChoice`). Removing the choice removes the link key in the same transaction
   * (`choiceStore`); when a newer choice replaced it, neither is touched.
   */
  function forgetDeployment(deployment: Deployment): Promise<void> {
    return inTurn(async () => {
      try {
        await forgetChoice({ scripting: api.scripting, permissions: api.permissions, storage: choiceStore },
          EXTENSION_CHANNEL, KEY, deployment, storedDeployment);
      } finally {
        // Read the database again next time, whatever it holds now: a resolved "none" here could hide a newer choice.
        cached = undefined;
        choiceWritten();
      }
    });
  }

  /**
   * Make the page bridge present on the chosen server once the person has granted access, however they granted it.
   *
   * Two things are needed, and both are idempotent, so the worker and the setup page may both call it:
   * 1. The registered content script, with exactly this server's patterns, so every later load of its pages gets the
   *    bridge. A registration left for an earlier server is replaced (`syncBridgeScript`).
   * 2. The same script run once in tabs that are already open: a registered script only reaches documents that load
   *    after it is registered, so without this an open infraternal tab kept saying "Not found" until it was reloaded.
   *    The content script itself refuses to install twice in one document.
   *
   * Access can arrive from the setup page, from the browser's own site-access menu, or be left over from an earlier
   * session, so this runs on each of those paths. Returns the deployment when access is granted.
   */
  const ensureBridge = (): Promise<Deployment | undefined> => inTurn(ensureBridgeNow);

  /**
   * One `ensureBridge` run. Runs take the exclusive turn: switching servers wakes several handlers (access granted,
   * choice changed) and each run reads the choice when it starts, so the last run, started after the change, decides.
   */
  async function ensureBridgeNow(): Promise<Deployment | undefined> {
    const deployment = await readDeployment();
    if (!deployment || !(await api.permissions.contains(deployment.grant))) return undefined;
    await syncBridgeScript(api.scripting, EXTENSION_CHANNEL, deployment.grant.origins);
    // The host grant alone lets the extension see and script these tabs; no "tabs" permission is needed.
    const open = await api.tabs.query({ url: deployment.grant.origins });
    await Promise.all(open.map(async (tab) => {
      if (tab.id === undefined || tab.incognito) return;
      // A tab that is still loading, discarded, or showing an error page refuses; its next load gets the registered script.
      await api.scripting.executeScript({ target: { tabId: tab.id }, files: ["content.js"] }).catch(() => {});
    }));
    return deployment;
  }

  return {
    deploymentFor, readDeployment, readDeploymentStrict, forgetCachedDeployment, announceChoice, saveDeployment,
    clearDeployment, forgetDeployment, ensureBridge,
  };
}
