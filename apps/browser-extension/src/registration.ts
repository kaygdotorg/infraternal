// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Keeping the page script registered for exactly the chosen server (#580, review of JEXT2).
 *
 * The worker and the setup page can both register the bridge's content script, and they can do it for different
 * servers at almost the same moment: switching from server A to server B grants B's access, which wakes the worker's
 * "access granted" handler while it may still read A as the choice. A registration that only checks "is our script id
 * there" then keeps A's patterns forever and B's pages never get the bridge. So the registration is compared by its
 * patterns, and replaced when they differ.
 *
 * Forgetting a server (`forgetChoice`) lives here for the same reason: it must not undo a newer choice that another
 * context saved while it ran (Neon review of jext-perm2, P2-1). Saving, forgetting and installing the bridge all run in
 * one exclusive turn (`exclusive`), across the worker and the setup page.
 *
 * This file has no browser globals: it takes the scripting API as an argument, so the tests drive it with a stand-in.
 */

/** The part of the browser's scripting API this file uses. */
export interface ScriptRegistry {
  getRegisteredContentScripts(filter: { ids: string[] }): Promise<unknown[]>;
  unregisterContentScripts(filter: { ids: string[] }): Promise<void>;
  registerContentScripts(scripts: { id: string; matches: string[]; js: string[]; runAt: "document_start" }[]): Promise<void>;
}

/** The patterns a registered script entry matches, or undefined for an entry that is not shaped like one. */
function matchesOf(entry: unknown): string[] | undefined {
  const matches = (entry as { matches?: unknown } | undefined)?.matches;
  return Array.isArray(matches) && matches.every((m) => typeof m === "string") ? matches as string[] : undefined;
}

/** Whether two pattern lists hold the same patterns, in any order. */
function samePatterns(a: readonly string[], b: readonly string[]): boolean {
  const left = [...a].sort();
  const right = [...b].sort();
  return left.length === right.length && left.every((pattern, i) => pattern === right[i]);
}

/** What is registered under `id` now: nothing, exactly `matches`, or something else. */
async function registeredAs(scripting: ScriptRegistry, id: string, matches: readonly string[]): Promise<"none" | "same" | "other"> {
  const [entry] = await scripting.getRegisteredContentScripts({ ids: [id] });
  if (entry === undefined) return "none";
  const current = matchesOf(entry);
  return current && samePatterns(current, matches) ? "same" : "other";
}

/**
 * Makes the script `id` registered with exactly `matches` (running `content.js` at document start).
 *
 * - Already registered with these patterns: nothing changes.
 * - Registered with other patterns (an earlier server): it is removed and registered again for these.
 * - The browser refuses a registration while another context is writing the same id: wait briefly and look again; it
 *   is only an error if, after about half a second, the right registration still does not exist.
 */
export async function syncBridgeScript(
  scripting: ScriptRegistry, id: string, matches: readonly string[],
  wait: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
): Promise<void> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 11; attempt++) {
    const now = await registeredAs(scripting, id, matches);
    if (now === "same") return;
    try {
      if (now === "other") await scripting.unregisterContentScripts({ ids: [id] });
      await scripting.registerContentScripts([{ id, matches: [...matches], js: ["content.js"], runAt: "document_start" }]);
      return;
    } catch (error) {
      lastError = error;
      await wait(50);
    }
  }
  throw lastError;
}

/**
 * The parts of the browser `forgetChoice` uses. `storage` is the extension's own store of the choice (the database's
 * `settings` store, never `storage.local`, which content scripts can write: #830, extension-auth.md Appendix C).
 */
export interface ForgetApi {
  readonly scripting: ScriptRegistry;
  readonly permissions: { remove(permissions: { origins: string[] }): Promise<boolean> };
  readonly storage: { get(key: string): Promise<Record<string, unknown>>; remove(key: string): Promise<void> };
}

/** A server as `forgetChoice` sees it: its origin and the host grant that covers it. */
export interface Chosen {
  readonly origin: string;
  readonly grant: { readonly origins: string[] };
}

/**
 * Forgets the server `forget`: its saved choice under `key`, its page script `id` and its host grant. Run it inside the
 * exclusive turn. It reads the stored choice again first (`read` turns the stored value into a server, or undefined),
 * because a newer choice may have been saved since the caller decided:
 *
 * - The choice is still `forget` or none: the key goes first, so every context sees "no server" before the access
 *   goes; then the script and the grant.
 * - The key cannot be removed (the store failed): the script and the grant still go, and then the error is thrown.
 * - Another server is chosen now: its key stays. The script goes only while it is still registered for `forget`, and
 *   the grant goes only when the newer server does not need the very same grant (Firefox grants one host for every
 *   port, so `https://a:1` and `https://a:2` share it).
 */
export async function forgetChoice(api: ForgetApi, id: string, key: string, forget: Chosen, read: (stored: unknown) => Chosen | undefined): Promise<void> {
  const now = read((await api.storage.get(key).catch(() => ({} as Record<string, unknown>)))[key]);
  const replaced = now !== undefined && now.origin !== forget.origin;
  // A store that fails to remove the key must not keep the access: the grant and the script still go, then the error
  // is reported. With the grant gone, a key left behind admits nothing.
  let failed: { error: unknown } | undefined;
  if (!replaced) await api.storage.remove(key).catch((error: unknown) => { failed = { error }; });
  if (!(replaced && samePatterns(now.grant.origins, forget.grant.origins))) {
    const script = replaced ? await registeredAs(api.scripting, id, forget.grant.origins).catch(() => "other" as const) : "same";
    if (script === "same") await api.scripting.unregisterContentScripts({ ids: [id] }).catch(() => {});
    await api.permissions.remove({ origins: [...forget.grant.origins] }).catch(() => false);
  }
  if (failed) throw failed.error;
}

/** The Web Locks API, where the context has it (extension pages and workers in current browsers do). */
interface LockManager { request<T>(name: string, callback: () => Promise<T>): Promise<T> }

/**
 * Returns a runner that gives each job an exclusive turn: one after another in this context, and, where the browser
 * has Web Locks, also against every other context of this extension holding the lock `name` (the setup page and the
 * worker are separate contexts that both change the choice). Without Web Locks it still orders this context's jobs.
 * A job must not wait for another job of the same runner: that would wait forever.
 */
export function exclusive(name: string, locks: LockManager | undefined = (globalThis as { navigator?: { locks?: LockManager } }).navigator?.locks): <T>(job: () => Promise<T>) => Promise<T> {
  let tail: Promise<unknown> = Promise.resolve();
  return <T>(job: () => Promise<T>): Promise<T> => {
    const held = (): Promise<T> => locks ? locks.request(name, job) : job();
    const run = tail.then(held, held);
    tail = run.catch(() => undefined);
    return run;
  };
}
