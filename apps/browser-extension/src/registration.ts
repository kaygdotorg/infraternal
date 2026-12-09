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
 * Wraps an async job so calls run one after another in this context, each starting only when the previous one ended.
 * A later call therefore always sees the state the earlier calls left, and its result is the one that stays.
 */
export function serialized<T>(job: () => Promise<T>): () => Promise<T> {
  let tail: Promise<unknown> = Promise.resolve();
  return () => {
    const run = tail.then(job, job);
    tail = run.catch(() => undefined);
    return run;
  };
}
