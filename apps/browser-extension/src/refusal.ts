// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Why a private terminal could not open, as one short word from a fixed list (#893, D422 as amended, D491).
 *
 * The same list travels the whole extension route: the worker reads it from the server's lease answer
 * (`opener.ts`), the peer carries it in its `closed` event (`peer.ts`), the content script passes it to the page
 * (`content-bridge.ts`), the page's socket reports it as its close reason (`tab.ts`), and the tracer turns it into a
 * typed refusal (`apps/tracer/src/browser-extension-terminal.ts` `MeshRefused`). The page's own mesh peer uses the
 * same words.
 *
 * Anything that is not on the list reads `unavailable`, so server text never reaches the window's copy, and a new
 * word the server learns later is treated as a temporary failure until this list learns it too.
 */

/**
 * Every reason a private terminal open can give, in one list:
 * - `session_gone`: the terminal ended on the device; the window offers a new shell.
 * - `account_unconfirmed`: the session predates recorded accounts, so access can't be confirmed; open a new one.
 * - `permission`: the device's rules don't allow this account.
 * - `no_private_route`: the device can't serve private terminals yet (an embedded or older device).
 * - `unverified`: this browser can't confirm the device's key against its own roster, so it opens nothing.
 * - `unavailable`: anything temporary, and anything not on this list; the window retries with backoff.
 * - `host_memory_low`, `no_systemd`, `no_login`, `resource_unavailable`: the device refused to start the shell.
 */
export const MESH_REFUSAL_REASONS = [
  "session_gone",
  "account_unconfirmed",
  "permission",
  "no_private_route",
  "unverified",
  "unavailable",
  "host_memory_low",
  "no_systemd",
  "no_login",
  "resource_unavailable",
] as const;

/** One reason from {@link MESH_REFUSAL_REASONS}. */
export type MeshRefusalReason = (typeof MESH_REFUSAL_REASONS)[number];

/** The list as a set, for the check in {@link readRefusalReason}. */
const KNOWN: ReadonlySet<string> = new Set(MESH_REFUSAL_REASONS);

/**
 * Read an untrusted reason word into the list. `links_full` (the device holds as many private links as it can), any
 * other unknown word, and anything that isn't a string all read `unavailable`.
 */
export function readRefusalReason(value: unknown): MeshRefusalReason {
  return typeof value === "string" && KNOWN.has(value) ? value as MeshRefusalReason : "unavailable";
}

/**
 * A terminal open that ended with a known reason, thrown inside the extension's worker. `peer.ts` reads its
 * `reason` into the `closed` event; any other error closes the port as `unavailable`.
 */
export class OpenRefused extends Error {
  /** The reason the tab will see. */
  readonly reason: MeshRefusalReason;

  /** Refuse for `reason`, keeping the underlying error as `cause` for debugging only. */
  constructor(reason: MeshRefusalReason, cause?: unknown) {
    super(`Private terminal open refused (${reason})`, cause === undefined ? undefined : { cause });
    this.name = "OpenRefused";
    this.reason = reason;
  }
}
