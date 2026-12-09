// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the privileged-access consent (windows/access-level.on-demand.ts, #215, D286) needs from an instance: whether the
 * infraternal agent on a machine already has full access, how this person can become privileged there (sudo, doas, or only
 * the root password), and a try with a secret. The signed-in product supplies it from `sessions/privilege-live.on-demand.ts`
 * over the server's `/remote/hosts/privilege/*` endpoints (#399, #824); where it is absent nothing about privileges is drawn.
 *
 * `host` is whatever key the caller uses for a machine (the product passes the server's host id); `nameOf` turns it into the
 * name people read.
 */

/** How this person becomes privileged on a machine: their own sudo or doas password, or only the root password (su). */
export type Method = "sudo" | "doas" | "root";

/** How a machine answers "can this person become privileged here?". */
export interface Probe {
  method: Method;
  /** Sudo is installed but this person may not use it: the root password is asked directly. */
  denied: boolean;
  reachable: boolean;
  /** sudo needs no password here: the person only consents and confirms (D139), no field is shown. */
  passwordless?: boolean;
  /** This machine can't be raised from here; the sentence says why and what to do instead. */
  refusal?: string;
}

/**
 * The result of a try. `wrong`, `timeout` and `offline` have their own wording in the pane; `refused` carries the sentence the
 * person reads (the two-try wait, open terminals, a dismissed passkey, a rolled-back install, and so on).
 */
export type Outcome =
  | { ok: true }
  | { ok: false; reason: "wrong" | "timeout" | "offline" }
  | { ok: false; reason: "refused"; message: string };

/** Where a running upgrade is, for the progress line. */
export type Stage = "checking" | "installing" | "starting" | "handover";

/** What an instance must provide for the privileged-access consent. See each member. */
export interface PrivilegeService {
  /** Machines the person has selected together with this one (bulk consent), otherwise just this one. */
  selection(host: string): string[];
  /** Those of the selection that allow sudo ("apply to all N hosts that allow sudo"). */
  sudoHosts(host: string): string[];
  /** The infraternal agent on the machine already runs with full access. */
  isFull(host: string): boolean;
  /** The name people read for `host`. Absent: `host` is the name. */
  nameOf?(host: string): string;
  /** Asks the machine how this person becomes privileged there. */
  probe(host: string): Promise<Probe>;
  /**
   * Gets a try ready while the person types (the server's attempt, the one-use seal key and the passkey request), so the passkey
   * prompt can open straight from the person's tap. Resolves with the reason when the machine can't go on now (open
   * terminals, the two-try wait), so the pane says so before a password is typed. Optional; `attempt` works without it.
   */
  prepare?(host: string): Promise<Outcome | undefined>;
  /** The pane closed without a try: give back what `prepare` reserved. */
  release?(host: string): void;
  /**
   * Tries to give the infraternal agent on `host` full access with this secret (empty for passwordless sudo). The secret is
   * used for this call only: implementations must not keep, log or put it in argv. Resolves once the machine runs with full
   * access, or with why not; `stage` reports progress on the way. Aborting `signal` (the pane closed) stops following the
   * upgrade: the host carries on by itself and the host list reports the result; the promise then resolves as a timeout.
   */
  attempt(host: string, method: Method, secret: string, stage?: (stage: Stage) => void, signal?: AbortSignal): Promise<Outcome>;
  /** Called when any machine's level changes (the row repaints). Returns the remover. */
  onChange(listener: () => void): () => void;
}
