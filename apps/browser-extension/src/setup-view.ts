// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the setup page shows and where "Open infraternal" goes, decided from the saved choice and the browser's grant
 * (#784).
 *
 * The browser APIs come in as `SetupApi` and `ChoiceApi`, so the decisions are tested with doubles (setup-view.test.ts)
 * and never with a process-wide module mock. `connectedServer` and `openTarget` never reject: any failure reading the
 * choice or the grant means the person sees the address form, never a blank card.
 *
 * The extension's database can fail to open. Appendix C of docs/design/extension-auth.md says that is never read as
 * "nothing chosen": the page then says the storage could not be opened (`STORAGE_ERROR`), never offers the Connected
 * view, and a press of the button writes nothing and tells the worker nothing (`applyChoice`).
 */
import type { Deployment } from "./deployment";

/** What the page says when the extension's database cannot be opened: nothing is shown as chosen, nothing changes. */
export const STORAGE_ERROR = "The extension's storage could not be opened. Nothing was changed.";

/** The browser calls the setup page decides with. */
export interface SetupApi {
  /** The saved server choice, if any. Rejects when the extension's database cannot be opened. */
  read(): Promise<Deployment | undefined>;
  /** Whether the browser still grants the extension access to that server. */
  allowed(chosen: Deployment): Promise<boolean>;
  /** Puts the page bridge on the chosen server, so the page about to open finds the extension. */
  bridge(): Promise<unknown>;
}

/**
 * The server this browser is connected to: chosen, still allowed, and the same as `suggested` (the address the
 * toolbar passed in) when one was passed. `undefined` means show the form, including when reading either fails.
 */
export async function connectedServer(api: SetupApi, suggested = ""): Promise<Deployment | undefined> {
  try {
    const chosen = await api.read();
    if (!chosen || (suggested && suggested !== chosen.origin)) return undefined;
    return await api.allowed(chosen) ? chosen : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Where "Open infraternal" goes, decided at the press, not at page load: the choice or the grant may have changed in
 * another tab since. `undefined` means the pairing is gone and the form should come back. The bridge is put in place
 * before the address is returned, as the address form does; when that fails the page still opens, and finds the
 * extension once the worker registers the bridge itself.
 */
export async function openTarget(api: SetupApi): Promise<string | undefined> {
  const chosen = await connectedServer(api);
  if (!chosen) return undefined;
  await api.bridge().catch(() => undefined);
  return new URL("/?browser-extension", chosen.origin).href;
}

/**
 * What the page says about the current choice: none yet, chosen but not allowed, allowed, or the storage error. Never
 * rejects; a grant check that fails reads as "not allowed".
 */
export type ChoiceStatus =
  | { readonly kind: "none" }
  | { readonly kind: "storage-error" }
  | { readonly kind: "chosen" | "allowed"; readonly origin: string };

/** Reads the choice and its grant for the "which server" line. A database that will not open is its own answer. */
export async function choiceStatus(api: SetupApi): Promise<ChoiceStatus> {
  let chosen: Deployment | undefined;
  try { chosen = await api.read(); } catch { return { kind: "storage-error" }; }
  if (!chosen) return { kind: "none" };
  const allowed = await api.allowed(chosen).catch(() => false);
  return { kind: allowed ? "allowed" : "chosen", origin: chosen.origin };
}

/** The writes a press of "Allow and open" may make, once the browser has allowed the new server. */
export interface ChoiceApi {
  /** The saved choice, read strictly: rejects when the extension's database cannot be opened. */
  read(): Promise<Deployment | undefined>;
  /** Removes the saved choice only, keeping a grant and a script the new choice shares. */
  clear(): Promise<void>;
  /** Forgets the old server completely: choice, page script and grant. */
  forget(before: Deployment): Promise<void>;
  /** Saves the new choice. */
  save(origin: string): Promise<unknown>;
  /** Tells the worker the choice changed. */
  announce(): void;
}

/**
 * Makes `wanted` the chosen server, after the browser allowed it. Returns "same" when it already was (nothing is
 * written and the worker is not told, so the link stays) and "changed" otherwise.
 *
 * The current choice is read strictly first. If the database will not open, this returns "storage-error" before
 * anything is written or announced: no fresh state goes over a store that failed (Appendix C), and the worker keeps
 * the link key. Once a write has started, the worker is told whatever happened, so it reads the choice again; a write
 * that fails after that rejects.
 */
export async function applyChoice(api: ChoiceApi, wanted: Deployment): Promise<"same" | "changed" | "storage-error"> {
  let before: Deployment | undefined;
  try { before = await api.read(); } catch { return "storage-error"; }
  if (before?.origin === wanted.origin) return "same";
  try {
    if (before) {
      // Keep a grant the new choice still needs (Firefox grants one host across ports).
      if (before.grant.origins[0] === wanted.grant.origins[0]) await api.clear();
      else await api.forget(before);
    }
    await api.save(wanted.origin);
  } finally {
    api.announce();
  }
  return "changed";
}
