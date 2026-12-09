// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the setup page shows and where "Open infraternal" goes, decided from the saved choice and the browser's grant
 * (#784).
 *
 * The browser APIs come in as `SetupApi`, so the decisions are tested with doubles (setup-view.test.ts) and never with
 * a process-wide module mock. Neither function rejects: any failure reading the choice or the grant means the person
 * sees the address form, never a blank card.
 */
import type { Deployment } from "./deployment";

/** The browser calls the setup page decides with. */
export interface SetupApi {
  /** The saved server choice, if any. */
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
