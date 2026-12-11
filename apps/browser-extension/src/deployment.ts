// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The one infraternal server this extension works with, chosen by the person at setup (#580, kayg 2026-12-08).
 *
 * One package works for any server. The first toolbar click opens the setup page (`setup.ts`), which suggests the
 * address of the tab the person was on, asks the browser for access to exactly that origin, and saves it here. Every
 * check that used to compare against a build-time address now compares against this saved one: the worker's sender
 * check, the content script's page check, the signed enrollment transcript and the host grant.
 *
 * The choice lives in the extension's own database (`extension-db.ts`, store `settings`), not in `storage.local`: content
 * scripts can write `storage.local`, and Firefox cannot close it to them, so a page that took over its content script
 * could otherwise point the extension at another server (#830, #801, docs/design/extension-auth.md Appendix C). A
 * content script asks the worker instead (`CHOICE_QUERY`), and hears only its own page's origin back.
 *
 * The logic lives in `deployment-store.ts`, which takes the browser's APIs as an argument so it is tested with plain
 * doubles; this file wires it to the real browser and exports one store per context.
 *
 * Invariants:
 * - Only an exact HTTPS origin is ever saved (`deploymentOrigin`): no path, no user info, no plain HTTP.
 * - The saved origin is a choice, not authority. Nothing works until the browser has also granted the host access for
 *   it, and the server still checks every request.
 * - Nothing reads `storage.local` for the choice after the one-time move out of it (`loadOrigin`).
 * - A database that will not open makes `readDeploymentStrict` reject: it is never read as "no server chosen" where
 *   that would write or delete anything, never falls back to `storage.local`, and nothing fresh is written over it.
 *   Only the read-only checks that fail closed (admitting a page port, answering a page's question, installing the
 *   bridge) use `readDeployment`, which answers "none" then, so they verify, sign and approve nothing.
 * - Changing the server forgets the old one completely (`forgetDeployment`): its grant, its page script and the link
 *   key, so nothing made for one server is ever offered to another.
 */
import { extension, exactPortGrants } from "./browser";
import { CACHE_CHANNEL, createDeploymentStore } from "./deployment-store";
export { parseServerAddress } from "./channel";
export type { Deployment } from "./deployment-store";

/** This context's store of the chosen server, over the real browser APIs. */
const store = createDeploymentStore({
  exactPortGrants,
  legacy: extension.storage.local,
  permissions: extension.permissions,
  scripting: extension.scripting,
  tabs: extension.tabs,
  runtime: extension.runtime,
  // Extension pages and workers have BroadcastChannel; it is scoped to the extension's origin.
  ...(typeof BroadcastChannel === "function" ? { cacheChannel: new BroadcastChannel(CACHE_CHANNEL) } : {}),
});

/** The deployment for an origin that already passed `deploymentOrigin`. */
export const deploymentFor = store.deploymentFor;
/** The chosen server; rejects when the database will not open. For anything that writes or deletes on "no server". */
export const readDeploymentStrict = store.readDeploymentStrict;
/** The chosen server, or undefined when none is chosen or the database will not open. For fail-closed checks only. */
export const readDeployment = store.readDeployment;
/** Drops this context's cached read of the choice. */
export const forgetCachedDeployment = store.forgetCachedDeployment;
/** Tells the worker the setup page changed the choice (`CHOICE_NOTICE`). */
export const announceChoice = store.announceChoice;
/** Saves the chosen server, after the browser granted its host access. */
export const saveDeployment = store.saveDeployment;
/** Removes the saved choice only, keeping a host grant the new choice shares. */
export const clearDeployment = store.clearDeployment;
/** Forgets a server: its choice, its page script and its host grant. */
export const forgetDeployment = store.forgetDeployment;
/** Puts the page bridge on the chosen server once its access is granted. */
export const ensureBridge = store.ensureBridge;
