// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The one infraternal server this extension works with, chosen by the person at setup (#580, kayg 2026-12-08).
 *
 * One package works for any server. The first toolbar click opens the setup page (`setup.ts`), which suggests the
 * address of the tab the person was on, asks the browser for access to exactly that origin, and saves it here. Every
 * check that used to compare against a build-time address now compares against this saved one: the worker's sender
 * check, the content script's page check, the signed enrollment transcript and the host grant.
 *
 * Invariants:
 * - Only an exact HTTPS origin is ever saved (`deploymentOrigin`): no path, no user info, no plain HTTP.
 * - The saved origin is a choice, not authority. Nothing works until the browser has also granted the host access for
 *   it, and the server still checks every request.
 * - Changing the server forgets the old one completely (`forgetDeployment`): its grant, its page script and the link
 *   key, so nothing made for one server is ever offered to another.
 */
import { extension, exactPortGrants } from "./browser";
import { EXTENSION_CHANNEL, deploymentOrigin, hostPattern } from "./channel";
export { parseServerAddress } from "./channel";

/** The storage key of the chosen origin. */
const KEY = "deployment";

/** A chosen server: its exact origin and the browser host grant that covers it. */
export interface Deployment {
  readonly origin: string;
  readonly grant: { readonly origins: string[] };
}

/** The deployment for an origin that already passed `deploymentOrigin`. */
export function deploymentFor(origin: string): Deployment {
  return { origin, grant: { origins: [hostPattern(origin, exactPortGrants)] } };
}

/** The worker keeps the last read in memory so a terminal port is admitted without a storage round trip. */
let cached: Promise<Deployment | undefined> | undefined;

/** The chosen server, or undefined before setup. A damaged value reads as "not chosen". */
export function readDeployment(): Promise<Deployment | undefined> {
  cached ??= extension.storage.local.get(KEY).then((items) => {
    const value = items[KEY];
    if (typeof value !== "string") return undefined;
    try { return deploymentFor(deploymentOrigin(value)); } catch { return undefined; }
  }, () => undefined);
  return cached;
}

/** Another extension context (the setup page, or the worker) changed the choice: read it again next time. */
extension.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && KEY in changes) cached = undefined;
});

/** Saves the chosen server. Call only after the browser granted its host access. */
export async function saveDeployment(origin: string): Promise<Deployment> {
  const deployment = deploymentFor(deploymentOrigin(origin));
  await extension.storage.local.set({ [KEY]: deployment.origin });
  cached = Promise.resolve(deployment);
  return deployment;
}

/**
 * Forgets a server: its host grant, the page script registered for it and the saved choice. The caller removes the
 * link key (`saveProfile()`), because only the worker serializes profile writes.
 */
export async function forgetDeployment(deployment: Deployment): Promise<void> {
  await extension.scripting.unregisterContentScripts({ ids: [EXTENSION_CHANNEL] }).catch(() => {});
  await extension.permissions.remove(deployment.grant).catch(() => false);
  await extension.storage.local.remove(KEY);
  cached = Promise.resolve(undefined);
}

/** Whether the page script is registered now. */
const registered = async (): Promise<boolean> =>
  (await extension.scripting.getRegisteredContentScripts({ ids: [EXTENSION_CHANNEL] })).length > 0;

/**
 * Registers the page script once. The setup page and the worker (on the browser's "access granted" event) can both
 * get here at the same moment; the browser then refuses the second registration of the same id while the first is
 * still being written. So a refusal is only an error if, after a short wait, no registration exists at all.
 */
async function registerBridge(deployment: Deployment): Promise<void> {
  if (await registered()) return;
  try {
    await extension.scripting.registerContentScripts([{
      id: EXTENSION_CHANNEL, matches: deployment.grant.origins, js: ["content.js"], runAt: "document_start",
    }]);
  } catch (error) {
    for (let attempt = 0; attempt < 10; attempt++) {
      if (await registered()) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw error;
  }
}

/**
 * Make the page bridge present on the chosen server once the person has granted access, however they granted it.
 *
 * Two things are needed, and both are idempotent, so the worker and the setup page may both call it:
 * 1. The registered content script, so every later load of the server's pages gets the bridge.
 * 2. The same script run once in tabs that are already open: a registered script only reaches documents that load
 *    after it is registered, so without this an open infraternal tab kept saying "Not found" until it was reloaded.
 *    The content script itself refuses to install twice in one document.
 *
 * Access can arrive from the setup page, from the browser's own site-access menu, or be left over from an earlier
 * session, so this runs on each of those paths. Returns the deployment when access is granted.
 */
export async function ensureBridge(): Promise<Deployment | undefined> {
  const deployment = await readDeployment();
  if (!deployment || !(await extension.permissions.contains(deployment.grant))) return undefined;
  await registerBridge(deployment);
  // The host grant alone lets the extension see and script these tabs; no "tabs" permission is needed.
  const open = await extension.tabs.query({ url: deployment.grant.origins });
  await Promise.all(open.map(async (tab) => {
    if (tab.id === undefined || tab.incognito) return;
    // A tab that is still loading, discarded, or showing an error page refuses; its next load gets the registered script.
    await extension.scripting.executeScript({ target: { tabId: tab.id }, files: ["content.js"] }).catch(() => {});
  }));
  return deployment;
}
