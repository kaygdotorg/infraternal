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
import { exclusive, forgetChoice, syncBridgeScript } from "./registration";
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

/** The worker keeps the last read in memory so a terminal port is admitted without a storage round trip. */
let cached: Promise<Deployment | undefined> | undefined;

/** The chosen server, or undefined before setup. A damaged value reads as "not chosen". */
export function readDeployment(): Promise<Deployment | undefined> {
  cached ??= extension.storage.local.get(KEY).then((items) => storedDeployment(items[KEY]), () => undefined);
  return cached;
}

/** Another extension context (the setup page, or the worker) changed the choice: read it again next time. */
extension.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && KEY in changes) cached = undefined;
});

/** Saves the chosen server. Call only after the browser granted its host access. */
export function saveDeployment(origin: string): Promise<Deployment> {
  const deployment = deploymentFor(deploymentOrigin(origin));
  return inTurn(async () => {
    await extension.storage.local.set({ [KEY]: deployment.origin });
    cached = Promise.resolve(deployment);
    return deployment;
  });
}

/**
 * Forgets a server: the saved choice, the page script registered for it and its host grant, but nothing a newer choice
 * saved meanwhile needs (`forgetChoice`). The caller removes the link key (`saveProfile()`), because only the worker
 * serializes profile writes.
 */
export function forgetDeployment(deployment: Deployment): Promise<void> {
  return inTurn(async () => {
    try {
      await forgetChoice({ scripting: extension.scripting, permissions: extension.permissions, storage: extension.storage.local },
        EXTENSION_CHANNEL, KEY, deployment, storedDeployment);
    } finally {
      // Read storage again next time, whatever it holds now: a resolved "none" here could hide a newer choice.
      cached = undefined;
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
export const ensureBridge = (): Promise<Deployment | undefined> => inTurn(ensureBridgeNow);

/**
 * One `ensureBridge` run. Runs take the exclusive turn: switching servers wakes several handlers (access granted,
 * choice changed) and each run reads the choice when it starts, so the last run, started after the change, decides.
 */
async function ensureBridgeNow(): Promise<Deployment | undefined> {
  const deployment = await readDeployment();
  if (!deployment || !(await extension.permissions.contains(deployment.grant))) return undefined;
  await syncBridgeScript(extension.scripting, EXTENSION_CHANNEL, deployment.grant.origins);
  // The host grant alone lets the extension see and script these tabs; no "tabs" permission is needed.
  const open = await extension.tabs.query({ url: deployment.grant.origins });
  await Promise.all(open.map(async (tab) => {
    if (tab.id === undefined || tab.incognito) return;
    // A tab that is still loading, discarded, or showing an error page refuses; its next load gets the registered script.
    await extension.scripting.executeScript({ target: { tabId: tab.id }, files: ["content.js"] }).catch(() => {});
  }));
  return deployment;
}
