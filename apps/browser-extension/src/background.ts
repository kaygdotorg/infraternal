// SPDX-License-Identifier: AGPL-3.0-only
/** Admit only approved product tabs and stop all peer traffic on pause, revoke, or tab departure. */
import { extension, origin, type Port } from "./browser";
import { EXTENSION_CHANNEL, hostPattern, isMuxBuffer, isProfileId, isTicket, record } from "./channel";
import { openExtensionPeer } from "./engine";
import { ExtensionPeer } from "./peer";
import { createProfile, readProfile, saveProfile, sign } from "./profile";

/** Stop callbacks for open and still-admitting terminal ports. */
const terminals = new Map<() => void, string>();

/** Serialize profile writes from multiple tabs so pause and sign-out cannot be lost. */
let profileChange: Promise<unknown> = Promise.resolve();

/** The user can revoke this exact site's optional host permission in browser settings. */
const hostGrant = { origins: [hostPattern(origin)] };

/** Invoke only from the toolbar gesture so the browser can grant the optional host access. */
async function openProduct(request: boolean): Promise<void> {
  const allowed = request
    ? await extension.permissions.request(hostGrant)
    : await extension.permissions.contains(hostGrant);
  if (!allowed) return;
  const scripts = await extension.scripting.getRegisteredContentScripts({ ids: [EXTENSION_CHANNEL] });
  if (!scripts.length) {
    try {
      await extension.scripting.registerContentScripts([{
        id: EXTENSION_CHANNEL, matches: hostGrant.origins, js: ["content.js"], runAt: "document_start",
      }]);
    } catch (error) {
      if (!(await extension.scripting.getRegisteredContentScripts({ ids: [EXTENSION_CHANNEL] })).length) throw error;
    }
  }
  await extension.tabs.create({ url: new URL("/?browser-extension", origin).href });
}

/** Close peers synchronously before saving a new profile state. */
function stopTerminals(id?: string): void {
  for (const [stop, profile] of terminals) {
    if (id === undefined || id === profile) stop();
  }
}

/** Handle profile controls without handing the tab a reusable authentication credential. */
async function control(message: Record<string, unknown>): Promise<unknown> {
  let profile = await readProfile();
  switch (message.type) {
    case "status":
      return { id: profile?.id, paused: profile?.paused ?? true };
    case "identity":
      if (!profile) {
        profile = await createProfile();
        await saveProfile(profile);
      }
      return { publicKey: profile.publicKey };
    case "redeem": {
      if (!(await extension.permissions.contains(hostGrant))) throw new Error("Deployment access removed");
      if (!profile || profile.id || !isTicket(message.ticket)) throw new Error("Invalid approval");
      const body = JSON.stringify({ public_key: profile.publicKey });
      const proof = await sign(profile, origin, "redeem", message.ticket, body);
      const response = await fetch(new URL("/v1/mesh/browser-extension/redeem", origin), {
        method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
        headers: { "content-type": "application/json", authorization: `Infraternal-Extension ${message.ticket}`, "x-infraternal-proof": proof },
        body,
      });
      const result = response.ok ? record(await response.json()) : undefined;
      if (!isProfileId(result?.id)) throw new Error("Approval refused");
      await saveProfile({ ...profile, id: result.id, paused: false });
      return { id: result.id, paused: false };
    }
    case "pause":
      if (!profile?.id || message.id !== profile.id) throw new Error("Browser profile changed");
      await saveProfile({ ...profile, paused: true });
      return { paused: true };
    case "resume":
      if (!profile?.id || message.id !== profile.id) throw new Error("Browser profile changed");
      await saveProfile({ ...profile, paused: false });
      return { paused: false };
    case "signed-out":
      if (profile?.id && message.id === profile.id) await saveProfile();
      return {};
    default:
      throw new Error("Unknown browser profile action");
  }
}

/** Bind a port to one terminal or one profile operation and refuse untrusted binary input. */
function accept(port: Port): void {
  if (port.name !== EXTENSION_CHANNEL || port.sender?.frameId !== 0 ||
    !port.sender.tab || port.sender.tab.incognito || !port.sender.url ||
    new URL(port.sender.url).origin !== origin) {
    port.disconnect();
    return;
  }

  let current: ExtensionPeer | undefined;
  let used = false;
  let closed = false;
  let disconnected = false;
  /** Let native port disconnects and explicit Pause share the same close path. */
  const stop = () => {
    if (closed) return;
    closed = true;
    terminals.delete(stop);
    if (current) current.stop();
    else if (!disconnected) port.disconnect();
  };
  port.onDisconnect.addListener(() => {
    disconnected = true;
    stop();
  });
  port.onMessage.addListener((raw) => {
    if (closed) return;
    const message = record(raw);
    if (!message) return;
    if (used) {
      if (message.type === "bytes" && isMuxBuffer(message.bytes)) current?.send(message.bytes);
      return;
    }
    used = true;
    if (message.type === "open" && isProfileId(message.id) && isTicket(message.ticket)) {
      const { id, ticket } = message;
      terminals.set(stop, id);
      current = new ExtensionPeer(async (signal) => {
        await profileChange;
        const profile = await readProfile();
        signal.throwIfAborted();
        if (profile?.id !== id || profile.paused || !(await extension.permissions.contains(hostGrant))) {
          throw new Error("Browser profile is paused or disconnected");
        }
        signal.throwIfAborted();
        return openExtensionPeer(origin, ticket, (body) => sign(profile, origin, "lease", ticket, body), signal);
      }, (event) => {
        if (event.type === "closed") {
          closed = true;
          terminals.delete(stop);
        }
        if (disconnected) return;
        try { port.postMessage(event); }
        catch { stop(); }
        if (event.type === "closed") port.disconnect();
      });
      void current.open();
      return;
    }

    if ((message.type === "pause" || message.type === "signed-out") && isProfileId(message.id)) {
      stopTerminals(message.id);
    }
    const change = profileChange.then(() => control(message));
    profileChange = change.catch(() => {});
    void change.then(
      (result) => { if (!closed) port.postMessage({ type: "result", result }); },
      () => { if (!closed) port.postMessage({ type: "refused" }); },
    ).catch(() => {}).finally(stop);
  });
}

extension.runtime.onConnect.addListener(accept);
extension.action.onClicked.addListener(() => { void openProduct(true).catch(() => {}); });
extension.commands.onCommand.addListener((command) => {
  if (command === "open-product") void openProduct(false).catch(() => {});
});
extension.permissions.onRemoved.addListener(({ origins }) => {
  if (origins?.includes(hostGrant.origins[0]!)) stopTerminals();
});
