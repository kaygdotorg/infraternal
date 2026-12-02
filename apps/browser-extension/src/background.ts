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

/** One enrollment per installation, including time spent waiting for the tab to acknowledge. */
let enrollment: AbortController | undefined;

function changeProfile<T>(change: () => Promise<T>): Promise<T> {
  const result = profileChange.then(change);
  profileChange = result.catch(() => {});
  return result;
}

/** The browser grant covers HTTPS on the configured host. Sender checks pin the exact origin. */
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
    case "pause":
      if (message.id !== profile?.id) throw new Error("Browser profile changed");
      if (profile) await saveProfile({ ...profile, paused: true });
      return { paused: true };
    case "resume":
      if (!profile?.id || message.id !== profile.id) throw new Error("Browser profile changed");
      await saveProfile({ ...profile, paused: false });
      return { paused: false };
    case "signed-out":
      if (message.id === profile?.id) await saveProfile();
      return {};
    default:
      throw new Error("Unknown browser profile action");
  }
}

/** The authority reply carries one small profile ID. Cancel larger or incomplete replies. */
async function readApproval(response: Response, signal: AbortSignal): Promise<string> {
  if (!response.ok || !response.body) throw new Error("Approval refused");
  const reader = response.body.getReader();
  const bytes = new Uint8Array(1024);
  let size = 0;
  try {
    for (;;) {
      signal.throwIfAborted();
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.length > bytes.length) throw new Error("Approval response is too large");
      bytes.set(value, size);
      size += value.length;
    }
    const result = record(JSON.parse(new TextDecoder().decode(bytes.subarray(0, size))));
    if (!isProfileId(result?.id)) throw new Error("Approval refused");
    return result.id;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

/** Obtain a receipt without writing local authority before the initiating tab sees it. */
async function prepareEnrollment(ticket: string, signal: AbortSignal): Promise<Profile & { id: string }> {
  await profileChange;
  const profile = await readProfile();
  if (!profile || profile.id || !(await extension.permissions.contains(hostGrant))) throw new Error("Invalid approval");
  const body = JSON.stringify({ public_key: profile.publicKey });
  const proof = await sign(profile, origin, "redeem", ticket, body);
  signal.throwIfAborted();
  const response = await fetch(new URL("/v1/mesh/browser-extension/redeem", origin), {
    method: "POST", credentials: "omit", redirect: "error", cache: "no-store", signal,
    headers: { "content-type": "application/json", authorization: `Infraternal-Extension ${ticket}`, "x-infraternal-proof": proof },
    body,
  });
  signal.throwIfAborted();
  const id = await readApproval(response, signal);
  return { ...profile, id, paused: false };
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
  let confirm: ((id: string) => void) | undefined;
  let cancel: (() => void) | undefined;
  let used = false;
  let closed = false;
  let disconnected = false;
  /** Let native port disconnects and explicit Pause share the same close path. */
  const stop = () => {
    if (closed) return;
    closed = true;
    cancel?.();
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
      if (message.type === "confirm" && isProfileId(message.id)) confirm?.(message.id);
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

    if (message.type === "redeem" && isTicket(message.ticket)) {
      if (enrollment) { stop(); return; }
      const operation = new AbortController();
      enrollment = operation;
      const signal = operation.signal;
      const deadline = setTimeout(stop, 2000);
      cancel = () => {
        clearTimeout(deadline);
        operation.abort();
        if (enrollment === operation) enrollment = undefined;
      };
      signal.addEventListener("abort", stop, { once: true });
      void prepareEnrollment(message.ticket, signal).then((profile) => {
        signal.throwIfAborted();
        confirm = (id) => {
          if (id !== profile.id) { stop(); return; }
          confirm = undefined;
          void changeProfile(async () => {
            signal.throwIfAborted();
            const active = await readProfile();
            if (active?.publicKey !== profile.publicKey || active.id) throw new Error("Browser profile changed");
            await saveProfile(profile, signal);
            return { id, paused: false };
          }).then(
            (result) => { if (!closed) port.postMessage({ type: "result", result }); },
            () => { if (!closed) port.postMessage({ type: "refused" }); },
          ).catch(() => {}).finally(stop);
        };
        port.postMessage({ type: "prepared", id: profile.id });
      }).catch(stop);
      return;
    }

    if (message.type === "pause" || message.type === "signed-out") {
      if (message.id === undefined) enrollment?.abort();
      if (isProfileId(message.id)) stopTerminals(message.id);
    }
    const change = changeProfile(() => control(message));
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
  if (origins?.includes(hostGrant.origins[0]!)) {
    enrollment?.abort();
    stopTerminals();
  }
});
