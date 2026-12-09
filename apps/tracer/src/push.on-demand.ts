// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Push notifications on this browser (#770): turning them on and off, and following a tapped notification.
 *
 * The server sends a notification when an approval waits (on by default) or a command finishes (off by default). A
 * notification carries only a random tap id. A tap opens the app at `/#push=<id>` (or hands the id to an open window
 * through the service worker), and the signed-in app asks the server where it leads: an approval page, the Inbox, or
 * one terminal window.
 *
 * This module loads on demand, when a Settings row or a tap needs it. Nothing here runs until something calls it: no
 * timer and no poll. The visible Settings rows come later, from the
 * shell mockup; they call {@link enablePush}, {@link disablePush} and {@link setPushPreferences}.
 *
 * iPhone note: Safari offers push only to a web app added to the Home Screen (iOS 16.4 and later), and
 * {@link enablePush} must run inside a tap, because the permission prompt needs one.
 */
import { pushOpen, pushStatus, pushSubscribe, pushUnsubscribe, pushPreferences, type PushPreferences, type PushStatus, type PushTarget } from "./auth";
import { PUSH_WINDOW_EVENT } from "./push-link";

/** True when this browser can receive push notifications at all (for an iPhone: only from the Home Screen). */
export function pushSupported(): boolean {
  return typeof navigator !== "undefined" && "serviceWorker" in navigator && typeof PushManager !== "undefined" && typeof Notification !== "undefined";
}

/** The server's key, whether this browser is subscribed, and the account's kinds. */
export function readPushStatus(): Promise<PushStatus> {
  return pushStatus();
}

/** Decode the server's base64url public key into the bytes `pushManager.subscribe` wants. */
function keyBytes(key: string): Uint8Array<ArrayBuffer> {
  const binary = atob(key.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(key.length / 4) * 4, "="));
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

/**
 * Ask for permission (call this from a tap), subscribe this browser and register it with the server. Resolves `false`
 * when the person declined or the browser cannot do push; the server then sends nothing to this browser.
 */
export async function enablePush(): Promise<boolean> {
  if (!pushSupported()) return false;
  if ((await Notification.requestPermission()) !== "granted") return false;
  const status = await pushStatus();
  const registration = await navigator.serviceWorker.register("/offline.worker.js");
  await navigator.serviceWorker.ready;
  const key = keyBytes(status.public_key);
  let subscription = await registration.pushManager.getSubscription();
  // A subscription made for another server key cannot be used; replace it.
  const current = subscription?.options.applicationServerKey;
  if (subscription && current && !sameKey(new Uint8Array(current), key)) {
    await subscription.unsubscribe();
    subscription = null;
  }
  subscription ??= await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  const json = subscription.toJSON();
  const p256dh = json.keys?.["p256dh"], auth = json.keys?.["auth"];
  if (!json.endpoint || !p256dh || !auth) return false;
  await pushSubscribe({ endpoint: json.endpoint, p256dh, auth });
  return true;
}

/** Whether two keys hold the same bytes. */
function sameKey(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

/** Stop notifications on this browser: the server forgets it, and the browser drops its subscription. */
export async function disablePush(): Promise<void> {
  await pushUnsubscribe();
  if (!pushSupported()) return;
  const registration = await navigator.serviceWorker.getRegistration();
  await (await registration?.pushManager.getSubscription())?.unsubscribe();
}

/** Turn one kind on or off for the account (every device of the person). */
export function setPushPreferences(change: Partial<PushPreferences>): Promise<{ preferences: PushPreferences }> {
  return pushPreferences(change);
}

/** Go where a tapped notification leads. An unknown or expired id (for example after a server restart) does nothing. */
export async function followPush(id: string): Promise<void> {
  let target: PushTarget;
  try { target = await pushOpen(id); } catch { return; }
  if (target.open === "approval") {
    // The approval page is the same one the AI agent's or CLI's link opens; the app reloads into it on hashchange.
    location.hash = target.fragment;
  } else if (target.open === "window") {
    window.dispatchEvent(new CustomEvent(PUSH_WINDOW_EVENT, { detail: { session: target.session } }));
  }
  // "inbox": the app just opens; the signed-in shell lists the waiting phone.
}
