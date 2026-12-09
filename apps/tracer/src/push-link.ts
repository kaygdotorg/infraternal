// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The small, always-loaded part of push notifications (#770): reading a tapped notification's id and handing it on.
 *
 * A tap opens the app at `/#push=<id>`, or, when the app is already open, the service worker posts `{type: "push-open",
 * id}` to that window. Both end in `push.on-demand.ts`, which asks the server where the id leads. The rest of the push
 * code stays out of the first load.
 */
import { onDemand } from "./on-demand";

/** The window event the shell listens to, to open one session's terminal window. */
export const PUSH_WINDOW_EVENT = "tracer:push-window";
/** A tap id: what the server hands out (16 random bytes, base64url), with room to spare. */
const PUSH_ID = /^[A-Za-z0-9_-]{1,64}$/;

/** The tap id from `/#push=<id>`, removed from the address so a reload does not repeat it; `undefined` without one. */
export function takePushLink(): string | undefined {
  if (!location.hash.startsWith("#push=")) return undefined;
  const id = location.hash.slice(6);
  history.replaceState(history.state, "", location.pathname + location.search);
  return PUSH_ID.test(id) ? id : undefined;
}

/** Go where the tap leads, loading the push module first. Errors end quietly: a tap that leads nowhere opens the app. */
export function followPushLink(id: string): void {
  void onDemand(() => import("./push.on-demand")).then((push) => push.followPush(id)).catch(() => undefined);
}

/**
 * Follow taps that arrive while the app is open. `signedIn` says whether a tap can be followed now; when it cannot (the
 * app is still on the sign-in screen), the id goes to `keep`, so the caller can follow it after sign-in. Only the newest
 * kept tap matters: it replaces an older one.
 */
export function listenForPushTaps(signedIn: () => boolean, keep: (id: string) => void): void {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return;
  navigator.serviceWorker.addEventListener("message", (event: MessageEvent<unknown>) => {
    const data = event.data;
    if (!data || typeof data !== "object" || !("type" in data) || data.type !== "push-open" || !("id" in data)) return;
    if (typeof data.id !== "string" || !PUSH_ID.test(data.id)) return;
    if (signedIn()) followPushLink(data.id);
    else keep(data.id);
  });
}
