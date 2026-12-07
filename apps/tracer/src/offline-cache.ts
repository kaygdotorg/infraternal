/**
 * Registers the offline shell worker (`offline.worker.ts`, #769 F1), which keeps the public app files on this device.
 *
 * It runs on every visit, before sign-in: the shell holds no account data, so the first visit can already install it,
 * and the sign-in screen then opens offline too. Registration waits until the page is idle, so the worker's download of
 * the shell never competes with the first screen. Account identity and layout are never written anywhere (D312).
 */
import { whenIdle } from "./on-demand";

/** The worker's fixed URL; the build writes the release's file list into it (precache.ts). */
const WORKER_URL = "/offline.worker.js";

/**
 * Registers the worker once the page is idle. `updateViaCache: "none"` makes every update check ask the server for
 * the worker script itself, so a new release is seen on the next navigation. Failure is silent: the app works
 * without the worker, only not offline.
 */
export function registerOfflineShell(): void {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return;
  whenIdle(() => {
    navigator.serviceWorker.register(WORKER_URL, { updateViaCache: "none" }).catch(() => { /* no worker: the app still works online */ });
  });
}
