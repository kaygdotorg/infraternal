// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Route one approved page operation through its own extension port.
 *
 * When the worker ends a terminal port with a reason, the bridge passes that reason to the page, read again through
 * the shared list (`refusal.ts`), so the window learns why the open failed (#893).
 */
import type { Port } from "./browser";
import { CHOICE_QUERY, EXTENSION_CHANNEL, isMuxBuffer, isProfileId, readRequest, record, requestLane } from "./channel";
import { readRefusalReason, type MeshRefusalReason } from "./refusal";

/**
 * How many ports of each kind one page may hold at once. `terminal` matches the worker's own cap (`background.ts`)
 * and the server's private terminal limit per account (32). A port over the cap is refused as `unavailable`, so the
 * window backs off and tries again rather than failing for good.
 */
export const BRIDGE_LIMITS = { terminal: 32, control: 2, stop: 2 } as const;

/**
 * Attach the bridge to the approved top-level page only, then tell the page it is there.
 *
 * The page cannot see an extension that has no access to it, so before this runs it shows "Not found". The one
 * `present` message lets a page that is already open notice the moment access is granted and look again, with no
 * reload and no polling. It carries nothing but the marker; the page still asks `status` through a port as usual.
 *
 * Returns whether the bridge attached: false for any page that is not the chosen server's top-level page.
 */
export function installContentBridge(
  pageWindow: Window,
  pageDocument: Document,
  runtime: { connect(details: {name: string}): Port },
  origin: string | undefined,
): boolean {
  if (!origin || pageWindow.location.origin !== origin || pageWindow !== pageWindow.top) return false;
  const limits = BRIDGE_LIMITS;
  const active = { terminal: 0, control: 0, stop: 0 };
  pageWindow.addEventListener("message", (event: MessageEvent<unknown>) => {
    if (event.source !== pageWindow || event.origin !== origin || record(event.data)?.channel !== EXTENSION_CHANNEL) return;
    const page = event.ports[0];
    if (!page) return;
    const initial = readRequest(record(event.data)?.request);
    const lane = initial && requestLane(initial);
    if (!initial || !lane || active[lane] >= limits[lane] || (pageDocument.hidden && initial.type !== "signed-out")) {
      page.postMessage({ type: "closed", reason: "unavailable" });
      page.close();
      return;
    }

    const port = runtime.connect({ name: EXTENSION_CHANNEL });
    active[lane]++;
    // Tell the page at once that the bridge exists. The worker may need a moment to wake; the page can wait for it
    // knowing the extension is there, instead of mistaking a slow wake for "not installed".
    page.postMessage({ type: "bridged" });
    let live = true;
    /**
     * Drop both bridges and their listeners when the terminal no longer has a visible tab. `reason` is the worker's
     * refusal for a failed open; the page sees it on its `closed` message.
     */
    const close = (disconnect = true, reason?: MeshRefusalReason) => {
      if (!live) return;
      live = false;
      active[lane]--;
      pageDocument.removeEventListener("visibilitychange", visibility);
      pageWindow.removeEventListener("pagehide", exitPage);
      page.postMessage(reason ? { type: "closed", reason } : { type: "closed" });
      page.close();
      if (disconnect) port.disconnect();
    };
    /** A hidden tab closes its own tunnel even if the product code missed the visibility event. */
    const visibility = () => { if (pageDocument.hidden) close(); };

    /** Release a page in the back-forward cache without keeping a worker port. */
    const exitPage = () => close();

    port.onDisconnect.addListener(() => close(false));
    port.onMessage.addListener((value) => {
      if (!live) return;
      const message = record(value);
      if (message?.type === "bytes") {
        if (initial.type === "open" && isMuxBuffer(message.bytes)) {
          page.postMessage({ type: "bytes", bytes: message.bytes }, [message.bytes]);
        }
      } else if (message?.type === "closed") {
        close(false, message.reason === undefined ? undefined : readRefusalReason(message.reason));
      } else {
        page.postMessage(value);
      }
    });
    page.onmessage = ({ data }) => {
      if (!live) return;
      const message = record(data);
      if (message?.type === "close") close();
      else if (initial.type === "open" && message?.type === "bytes" && isMuxBuffer(message.bytes)) {
        port.postMessage({ type: "bytes", bytes: message.bytes });
      } else if (initial.type === "redeem" && message?.type === "confirm" && isProfileId(message.id)) {
        port.postMessage({ type: "confirm", id: message.id });
      }
    };
    pageDocument.addEventListener("visibilitychange", visibility);
    pageWindow.addEventListener("pagehide", exitPage);
    port.postMessage(initial);
  });
  announcePresent(pageWindow, origin);
  return true;
}

/**
 * Tells a page of the chosen server that the bridge is there, so an open page looks again with no reload. Says
 * nothing to any other page: a frame, another origin, or a server that is no longer the chosen one (`origin` is the
 * saved choice, undefined when none). Returns whether it told the page.
 */
export function announcePresent(pageWindow: Pick<Window, "location" | "top" | "postMessage">, origin: string | undefined): boolean {
  if (!origin || pageWindow.location.origin !== origin || pageWindow !== pageWindow.top) return false;
  pageWindow.postMessage({ channel: EXTENSION_CHANNEL, present: true }, origin);
  return true;
}

/**
 * Runs `attach` at most once per document that it actually attached in.
 *
 * The content script can run twice in one document (registered, and again when access is granted to an open tab).
 * The marker on `world` (the extension's isolated world, which the page cannot touch) is claimed before the attempt so
 * two quick runs cannot both attach, and given back if the attempt did not attach (no server chosen yet, another
 * origin, a failed read), so a later run in the same document can still attach once the server is chosen.
 *
 * A later run in a document that already has its bridge calls `again` instead. The bridge outlives a Disconnect or a
 * change of server in an open tab (it is refused by the worker, not removed), so when the same server is chosen and
 * allowed again, `again` is the only way that tab hears the extension is back (#784).
 */
export function installOnce(world: Record<symbol, unknown>, marker: symbol, attach: () => Promise<boolean>, again?: () => Promise<unknown>): void {
  if (world[marker]) { void again?.().catch(() => {}); return; }
  world[marker] = true;
  void attach().then((attached) => attached, () => false).then((attached) => { if (!attached) delete world[marker]; });
}

/**
 * Asks the worker whether this page is the chosen server, and resolves with its origin if it is (#830).
 *
 * The chosen server lives in the extension's own database, which a content script cannot open: it runs in the page's
 * origin, and the page's database is not the extension's (docs/design/extension-auth.md Appendix C). So it asks. The
 * worker answers `{ origin }` only to a top-level page of exactly the chosen server, and `{}` otherwise; any other
 * answer, or a port that closes first, means "not chosen". Nothing the page or the content script writes changes what
 * the worker answers.
 */
export function askChosenOrigin(runtime: { connect(details: { name: string }): Port }): Promise<string | undefined> {
  return new Promise((resolve) => {
    const port = runtime.connect({ name: CHOICE_QUERY });
    let done = false;
    /** Settles once, and closes the port. */
    const finish = (origin: string | undefined): void => {
      if (done) return;
      done = true;
      resolve(origin);
      port.disconnect();
    };
    port.onMessage.addListener((message) => {
      const origin = record(message)?.origin;
      finish(typeof origin === "string" ? origin : undefined);
    });
    port.onDisconnect.addListener(() => finish(undefined));
  });
}
