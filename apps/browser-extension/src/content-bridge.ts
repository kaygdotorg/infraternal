// SPDX-License-Identifier: AGPL-3.0-only
/** Route one approved page operation through its own extension port. */
import type { Port } from "./browser";
import { EXTENSION_CHANNEL, isMuxBuffer, isProfileId, readRequest, record, requestLane } from "./channel";

/**
 * Attach the bridge to the approved top-level page only, then tell the page it is there.
 *
 * The page cannot see an extension that has no access to it, so before this runs it shows "Not found". The one
 * `present` message lets a page that is already open notice the moment access is granted and look again, with no
 * reload and no polling. It carries nothing but the marker; the page still asks `status` through a port as usual.
 */
export function installContentBridge(
  pageWindow: Window,
  pageDocument: Document,
  runtime: { connect(details: {name: string}): Port },
  origin: string | undefined,
): void {
  if (!origin || pageWindow.location.origin !== origin || pageWindow !== pageWindow.top) return;
  const limits = { terminal: 8, control: 2, stop: 2 };
  const active = { terminal: 0, control: 0, stop: 0 };
  pageWindow.addEventListener("message", (event: MessageEvent<unknown>) => {
    if (event.source !== pageWindow || event.origin !== origin || record(event.data)?.channel !== EXTENSION_CHANNEL) return;
    const page = event.ports[0];
    if (!page) return;
    const initial = readRequest(record(event.data)?.request);
    const lane = initial && requestLane(initial);
    if (!initial || !lane || active[lane] >= limits[lane] || (pageDocument.hidden && initial.type !== "signed-out")) {
      page.postMessage({ type: "closed" });
      page.close();
      return;
    }

    const port = runtime.connect({ name: EXTENSION_CHANNEL });
    active[lane]++;
    // Tell the page at once that the bridge exists. The worker may need a moment to wake; the page can wait for it
    // knowing the extension is there, instead of mistaking a slow wake for "not installed".
    page.postMessage({ type: "bridged" });
    let live = true;
    /** Drop both bridges and their listeners when the terminal no longer has a visible tab. */
    const close = (disconnect = true) => {
      if (!live) return;
      live = false;
      active[lane]--;
      pageDocument.removeEventListener("visibilitychange", visibility);
      pageWindow.removeEventListener("pagehide", exitPage);
      page.postMessage({ type: "closed" });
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
        close(false);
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
  pageWindow.postMessage({ channel: EXTENSION_CHANNEL, present: true }, origin);
}
