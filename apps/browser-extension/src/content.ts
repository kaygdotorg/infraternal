// SPDX-License-Identifier: AGPL-3.0-only
/** Bridge an approved top-level product tab to one extension operation per channel. */
import { extension, origin } from "./browser";
import { EXTENSION_CHANNEL, isMuxBuffer, isProfileId, record } from "./channel";

if (location.origin === origin && window === window.top) {
  window.addEventListener("message", (event: MessageEvent<unknown>) => {
    if (event.source !== window || event.origin !== origin || record(event.data)?.channel !== EXTENSION_CHANNEL) return;
    const page = event.ports[0];
    if (!page) return;
    const initial = record(event.data)?.request;
    if (document.hidden && record(initial)?.type !== "signed-out") {
      page.postMessage({ type: "closed" });
      page.close();
      return;
    }

    const port = extension.runtime.connect({ name: EXTENSION_CHANNEL });
    let live = true;
    /** Drop both bridges and their listeners when the terminal no longer has a visible tab. */
    const close = (disconnect = true) => {
      if (!live) return;
      live = false;
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("pagehide", exitPage);
      page.postMessage({ type: "closed" });
      page.close();
      if (disconnect) port.disconnect();
    };
    /** A hidden tab closes its own tunnel even if the product code missed the visibility event. */
    const visibility = () => { if (document.hidden) close(); };

    /** Release a page in the back-forward cache without keeping a worker port. */
    const exitPage = () => close();

    port.onDisconnect.addListener(() => close(false));
    port.onMessage.addListener((value) => {
      if (!live) return;
      const message = record(value);
      if (message?.type === "bytes" && isMuxBuffer(message.bytes)) {
        page.postMessage(message, [message.bytes]);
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
      else if (message?.type === "bytes" && isMuxBuffer(message.bytes)) port.postMessage(message);
      else if (record(initial)?.type === "redeem" && message?.type === "confirm" && isProfileId(message.id)) {
        port.postMessage({ type: "confirm", id: message.id });
      }
    };
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("pagehide", exitPage);
    port.postMessage(initial);
  });
}
