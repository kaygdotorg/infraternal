// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Install the extension bridge in a page of the chosen server.
 *
 * The worker may run this file twice in one document: once as the registered content script and once more when access
 * is granted while the tab is already open (`ensureBridge` in deployment.ts). The flag lives in the extension's own
 * isolated world, which the page cannot read or set, so a second run never attaches a second bridge; it only tells the
 * page again that the extension is there (after a Disconnect or a change of server, the same server can be allowed
 * again while its tab stays open, #784). A run
 * that did not attach (no server chosen yet, or another origin) leaves no marker behind. The bridge installs only when
 * this page's origin is exactly the chosen server (`installContentBridge` checks it against the saved choice).
 *
 * The saved choice is asked from the worker (`askChosenOrigin`), never read here: it lives in the extension's own
 * database, out of this page's reach (#830, extension-auth.md Appendix C).
 */
import { extension } from "./browser";
import { announcePresent, askChosenOrigin, installContentBridge, installOnce } from "./content-bridge";

/** The isolated world's marker that this document already has its bridge (set only once it really attached). */
const INSTALLED = Symbol.for("infraternal.browser-peer.bridge");
installOnce(
  globalThis as unknown as Record<symbol, unknown>, INSTALLED,
  async () => installContentBridge(window, document, extension.runtime, await askChosenOrigin(extension.runtime)),
  // Already bridged: this run means access was granted again, so tell the open page, if it is still the chosen server.
  async () => announcePresent(window, await askChosenOrigin(extension.runtime)),
);
