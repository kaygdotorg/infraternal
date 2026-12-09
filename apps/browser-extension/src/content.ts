// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Install the extension bridge in a page of the chosen server.
 *
 * The worker may run this file twice in one document: once as the registered content script and once more when access
 * is granted while the tab is already open (`ensureBridge` in deployment.ts). The flag lives in the extension's own
 * isolated world, which the page cannot read or set, so a second run does nothing once the bridge is attached. A run
 * that did not attach (no server chosen yet, or another origin) leaves no marker behind. The bridge installs only when
 * this page's origin is exactly the chosen server (`installContentBridge` checks it against the saved choice).
 */
import { extension } from "./browser";
import { installContentBridge, installOnce } from "./content-bridge";
import { readDeployment } from "./deployment";

/** The isolated world's marker that this document already has its bridge (set only once it really attached). */
const INSTALLED = Symbol.for("infraternal.browser-peer.bridge");
installOnce(globalThis as unknown as Record<symbol, unknown>, INSTALLED, async () =>
  installContentBridge(window, document, extension.runtime, (await readDeployment())?.origin));
