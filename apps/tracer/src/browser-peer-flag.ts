// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Off-by-default developer switch for the browser WebAssembly mesh peer (D163, #580).
 *
 * Kept separate from `browser-peer.on-demand.ts` so reading the switch at startup pulls zero
 * WebAssembly or crypto code into the first-screen bundle.
 */

/** Local storage key holding `"1"` when the developer switch is enabled. */
export const BROWSER_MESH_PEER_KEY = "infraternal.dev.browserMeshPeer";

/** Returns `true` only when the person explicitly turned on Settings → Developer → Browser mesh peer. */
export function isBrowserMeshPeerEnabled(): boolean {
  try {
    return window.localStorage.getItem(BROWSER_MESH_PEER_KEY) === "1";
  } catch {
    return false;
  }
}

/** Persist the Settings → Developer → Browser mesh peer switch. */
export function setBrowserMeshPeerEnabled(enabled: boolean): void {
  try {
    if (enabled) window.localStorage.setItem(BROWSER_MESH_PEER_KEY, "1");
    else window.localStorage.removeItem(BROWSER_MESH_PEER_KEY);
  } catch {
    // Storage unavailable (private mode or sandboxed frame); leave off.
  }
}
