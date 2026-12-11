// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The worker's terminal opener, wired to the real network, the browser-peer package and the packaged WASM (#784 U7a).
 * How an open works, and why, is in `opener.ts`. This module only supplies the real dependencies, so the worker's tests
 * can replace it whole.
 *
 * It passes no roster check: the extension can't check a roster yet (D502), so every open refuses `unverified`
 * before it asks the server for anything (#893, D491). When the extension gains its own check, it plugs in here as
 * `rosterKey`.
 */
import { openMeshPeerSocket } from "../../../packages/browser-peer/src/index";
import { createOpener, type OpenExtensionPeer } from "./opener";

export type { OpenExtensionPeer, OpenTerminal, Prove } from "./opener";

/**
 * The worker's opener: the network fetch, the browser-peer package and the WASM packaged next to the worker
 * (`build.ts` names it `infraternal_browser_peer_bg.wasm`). The WASM address is resolved against the worker's own
 * address, so this module needs no extension API.
 */
export const openExtensionPeer: OpenExtensionPeer = (origin, open, prove, signal) =>
  createOpener({
    fetch: globalThis.fetch.bind(globalThis),
    openSocket: openMeshPeerSocket,
    wasmUrl: new URL("infraternal_browser_peer_bg.wasm", globalThis.location?.href ?? "about:blank").toString(),
  })(origin, open, prove, signal);
