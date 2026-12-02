// SPDX-License-Identifier: AGPL-3.0-only
/** Connect the extension to the same WireGuard engine and application mux as the tab. */
import { openMeshPeerSocket } from "../../../packages/browser-peer/src/index";
import { record } from "./channel";
import type { PeerSocket } from "./peer";

/** The extension-only lease resource. It receives no account cookies. */
const LEASE_PATH = "/v1/mesh/browser-extension/lease";

/** Credentials and URL selection stay in the extension; the product supplies one-use terminal intent. */
export function openExtensionPeer(origin: string, ticket: string, prove: (leaseRequest: string) => Promise<string>, signal: AbortSignal): Promise<PeerSocket> {
  const endpoint = new URL(LEASE_PATH, origin).href;
  return openMeshPeerSocket({
    serverOrigin: origin,
    leasePath: LEASE_PATH,
    credentials: "omit",
    wasmUrl: new URL("infraternal_browser_peer_bg.wasm", globalThis.location.href),
    fetchImpl: async (input, init) => {
      signal.throwIfAborted();
      const url = new URL(String(input), globalThis.location.href);
      if (url.protocol === globalThis.location.protocol && url.host === globalThis.location.host && url.pathname.endsWith(".wasm")) {
        // The module initializer is shared between terminals. Cancelling one must not cancel another.
        return fetch(url, { credentials: "omit", redirect: "error" });
      }
      if (url.href !== endpoint || init?.method !== "POST" || typeof init.body !== "string") {
        throw new Error("Unexpected mesh engine request");
      }
      const proof = await prove(init.body);
      signal.throwIfAborted();
      const response = await fetch(endpoint, {
        method: "POST", credentials: "omit", redirect: "error", cache: "no-store", signal,
        headers: { "content-type": "application/json", authorization: `Infraternal-Extension ${ticket}`, "x-infraternal-proof": proof },
        body: init.body,
      });
      if (!response.ok) return response;
      const lease = record(await response.clone().json());
      const relay = lease?.relay_path;
      if (typeof relay !== "string" || relay !== "/v1/mesh/browser-extension/relay" ||
        new URL(relay, origin).origin !== origin) {
        throw new Error("Unexpected extension relay");
      }
      return response;
    },
  });
}
