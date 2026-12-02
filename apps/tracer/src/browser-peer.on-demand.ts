// SPDX-License-Identifier: AGPL-3.0-only
/**
 * On-demand browser mesh peer connection factory for `apps/tracer` (D163, #580).
 *
 * Loaded only when Settings → Developer → Browser mesh peer is switched on. Opens a single
 * encrypted WireGuard peer tunnel through `packages/browser-peer` and returns a `MuxConnection`
 * riding that tunnel. Any failure rejects so the caller falls back to the standard `/v1/ws` path.
 */
import { MuxConnection } from "./connection";
import { openMeshPeerSocket, type MeshPeerMetrics, type MeshPeerSocket } from "../../../packages/browser-peer/src/index";

/** Read-only non-secret status exposed on `window` for measurements and developer inspection. */
export interface BrowserMeshPeerStatus {
  active: boolean;
  metrics(): MeshPeerMetrics;
}

declare global {
  interface Window {
    __infraternalBrowserMeshPeer?: BrowserMeshPeerStatus;
  }
}

/**
 * Establish a browser mesh peer tunnel and wrap it in a dedicated `MuxConnection` for one
 * terminal session. Disposing the returned connection closes the WireGuard peer and clears
 * `window.__infraternalBrowserMeshPeer`.
 */
export async function connectBrowserMeshMux(): Promise<{
  connection: MuxConnection;
  socket: MeshPeerSocket;
  dispose(): void;
}> {
  const socket = await openMeshPeerSocket();
  let used = false;
  const connection = new MuxConnection({
    socketFactory: () => {
      if (!used) {
        used = true;
        return socket as unknown as WebSocket;
      }
      // Slice 1 does not auto-reconnect a dropped mesh tunnel; fall back to standard /v1/ws.
      const protocol = location.protocol === "https:" ? "wss:" : "ws:";
      return new WebSocket(`${protocol}//${location.host}/v1/ws`);
    },
  });
  const status: BrowserMeshPeerStatus = {
    active: true,
    metrics: () => socket.metrics(),
  };
  window.__infraternalBrowserMeshPeer = status;
  return {
    connection,
    socket,
    dispose() {
      if (window.__infraternalBrowserMeshPeer === status) {
        delete window.__infraternalBrowserMeshPeer;
      }
      connection.dispose();
      socket.close(1000, "mesh terminal closed");
    },
  };
}
