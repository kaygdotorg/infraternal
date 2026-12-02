// SPDX-License-Identifier: AGPL-3.0-only
/**
 * On-demand browser mesh peer connection factory for `apps/tracer` (D163, D422, #580).
 *
 * Loaded only when Settings → Developer → Browser mesh peer is switched on. Opens a single
 * encrypted WireGuard peer tunnel through `packages/browser-peer` and returns a `MuxConnection`
 * riding that tunnel.
 *
 * D422 behavior:
 * - If the mesh path fails while typing, `MuxConnection` reconnects silently over `/v1/ws`,
 *   preserving unacknowledged input while Connection Details updates to show the server path.
 * - When the tab becomes hidden (`visibilitychange`), the WireGuard peer sleeps: its keepalive
 *   and rekey timers stop completely and the relay WebSocket closes so a hidden tab causes zero
 *   peer wakeups. On return, the peer reconnects over a fresh signed lease and re-attaches.
 */
import { MuxConnection } from "./connection";
import { openMeshPeerSocket, type MeshPeerMetrics, type MeshPeerSocket } from "../../../packages/browser-peer/src/index";

/** Active transport path reported to Connection Details and diagnostics (D422). */
export type BrowserMeshPath = "mesh" | "server" | "sleeping";

/** Read-only non-secret status exposed on `window` for Connection Details and measurements. */
export interface BrowserMeshPeerStatus {
  /** True while the terminal is actively riding the encrypted WireGuard mesh peer. */
  active: boolean;
  /** Current path: `"mesh"`, `"server"` (silent fallback), or `"sleeping"` (hidden tab). */
  path: BrowserMeshPath;
  /** Last measured time in milliseconds from tab return (`visibilitychange`) to mesh socket ready. */
  lastReturnMs: number | undefined;
  /** Live metrics for the active or last mesh socket. */
  metrics(): MeshPeerMetrics;
  /** Force-drop the current mesh socket to test silent mid-typing fallback to `/v1/ws`. */
  simulateMeshDrop(): void;
}

declare global {
  interface Window {
    __infraternalBrowserMeshPeer?: BrowserMeshPeerStatus;
    __infraternalBrowserMeshRoutes?: Record<string, BrowserMeshPath>;
  }
}

/** Options for {@link connectBrowserMeshMux}. */
export interface ConnectBrowserMeshOptions {
  /** Terminal window identifier used to scope Connection Details route labels per terminal. */
  windowId: string;
  /** Optional `AbortSignal` to cancel an in-flight first join immediately on hide or dispose. */
  signal?: AbortSignal;
}

/** Format the Connection Details reach label for one terminal window given its optional mesh path. */
export function formatBrowserMeshReach(path: BrowserMeshPath | undefined): string {
  if (path === "mesh") return "Mesh peer (WireGuard via relay)";
  if (path === "sleeping") return "Mesh peer (sleeping while hidden)";
  if (path === "server") return "Through this server (mesh fallback)";
  return "Directly, over this connection";
}

/** Update the per-terminal route map entry for `windowId`. */
function setWindowRoute(windowId: string, path: BrowserMeshPath | undefined): void {
  if (typeof window === "undefined") return;
  const routes = (window.__infraternalBrowserMeshRoutes ??= {});
  if (path === undefined) {
    delete routes[windowId];
  } else {
    routes[windowId] = path;
  }
}

/**
 * Establish a browser mesh peer tunnel and wrap it in a dedicated `MuxConnection` for one
 * terminal session. Manages hidden-tab sleep/wake, per-terminal route reporting, and silent
 * fallback to `/v1/ws`.
 */
export async function connectBrowserMeshMux(options: ConnectBrowserMeshOptions): Promise<{
  connection: MuxConnection;
  socket: MeshPeerSocket;
  dispose(): void;
}> {
  const { windowId, signal } = options;
  if (typeof document !== "undefined" && document.hidden) {
    throw new DOMException("Browser mesh peer does not join while tab is hidden", "AbortError");
  }
  const joinController = new AbortController();
  const onExternalAbort = (): void => joinController.abort(signal?.reason);
  if (signal?.aborted) {
    throw new DOMException("Browser mesh join aborted", "AbortError");
  }
  signal?.addEventListener("abort", onExternalAbort, { once: true });
  const onHideDuringJoin = (): void => {
    if (document.hidden) joinController.abort(new DOMException("Tab hidden during mesh join", "AbortError"));
  };
  document.addEventListener("visibilitychange", onHideDuringJoin, { capture: true });

  let currentSocket: MeshPeerSocket;
  try {
    currentSocket = await openMeshPeerSocket({ signal: joinController.signal });
  } finally {
    document.removeEventListener("visibilitychange", onHideDuringJoin, { capture: true });
    signal?.removeEventListener("abort", onExternalAbort);
  }
  let nextMeshSocket: MeshPeerSocket | undefined = currentSocket;
  let disposed = false;
  let wakeAbort: AbortController | undefined;
  let lastReturnMs: number | undefined;

  const setPath = (path: BrowserMeshPath): void => {
    status.active = path === "mesh";
    status.path = path;
    setWindowRoute(windowId, path);
  };

  const status: BrowserMeshPeerStatus = {
    active: true,
    path: "mesh",
    lastReturnMs: undefined,
    metrics: () => currentSocket.metrics(),
    simulateMeshDrop: () => {
      if (status.path === "mesh") {
        currentSocket.close(4006, "simulated mesh drop");
      }
    },
  };
  setWindowRoute(windowId, "mesh");

  const connection = new MuxConnection({
    socketFactory: () => {
      if (nextMeshSocket) {
        const sock = nextMeshSocket;
        nextMeshSocket = undefined;
        setPath("mesh");
        return sock as unknown as WebSocket;
      }
      // Mesh path failed while visible/typing: fall back silently to `/v1/ws` (D422).
      setPath("server");
      const protocol = location.protocol === "https:" ? "wss:" : "ws:";
      return new WebSocket(`${protocol}//${location.host}/v1/ws`);
    },
  });

  const onVisibilityChange = (): void => {
    if (disposed) return;
    if (document.hidden) {
      if (wakeAbort) {
        wakeAbort.abort();
        wakeAbort = undefined;
      }
      if (status.path === "mesh") {
        // Put the WireGuard peer to sleep: zero timers and zero WS frames while hidden.
        setPath("sleeping");
        currentSocket.sleep();
      }
    } else if (status.path === "sleeping" && !wakeAbort) {
      const controller = new AbortController();
      wakeAbort = controller;
      const returnStart = performance.now();
      const sleepingSocket = currentSocket;
      void openMeshPeerSocket({ signal: controller.signal }).then((fresh) => {
        if (wakeAbort === controller) wakeAbort = undefined;
        if (disposed || document.hidden || controller.signal.aborted) {
          fresh.close(1000, "tab hidden before wake completed");
          return;
        }
        currentSocket = fresh;
        nextMeshSocket = fresh;
        lastReturnMs = performance.now() - returnStart;
        status.lastReturnMs = lastReturnMs;
        // Close the sleeping socket and reconnect immediately with zero backoff onto `fresh`.
        sleepingSocket.notifyWakeClose();
        connection.connectNow();
      }, () => {
        if (wakeAbort === controller) wakeAbort = undefined;
        if (disposed || document.hidden || controller.signal.aborted) return;
        // Mesh wake failed: fall back silently to `/v1/ws`.
        nextMeshSocket = undefined;
        setPath("server");
        sleepingSocket.notifyWakeClose();
        connection.connectNow();
      });
    }
  };

  document.addEventListener("visibilitychange", onVisibilityChange, { capture: true });
  window.__infraternalBrowserMeshPeer = status;

  return {
    connection,
    socket: currentSocket,
    dispose() {
      disposed = true;
      wakeAbort?.abort();
      wakeAbort = undefined;
      document.removeEventListener("visibilitychange", onVisibilityChange, { capture: true });
      setWindowRoute(windowId, undefined);
      if (window.__infraternalBrowserMeshPeer === status) {
        delete window.__infraternalBrowserMeshPeer;
      }
      connection.dispose();
      currentSocket.close(1000, "mesh terminal closed");
    },
  };
}
