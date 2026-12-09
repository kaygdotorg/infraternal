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
 *
 * Node keys (D449, D491, #580 JPIN): when this browser holds a roster anchor, every open checks
 * the passkey-signed roster first (see {@link rosterPinFor}), and a rostered host's key comes only
 * from that roster. Without an anchor (today every real deployment: no roster genesis and no
 * agent roster keys yet, #801 U5) and for a host the roster does not list (owner question B on
 * #580, still open), the first key the server names is kept for the tab, as before.
 */
import { MuxConnection } from "./connection";
import { onBrowserMeshPeerFlagChange } from "./browser-peer-flag";
import {
  fetchNodePin,
  loadBrowserPeerWasm,
  openMeshPeerSocket,
  type MeshPeerMetrics,
  type MeshPeerSocket,
  type NodePin,
} from "../../../packages/browser-peer/src/index";
import { verifyRoster, type RosterPage } from "../../../packages/browser-peer/src/roster";
import { post } from "./auth";
import { adoptAnchorCode, anchorCode, keepVerifiedRoster, savedRoster, trustedAnchor } from "./roster-anchor.on-demand";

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

/** Non-secret roster pin status and the pin code hooks, for the Developer switch and measurements. */
export interface RosterPinStatus {
  /** Result of the last roster check: `off` (no anchor), `verified`, or the refusal message. */
  last: string;
  /** Generation of the last verified roster. */
  generation: number | undefined;
  /** Milliseconds the last roster check took (fetch and verify), from start to the key lookup. */
  lastCheckMs: number | undefined;
  /** Adopt a pin code from a trusted device (`irp1:…`). Resolves `false` for another roster. */
  adoptCode(code: string): Promise<boolean>;
  /** This browser's anchor as a pin code, for another browser of the account. */
  code(): Promise<string | undefined>;
}

declare global {
  interface Window {
    __infraternalRosterPin?: RosterPinStatus;
    __infraternalBrowserMeshPeer?: BrowserMeshPeerStatus;
    __infraternalBrowserMeshRoutes?: Record<string, BrowserMeshPath>;
  }
}

/** Options for {@link connectBrowserMeshMux}. */
export interface ConnectBrowserMeshOptions {
  /** Terminal window identifier used to scope Connection Details route labels per terminal. */
  windowId: string;
  /** The enrolled host the terminal runs on (its UUID); the server's own host never takes this path. */
  hostId: string;
  /**
   * The terminal's session once it has one. A wake asks a lease for this session so the node
   * re-attaches it instead of opening a new shell.
   */
  sessionId?: () => string | undefined;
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

/** Minimal socket contract managed by {@link WakeAttemptGuard}. */
export interface ClosableSocket {
  /** Close the socket cleanly with a normalized code and reason. */
  close(code?: number, reason?: string): void;
}

/**
 * Single-current-attempt coordinator ensuring a late wake resolution after fallback, hide,
 * dispose, or Developer switch-off immediately closes the late socket and leaves nothing parked.
 */
export class WakeAttemptGuard<T extends ClosableSocket> {
  private generation = 0;
  private activeAbort: AbortController | undefined;

  /** Begin a new wake attempt, aborting any superseded attempt and returning its token + signal. */
  begin(): { gen: number; signal: AbortSignal } {
    this.invalidate();
    const controller = new AbortController();
    this.activeAbort = controller;
    return { gen: this.generation, signal: controller.signal };
  }

  /** Invalidate any in-flight wake attempt (on fallback to `/v1/ws`, hide, dispose, or switch-off). */
  invalidate(): void {
    this.generation += 1;
    if (this.activeAbort) {
      this.activeAbort.abort();
      this.activeAbort = undefined;
    }
  }

  /**
   * Accept `socket` only if `gen` is still the active generation and `stillEligible` is true.
   * Otherwise closes `socket` immediately and returns `false` so no late socket is ever parked.
   */
  acceptOrClose(gen: number, socket: T, stillEligible: boolean, reason: string): boolean {
    if (gen !== this.generation || !stillEligible) {
      socket.close(1000, reason);
      return false;
    }
    this.activeAbort = undefined;
    return true;
  }
}

/**
 * Node identity pins this tab has seen, by host. The first pin wins for the life of the tab, so a
 * later answer cannot swap a node key under an open terminal.
 */
const pins = new Map<string, Promise<NodePin>>();

/** The pin for `hostId`, fetched once per tab; a failed fetch is forgotten so a later try can retry. */
function pinFor(hostId: string, signal: AbortSignal): Promise<NodePin> {
  let pin = pins.get(hostId);
  if (!pin) {
    pin = fetchNodePin(hostId, { signal });
    pins.set(hostId, pin);
    pin.catch(() => {
      if (pins.get(hostId) === pin) pins.delete(hostId);
    });
  }
  return pin;
}

/** The roster pin status object on `window`, created on first use. */
function rosterStatus(): RosterPinStatus {
  return (window.__infraternalRosterPin ??= {
    last: "off",
    generation: undefined,
    lastCheckMs: undefined,
    adoptCode: adoptAnchorCode,
    code: anchorCode,
  });
}

/** The 16 bytes of a UUID string (the host ID is the host's roster installation ID). */
function uuidBytes(hostId: string): Uint8Array {
  const hex = hostId.replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/i.test(hex)) throw new Error("Browser mesh host ID is not a UUID");
  return Uint8Array.from({ length: 16 }, (_, i) => Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

/**
 * The node key for `hostId` from the roster this tab verified, or `undefined` when roster mode
 * is off (no anchor) or the roster does not list the host.
 *
 * Every open re-checks: it asks the server for changes after the saved generation (one small
 * request when nothing changed) and verifies them in WASM. A refusal (`tampered`, `rollback`,
 * `missing`) throws, so the open fails and the terminal takes its usual fallback to `/v1/ws`. No
 * stop screen yet: that waits for owner question B and its D452 grill.
 */
async function rosterPinFor(hostId: string, signal: AbortSignal): Promise<NodePin | undefined> {
  const status = rosterStatus();
  const anchor = await trustedAnchor();
  if (!anchor) {
    status.last = "off";
    return undefined;
  }
  const started = performance.now();
  try {
    await loadBrowserPeerWasm(undefined, undefined, signal);
    const saved = await savedRoster();
    const roster = await verifyRoster({
      anchor,
      ...(saved ? { saved } : {}),
      fetchPage: (after) => post<RosterPage>("roster", after === undefined ? {} : { after }, {}, signal),
    });
    try {
      if (roster.saved !== saved) await keepVerifiedRoster(roster.saved);
      const nodeHostId = uuidBytes(hostId);
      const nodeIdentity = roster.nodeIdentity(nodeHostId);
      status.last = "verified";
      status.generation = roster.generation;
      return nodeIdentity ? { nodeHostId, nodeIdentity } : undefined;
    } finally {
      roster.release();
    }
  } catch (error) {
    status.last = error instanceof Error ? error.message : String(error);
    throw error;
  } finally {
    status.lastCheckMs = performance.now() - started;
  }
}

/** Open one mesh socket to `hostId`, attaching `sessionId` when the terminal already has one. */
async function openToHost(hostId: string, sessionId: string | undefined, signal: AbortSignal): Promise<MeshPeerSocket> {
  const pin = (await rosterPinFor(hostId, signal)) ?? (await pinFor(hostId, signal));
  return openMeshPeerSocket({
    signal,
    targetHostId: hostId,
    ...pin,
    ...(sessionId ? { sessionId } : {}),
  });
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
    currentSocket = await openToHost(options.hostId, options.sessionId?.(), joinController.signal);
  } finally {
    document.removeEventListener("visibilitychange", onHideDuringJoin, { capture: true });
    signal?.removeEventListener("abort", onExternalAbort);
  }
  let nextMeshSocket: MeshPeerSocket | undefined = currentSocket;
  let disposed = false;
  const wakeGuard = new WakeAttemptGuard<MeshPeerSocket>();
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
      // Mesh path failed or timed out while waking: invalidate any late wake attempt so it
      // closes immediately instead of parking behind the healthy `/v1/ws` fallback (D422).
      wakeGuard.invalidate();
      setPath("server");
      const protocol = location.protocol === "https:" ? "wss:" : "ws:";
      return new WebSocket(`${protocol}//${location.host}/v1/ws`);
    },
  });

  const onVisibilityChange = (): void => {
    if (disposed) return;
    if (document.hidden) {
      wakeGuard.invalidate();
      if (nextMeshSocket && nextMeshSocket !== currentSocket) {
        nextMeshSocket.close(1000, "tab hidden");
        nextMeshSocket = undefined;
      }
      if (status.path === "mesh") {
        // Put the WireGuard peer to sleep: zero timers and zero WS frames while hidden.
        setPath("sleeping");
        currentSocket.sleep();
      }
    } else if (status.path === "sleeping") {
      const { gen, signal: wakeSignal } = wakeGuard.begin();
      const returnStart = performance.now();
      const sleepingSocket = currentSocket;
      void openToHost(options.hostId, options.sessionId?.(), wakeSignal).then((fresh) => {
        const eligible = !disposed && !document.hidden && status.path === "sleeping";
        if (!wakeGuard.acceptOrClose(gen, fresh, eligible, "stale wake socket retired")) {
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
        if (disposed || document.hidden || wakeSignal.aborted || status.path !== "sleeping") return;
        // Mesh wake failed: fall back silently to `/v1/ws`.
        wakeGuard.invalidate();
        nextMeshSocket = undefined;
        setPath("server");
        sleepingSocket.notifyWakeClose();
        connection.connectNow();
      });
    }
  };

  const unsubscribeFlag = onBrowserMeshPeerFlagChange((enabled) => {
    if (enabled || disposed) return;
    wakeGuard.invalidate();
    if (nextMeshSocket && nextMeshSocket !== currentSocket) {
      nextMeshSocket.close(1000, "developer switch turned off");
      nextMeshSocket = undefined;
    }
    if (status.path === "mesh" || status.path === "sleeping") {
      const retiring = currentSocket;
      setPath("server");
      retiring.close(1000, "developer switch turned off");
      connection.connectNow();
    }
  });

  document.addEventListener("visibilitychange", onVisibilityChange, { capture: true });
  window.__infraternalBrowserMeshPeer = status;

  return {
    connection,
    socket: currentSocket,
    dispose() {
      disposed = true;
      wakeGuard.invalidate();
      unsubscribeFlag();
      document.removeEventListener("visibilitychange", onVisibilityChange, { capture: true });
      setWindowRoute(windowId, undefined);
      if (window.__infraternalBrowserMeshPeer === status) {
        delete window.__infraternalBrowserMeshPeer;
      }
      if (nextMeshSocket && nextMeshSocket !== currentSocket) {
        nextMeshSocket.close(1000, "mesh terminal closed");
        nextMeshSocket = undefined;
      }
      connection.dispose();
      currentSocket.close(1000, "mesh terminal closed");
    },
  };
}
