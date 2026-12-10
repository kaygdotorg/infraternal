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
 * the passkey-signed roster first (see {@link rosterPinFor}), and a host's key comes only from that
 * roster. A failed check, a host the roster does not list, or a node that cannot prove the rostered
 * key stops the terminal with {@link MeshIdentityStop}: it never falls back to the server path,
 * because that path would show whatever the server chose (D491). Only a browser without an anchor
 * (today every real deployment: no roster genesis and no agent roster keys yet, #801 U5) keeps the
 * first key the server names for the tab, and keeps the D422 fallback, as before.
 *
 * Extension route (#784 U7a): when this browser's extension is linked, a terminal rides the extension's peer instead
 * of the page's (`browser-extension-terminal.ts`). The hidden-tab sleep, the route labels and the fallback below are
 * shared; only the socket source differs, chosen once per terminal.
 */
import { MuxConnection } from "./connection";
import { isBrowserMeshPeerEnabled, onBrowserMeshPeerFlagChange } from "./browser-peer-flag";
import { readLinkRecord } from "./browser-extension-link";
import {
  noteExtensionFallback,
  openExtensionRoute,
  terminalRoute,
  type ExtensionRoute,
  type ExtensionRouteDeps,
} from "./browser-extension-terminal";
import {
  fetchNodePin,
  loadBrowserPeerWasm,
  NodeIdentityRefusedError,
  openMeshPeerSocket,
  type MeshPeerMetrics,
  type MeshPeerOptions,
  type MeshPeerSocket,
  type NodePin,
} from "../../../packages/browser-peer/src/index";
import { sameRoster, verifyRoster, type RosterPage, type VerifiedRoster } from "../../../packages/browser-peer/src/roster";
import { post } from "./auth";
// Re-exported so the window code reaches the stop's copy through this on-demand chunk only.
export { identityUnconfirmedRefusal } from "./terminal-refusal";
import { adoptAnchorCode, anchorCode, keepVerifiedRoster, savedRoster, trustedAnchor } from "./roster-anchor.on-demand";

/** Active transport path reported to Connection Details and diagnostics (D422). */
export type BrowserMeshPath = "mesh" | "server" | "sleeping";

/** Why a roster-mode open stopped: the check failed, the roster does not list the host, or the node failed its proof. */
export type MeshStopReason = "refused" | "unlisted" | "proof";

/**
 * A mesh open that must stop the terminal instead of falling back to `/v1/ws` (D491, #580).
 *
 * Thrown only when this browser holds a roster anchor. The caller shows the window's existing
 * refusal state with one plain line and opens no server-path terminal for it.
 */
export class MeshIdentityStop extends Error {
  /** What failed; for diagnostics, never shown as product copy. */
  readonly reason: MeshStopReason;

  /** Stop for `reason`, keeping the underlying error as `cause`. */
  constructor(reason: MeshStopReason, cause?: unknown) {
    super(`Browser mesh stopped (${reason})`, cause === undefined ? undefined : { cause });
    this.name = "MeshIdentityStop";
    this.reason = reason;
  }
}

/** Read-only non-secret status exposed on `window` for Connection Details and measurements. */
export interface BrowserMeshPeerStatus {
  /** True while the terminal is actively riding the encrypted WireGuard mesh peer. */
  active: boolean;
  /** Current path: `"mesh"`, `"server"` (silent fallback), or `"sleeping"` (hidden tab). */
  path: BrowserMeshPath;
  /** Whose peer carries the mesh path: the page's own, or this browser's extension (#784 U7a). */
  via: "page" | "extension";
  /** Last measured time in milliseconds from tab return (`visibilitychange`) to mesh socket ready. */
  lastReturnMs: number | undefined;
  /** Live metrics for the active or last mesh socket; `undefined` on the extension route, whose peer runs in its worker. */
  metrics(): MeshPeerMetrics | undefined;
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
  /**
   * Called once when a wake after a hidden spell stops with {@link MeshIdentityStop}. The
   * connection is already disposed by then (no fallback to `/v1/ws`); the caller shows the stop.
   */
  onStopped?(stop: MeshIdentityStop): void;
  /** Stand-ins for tests; production leaves this out and gets the real switch, storage, peer and extension. */
  deps?: TerminalRouteDeps;
}

/** What choosing and opening a terminal's route depends on; every field defaults to the real one. */
export interface TerminalRouteDeps {
  /** The Developer switch. */
  enabled?(): boolean;
  /** Where the extension link record lives. */
  storage?: Pick<Storage, "getItem">;
  /** The in-page peer's open. */
  mesh?: MeshOpenDeps;
  /** The extension's ticket, check and port. */
  extension?: ExtensionRouteDeps;
}

/** A socket one of the two peers hands to `MuxConnection`: the page's own, or the extension's route. */
type RouteSocket = MeshPeerSocket | ExtensionRoute;

/** The extension link record, or `undefined` when there is none or storage is unavailable. */
function linkRecord(storage: Pick<Storage, "getItem"> | undefined) {
  try {
    return readLinkRecord(storage ?? window.localStorage);
  } catch {
    return undefined;
  }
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

/** What a roster check found for one host: the verified generation and the host's key, if listed. */
export interface RosterKey {
  /** The verified roster generation. */
  generation: number;
  /** The node identity key the roster lists for the host, or `undefined` when it does not list it. */
  nodeIdentity: Uint8Array | undefined;
}

/**
 * What opening a mesh socket depends on. The defaults are the real roster check, first-key pin and
 * socket; tests pass stand-ins to check the stop rules without IndexedDB, WASM or a relay.
 */
export interface MeshOpenDeps {
  /** The anchor this browser trusts, or `undefined` when it has none (roster mode off). */
  trustedAnchor(): Promise<Uint8Array | undefined>;
  /** Verify the roster from `anchor` and look up `hostId` (16 bytes); throws a refusal or a fetch error. */
  rosterKey(anchor: Uint8Array, hostId: Uint8Array, signal: AbortSignal): Promise<RosterKey>;
  /** The first key the server names for a host, kept for the tab (roster mode off only). */
  firstPin(hostId: string, signal: AbortSignal): Promise<NodePin>;
  /** Open the mesh socket. */
  open(options: MeshPeerOptions): Promise<MeshPeerSocket>;
  /** Where the check reports; defaults to the status object on `window`. */
  status?: RosterPinStatus;
}

/**
 * The roster this tab verified last (#580 review P2.7). Kept for the life of the tab so an open
 * whose check finds no change does no database read of the saved copy and no WASM work: one small
 * request, then a map lookup. A newer roster replaces it; the old one is freed then.
 */
let verified: VerifiedRoster | undefined;

/**
 * The real roster check: load the verifier, catch up from the tab's last roster (or the saved copy
 * on the first open), keep what verified, and look up the host. The lookup happens before any
 * further wait, so a concurrent check cannot free the roster under it.
 */
async function rosterKey(anchor: Uint8Array, hostId: Uint8Array, signal: AbortSignal): Promise<RosterKey> {
  await loadBrowserPeerWasm(undefined, undefined, signal);
  const reuse = verified && sameRoster(verified.saved.anchor, anchor) ? verified : undefined;
  const saved = reuse?.saved ?? (await savedRoster());
  const roster = await verifyRoster({
    anchor,
    ...(saved ? { saved } : {}),
    ...(reuse ? { current: reuse } : {}),
    fetchPage: (after) => post<RosterPage>("roster", after === undefined ? {} : { after }, {}, signal),
  });
  const found = { generation: roster.generation, nodeIdentity: roster.nodeIdentity(hostId) };
  if (roster !== verified) {
    const previous = verified;
    verified = roster;
    previous?.release();
  }
  if (roster.saved !== saved) await keepVerifiedRoster(roster.saved);
  return found;
}

/** The production dependencies of {@link openToHost}. */
const realDeps: MeshOpenDeps = { trustedAnchor, rosterKey, firstPin: pinFor, open: openMeshPeerSocket };

/** Whether `error` is a cancellation (hide, dispose, switch-off), which is never a stop. */
function isAbort(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

/**
 * The node key for `hostId` from the roster this tab verified (roster mode: this browser holds
 * `anchor`).
 *
 * Every open re-checks: it asks the server for changes after the tab's generation (one small
 * request when nothing changed) and verifies only those in WASM. Anything but a cancellation that
 * keeps the check from naming a key throws {@link MeshIdentityStop}: a refused roster (`tampered`,
 * `rollback`, `missing`, `malformed`), a roster request the server fails (else failing it would be
 * a way around the check), and a host the roster does not list. The status says `verified` only
 * when the key came from the roster; `lastCheckMs` runs from `started`, before the anchor read.
 */
async function rosterPinFor(
  hostId: string,
  anchor: Uint8Array,
  signal: AbortSignal,
  deps: MeshOpenDeps,
  status: RosterPinStatus,
  started: number,
): Promise<NodePin> {
  try {
    const nodeHostId = uuidBytes(hostId);
    const found = await deps.rosterKey(anchor, nodeHostId, signal);
    status.generation = found.generation;
    if (!found.nodeIdentity) throw new MeshIdentityStop("unlisted");
    status.last = "verified";
    return { nodeHostId, nodeIdentity: found.nodeIdentity };
  } catch (error) {
    status.last = error instanceof Error ? error.message : String(error);
    if (error instanceof MeshIdentityStop || isAbort(error) || signal.aborted) throw error;
    throw new MeshIdentityStop("refused", error);
  } finally {
    status.lastCheckMs = performance.now() - started;
  }
}

/**
 * Open one mesh socket to `hostId`, attaching `sessionId` when the terminal already has one.
 *
 * In roster mode the check runs alongside the lease request and gates the relay connection, so it
 * adds no round trip of its own (#580 review P2.7); a stop ends the open with
 * {@link MeshIdentityStop}, and so does a node that cannot prove the rostered key. Without an
 * anchor, the first key the server names is used and a proof failure stays an ordinary failure
 * with the usual fallback. Exported for tests, which pass `deps`.
 */
export async function openToHost(
  hostId: string,
  sessionId: string | undefined,
  signal: AbortSignal,
  deps: MeshOpenDeps = realDeps,
): Promise<MeshPeerSocket> {
  const status = deps.status ?? rosterStatus();
  const started = performance.now();
  const anchor = await deps.trustedAnchor();
  const session = sessionId ? { sessionId } : {};
  if (!anchor) {
    status.last = "off";
    return deps.open({ signal, targetHostId: hostId, ...(await deps.firstPin(hostId, signal)), ...session });
  }
  const nodePin = rosterPinFor(hostId, anchor, signal, deps, status, started);
  // The open reports the pin's failure itself; this keeps an early one from also being unhandled.
  nodePin.catch(() => undefined);
  try {
    return await deps.open({ signal, targetHostId: hostId, nodePin, ...session });
  } catch (error) {
    if (error instanceof NodeIdentityRefusedError) throw new MeshIdentityStop("proof", error);
    throw error;
  }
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
 * fallback to `/v1/ws`, except after a {@link MeshIdentityStop}: a first join throws it, and a wake
 * disposes the connection and reports it through `onStopped`.
 *
 * The peer is chosen once, here, by {@link terminalRoute}: the extension's when this browser linked it and holds no
 * roster anchor, else the page's. A first join that fails throws (the caller keeps its `/v1/ws` terminal); the extension route never throws
 * {@link MeshIdentityStop}, since it has no roster check of its own (see `browser-extension-terminal.ts`).
 */
export async function connectBrowserMeshMux(options: ConnectBrowserMeshOptions): Promise<{
  connection: MuxConnection;
  socket: RouteSocket;
  dispose(): void;
}> {
  const { windowId, signal } = options;
  const deps = options.deps ?? {};
  const link = linkRecord(deps.storage);
  const enabled = deps.enabled?.() ?? isBrowserMeshPeerEnabled();
  // The anchor is read only when the extension could win; a roster browser keeps the in-page peer (D491).
  const anchored = enabled && link !== undefined && (await (deps.mesh ?? realDeps).trustedAnchor()) !== undefined;
  const route = terminalRoute(enabled, link, anchored);
  if (route === "server") {
    // The switch went off between the caller's check and now: the caller keeps its `/v1/ws` terminal.
    throw new DOMException("Browser mesh peer switched off", "AbortError");
  }
  const via = route === "extension" ? "extension" : "page";
  /**
   * Open one route socket with this terminal's peer; a wake calls it again for a fresh one. A wake on the extension
   * route reads the anchor again: a browser that adopted one meanwhile must not reopen without the roster check
   * (D491), so that open fails and the terminal falls back; its next terminal takes the in-page roster peer.
   */
  const openRoute = async (sessionId: string | undefined, routeSignal: AbortSignal): Promise<RouteSocket> => {
    if (route !== "extension" || !link) return openToHost(options.hostId, sessionId, routeSignal, deps.mesh);
    if ((await (deps.mesh ?? realDeps).trustedAnchor()) !== undefined) {
      throw new DOMException("This browser now holds a roster anchor", "NotAllowedError");
    }
    return openExtensionRoute(link.id, options.hostId, sessionId, routeSignal, deps.extension);
  };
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

  let currentSocket: RouteSocket;
  try {
    currentSocket = await openRoute(options.sessionId?.(), joinController.signal);
  } finally {
    document.removeEventListener("visibilitychange", onHideDuringJoin, { capture: true });
    signal?.removeEventListener("abort", onExternalAbort);
  }
  let nextMeshSocket: RouteSocket | undefined = currentSocket;
  let disposed = false;
  const wakeGuard = new WakeAttemptGuard<RouteSocket>();
  let lastReturnMs: number | undefined;

  const setPath = (path: BrowserMeshPath): void => {
    status.active = path === "mesh";
    status.path = path;
    setWindowRoute(windowId, path);
  };

  const status: BrowserMeshPeerStatus = {
    active: true,
    path: "mesh",
    via,
    lastReturnMs: undefined,
    metrics: () => ("metrics" in currentSocket ? currentSocket.metrics() : undefined),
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
      // An extension route that closed while in use is counted here; a failed open or wake was counted by its opener
      // and left the path at "server" already.
      if (via === "extension" && status.path === "mesh") noteExtensionFallback("dropped");
      setPath("server");
      const protocol = location.protocol === "https:" ? "wss:" : "ws:";
      return new WebSocket(`${protocol}//${location.host}/v1/ws`);
    },
  });

  /** End the terminal's connection for a roster-mode stop, with no server-path fallback, and tell the caller once. */
  const stop = (error: MeshIdentityStop): void => {
    if (disposed) return;
    disposed = true;
    unsubscribeFlag();
    document.removeEventListener("visibilitychange", onVisibilityChange, { capture: true });
    setWindowRoute(windowId, undefined);
    if (window.__infraternalBrowserMeshPeer === status) delete window.__infraternalBrowserMeshPeer;
    connection.dispose();
    currentSocket.close(1000, "mesh identity stop");
    options.onStopped?.(error);
  };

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
      void openRoute(options.sessionId?.(), wakeSignal).then((fresh) => {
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
      }, (error: unknown) => {
        if (disposed || document.hidden || wakeSignal.aborted || status.path !== "sleeping") return;
        if (error instanceof MeshIdentityStop) {
          // A roster-mode stop never falls back (D491): end the connection and let the window say so.
          wakeGuard.invalidate();
          nextMeshSocket = undefined;
          stop(error);
          return;
        }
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
