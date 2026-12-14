// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Every web terminal's connection to its device: the private mesh path (D163, D422 as amended, D491, #580, #893).
 *
 * A terminal window gets one `MuxConnection` whose sockets come from {@link createMeshTerminalConnection}'s source. Each
 * connect leases afresh for the window's current session and opens an encrypted tunnel to the device through
 * `packages/browser-peer` (or, later, this browser's extension). There is no other path: the server never carries a
 * terminal's content, so nothing here ever opens `/v1/ws`.
 *
 * The rules, in the order a connect applies them:
 * - **Keys come from the roster only** ({@link pinMode}). Without a trusted anchor in this browser, nothing is asked of
 *   the server and the window shows the `unverified` refusal; it asks again when the browser gains an anchor. With an
 *   anchor, the device key comes from the passkey-signed roster ({@link rosterPinFor}), checked before the lease.
 * - **Identity failures stop** ({@link MeshIdentityStop}): a refused roster check, a device the roster does not list, a
 *   lease naming another device, or a device that cannot prove its key. The window shows the stop; nothing retries.
 * - **Refusals are answers** (`MeshRefused`): an ended session, a session from before the update, a permission or a
 *   device that would not start a shell. The window shows the matching refusal; nothing retries by itself.
 * - **Everything else is passing**: a busy server, a relay drop, a timeout, a failed wake. The connection tries again
 *   on the shared backoff (2, 4, 8, 16, then every 30 s), at once on page show, back online, the device coming back
 *   and "Try again"; a device that cannot serve private terminals yet is asked every 5 minutes.
 * - **A hidden tab leases nothing** (D422): the peer sleeps (no timers, no relay socket), and the next lease waits until
 *   the page is shown.
 */
import { MuxConnection } from "./connection";
import { readLinkRecord } from "./browser-extension-link";
import { ExtensionAbsent, noteExtensionDrop, openExtensionRoute, type ExtensionRoute, type ExtensionRouteDeps } from "./browser-extension-terminal";
import {
  fetchNodePin,
  FirstPins,
  loadBrowserPeerWasm,
  MeshRefused,
  NodeIdentityRefusedError,
  openMeshPeerSocket,
  readRefusalReason,
  type MeshPeerMetrics,
  type MeshPeerOptions,
  type MeshPeerSocket,
  type MeshRefusalReason,
  type NodePin,
} from "../../../packages/browser-peer/src/index";
import { sameRoster, verifyRoster, type RosterPage, type VerifiedRoster } from "../../../packages/browser-peer/src/roster";
import { post } from "./auth";
import { NOT_YET_RETRY_MS, retryAfter } from "./retry-schedule";
// Re-exported so the window code reaches the refusal copy through this on-demand chunk only.
export { accountUnconfirmedRefusal, identityUnconfirmedRefusal, privateWaitMessage, unverifiedRefusal } from "./terminal-refusal";
export { MeshRefused, type MeshRefusalReason } from "../../../packages/browser-peer/src/index";
import { adoptAnchorCode, anchorCode, keepVerifiedRoster, onAnchorChanged, rosterStart, trustedAnchor, type RosterStart } from "./roster-anchor.on-demand";
// Preview builds only: production builds resolve this import to an empty module (build.ts, `leave-out-mockups`).
import { previewPrivatePath } from "./mock-private-path.preview";

/** True only in builds made with INFRATERNAL_CLUSTERS_PREVIEW=1 (see build.ts); undefined under `bun test`. */
declare const __CLUSTERS_PREVIEW__: boolean;

/**
 * Whether this build may use the test double's private path (`mock-private-path.preview.ts`). A constant `false` in
 * production builds, so the bundler drops every branch that reads it.
 */
const previewBuild = typeof __CLUSTERS_PREVIEW__ !== "undefined" && __CLUSTERS_PREVIEW__;

/** The preview path's entry, or `undefined` where the build left the module out (its stand-in exports `undefined`). */
const previewEntry = previewPrivatePath as typeof previewPrivatePath | undefined;

/**
 * Where a terminal may take a device's key from:
 * - `roster-only`: only from the passkey-signed roster, checked against this browser's anchor. A browser without an
 *   anchor opens no terminal (`unverified`).
 * - `server-named`: a browser without an anchor takes the first key the server names for the tab. An active server could
 *   swap it.
 */
export type PinMode = "roster-only" | "server-named";

/**
 * The rule in force: roster-only (plan r5 §4, built as the fail-closed default for the owner to confirm, #893). It is a
 * code constant, never a setting. Changing it is the one-line switch the owner's morning question (b)/(a) names, with
 * its test in `browser-peer.test.ts`.
 */
export const pinMode = "roster-only" as PinMode;

/** A terminal's path as Connection Details shows it: on the private tunnel, asleep while hidden, or not connected yet. */
export type BrowserMeshPath = "mesh" | "sleeping" | "waiting";

/** Why an open stopped on identity: the check failed, the roster does not list the device, or the device failed its proof. */
export type MeshStopReason = "refused" | "unlisted" | "proof";

/**
 * A private open that must stop the terminal for good (D491, #580): the device's identity could not be established.
 * The window shows its refusal state with one plain line; nothing retries and no other path exists.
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

/** Read-only non-secret status exposed on `window` for Connection Details and measurements (the last terminal opened). */
export interface BrowserMeshPeerStatus {
  /** True while the terminal is on the private tunnel. */
  active: boolean;
  /** Current path. */
  path: BrowserMeshPath;
  /** Whose peer carries the tunnel: the page's own, or this browser's extension (#784 U7a). */
  via: "page" | "extension";
  /** Milliseconds from the tab being shown again to the fresh tunnel being ready, for the last wake. */
  lastReturnMs: number | undefined;
  /** Live metrics for the current tunnel; `undefined` on the extension route, whose peer runs in its worker. */
  metrics(): MeshPeerMetrics | undefined;
  /** Close the current tunnel, to measure a drop: the connection leases a fresh one privately. */
  simulateMeshDrop(): void;
}

/** Non-secret roster pin status and the pin code hooks, for measurements. */
export interface RosterPinStatus {
  /** Result of the last roster check: `unverified` (no anchor), `verified`, or the refusal message. */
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

/** Format the Connection Details reach label for one terminal window from its path. */
export function formatBrowserMeshReach(path: BrowserMeshPath | undefined): string {
  if (path === "mesh") return "Mesh peer (WireGuard via relay)";
  if (path === "sleeping") return "Mesh peer (sleeping while hidden)";
  return "Not connected privately yet";
}

/** Node identity pins this tab has seen, by host: the first one wins for the life of the tab (`server-named` mode only). */
const pins = new FirstPins();

/** The pin for `hostId`, fetched once per tab; a failed fetch is forgotten so a later try can retry. */
function pinFor(hostId: string, signal: AbortSignal): Promise<NodePin> {
  return pins.get(hostId, () => fetchNodePin(hostId, { signal }));
}

/** The roster pin status object on `window`, created on first use. */
function rosterStatus(): RosterPinStatus {
  return (window.__infraternalRosterPin ??= {
    last: "unverified",
    generation: undefined,
    lastCheckMs: undefined,
    adoptCode: adoptAnchorCode,
    code: anchorCode,
  });
}

/** The 16 bytes of a UUID string (the device ID is its roster installation ID). */
function uuidBytes(hostId: string): Uint8Array {
  const hex = hostId.replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/i.test(hex)) throw new Error("Browser mesh host ID is not a UUID");
  return Uint8Array.from({ length: 16 }, (_, i) => Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

/** What a roster check found for one device: the verified generation and the device's key, if listed. */
export interface RosterKey {
  /** The verified roster generation. */
  generation: number;
  /** The node identity key the roster lists for the device, or `undefined` when it does not list it. */
  nodeIdentity: Uint8Array | undefined;
}

/**
 * What opening a private socket depends on. The defaults are the real anchor, roster check, pin and socket; tests pass
 * stand-ins to check the rules without IndexedDB, WASM or a relay.
 */
export interface MeshOpenDeps {
  /** The anchor this browser trusts, or `undefined` when it has none. */
  trustedAnchor(): Promise<Uint8Array | undefined>;
  /** Verify the roster from `anchor` and look up `hostId` (16 bytes); throws a refusal or a fetch error. */
  rosterKey(anchor: Uint8Array, hostId: Uint8Array, signal: AbortSignal): Promise<RosterKey>;
  /** The first key the server names for a device (`server-named` mode only; never called while roster-only). */
  firstPin(hostId: string, signal: AbortSignal): Promise<NodePin>;
  /** Open the private socket. */
  open(options: MeshPeerOptions): Promise<MeshPeerSocket>;
  /** Where the check reports; defaults to the status object on `window`. */
  status?: RosterPinStatus;
  /**
   * Tests only: run under another rule than {@link pinMode}, to exercise the code `server-named` keeps (the extension
   * route, the first-key pin). Production never passes it; the rule is the constant, not a setting.
   */
  pinMode?: PinMode;
}

/**
 * The roster this tab verified last (#580 review P2.7). Kept for the life of the tab so an open whose check finds no
 * change does no database read of the saved copy and no WASM work: one small request, then a map lookup. A newer
 * roster replaces it; the old one is freed then. A missing anchor frees it too (#893, plan r6 §3).
 */
let verified: VerifiedRoster | undefined;

/** Free the tab's verified roster, so nothing checked under a lost anchor is reused. */
function forgetVerified(): void {
  const previous = verified;
  verified = undefined;
  previous?.release();
}

/**
 * The real roster check: load the verifier, catch up from the tab's last roster (or the saved copy on the first open),
 * keep what verified, and look up the device. The lookup happens before any further wait, so a concurrent check cannot
 * free the roster under it.
 */
async function rosterKey(anchor: Uint8Array, hostId: Uint8Array, signal: AbortSignal): Promise<RosterKey> {
  await loadBrowserPeerWasm(undefined, undefined, signal);
  const reuse = verified && sameRoster(verified.saved.anchor, anchor) ? verified : undefined;
  // The saved copy and an older copy's head come from one read, so another tab's save never falls between them (#951).
  const { saved, seen }: RosterStart = reuse ? { saved: reuse.saved } : await rosterStart(anchor);
  const roster = await verifyRoster({
    anchor,
    ...(saved ? { saved } : {}),
    ...(seen ? { seen } : {}),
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

/** Whether `error` is a cancellation (hide, dispose, a superseded connect), which is never a stop. */
function isAbort(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

/**
 * The device key for `hostId` from the roster this tab verified (this browser holds `anchor`).
 *
 * Every open re-checks: it asks the server for changes after the tab's generation (one small request when nothing
 * changed) and verifies only those in WASM. Anything but a cancellation that keeps the check from naming a key throws
 * {@link MeshIdentityStop}: a refused roster (`tampered`, `rollback`, `missing`, `malformed`), a roster request the
 * server fails (else failing it would be a way around the check), and a device the roster does not list. The status
 * says `verified` only when the key came from the roster; `lastCheckMs` runs from `started`, before the anchor read.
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
 * Open one private socket to `hostId`, attaching `sessionId` when the terminal already has one; `onLeaseSession` hears
 * the session a new-shell lease names, before the relay opens.
 *
 * The roster check runs first and the lease only after it (plan r6 §2), so a failed check never reaches the server.
 * Rejects with `MeshRefused("unverified")` when this browser holds no anchor (roster-only), with
 * {@link MeshIdentityStop} for an identity failure (including a lease naming another device and a failed proof), with
 * `MeshRefused` for any other refusal or passing failure, or with the abort. Exported for tests, which pass `deps`.
 */
export async function openToHost(
  hostId: string,
  sessionId: string | undefined,
  signal: AbortSignal,
  deps: MeshOpenDeps = realDeps,
  onLeaseSession?: (sessionId: string) => void,
): Promise<MeshPeerSocket> {
  const status = deps.status ?? rosterStatus();
  const started = performance.now();
  const anchor = await deps.trustedAnchor();
  const extra = { ...(sessionId ? { sessionId } : {}), ...(onLeaseSession ? { onLeaseSession } : {}) };
  let pin: NodePin;
  if (!anchor) {
    // Nothing verified under an anchor that is gone may be reused (plan r6 §3).
    forgetVerified();
    if ((deps.pinMode ?? pinMode) === "roster-only") {
      status.last = "unverified";
      throw new MeshRefused("unverified");
    }
    status.last = "off";
    pin = await deps.firstPin(hostId, signal);
  } else {
    pin = await rosterPinFor(hostId, anchor, signal, deps, status, started);
  }
  try {
    return await deps.open({ signal, targetHostId: hostId, nodeHostId: pin.nodeHostId, nodeIdentity: pin.nodeIdentity, ...extra });
  } catch (error) {
    if (error instanceof NodeIdentityRefusedError) throw new MeshIdentityStop("proof", error);
    throw error;
  }
}

/** Update the per-terminal route map entry for `windowId`. */
function setWindowRoute(windowId: string, path: BrowserMeshPath | undefined): void {
  if (typeof window === "undefined") return;
  const routes = (window.__infraternalBrowserMeshRoutes ??= {});
  if (path === undefined) delete routes[windowId];
  else routes[windowId] = path;
}

/** The extension link record, or `undefined` when there is none or storage is unavailable. */
function linkRecord(storage: Pick<Storage, "getItem"> | undefined) {
  try {
    return readLinkRecord(storage ?? window.localStorage);
  } catch {
    return undefined;
  }
}

/** What choosing and opening a terminal's route depends on; every field defaults to the real one. */
export interface TerminalRouteDeps {
  /** Where the extension link record lives. */
  storage?: Pick<Storage, "getItem">;
  /** The in-page peer's open. */
  mesh?: MeshOpenDeps;
  /** The extension's ticket, check and port. */
  extension?: ExtensionRouteDeps;
  /** Tests only: the rule to run under instead of {@link pinMode} (see {@link MeshOpenDeps.pinMode}). */
  pinMode?: PinMode;
}

/** A socket one of the two peers hands to `MuxConnection`: the page's own, or the extension's route. */
type RouteSocket = MeshPeerSocket | ExtensionRoute;

/**
 * The typed form of a failed extension open: a refusal or an abort stays as it is; anything else carrying a reason word
 * is read through the shared list (an unknown one reads `unavailable`).
 */
function extensionFailure(error: unknown): unknown {
  if (error instanceof MeshRefused || isAbort(error)) return error;
  const reason = error instanceof Error ? (error as Error & { reason?: unknown }).reason : undefined;
  return new MeshRefused(readRefusalReason(reason), error);
}

/** Where the open is going and what it may report, for {@link openRoute}. */
interface RouteRequest {
  hostId: string;
  sessionId: string | undefined;
  signal: AbortSignal;
  deps: TerminalRouteDeps;
  onLeaseSession: ((sessionId: string) => void) | undefined;
  /** Told which peer carries the socket that is about to open. */
  via(peer: "page" | "extension"): void;
}

/**
 * Choose this connect's route and open it (plan r3 §3: chosen on every connect, not once per terminal).
 *
 * Roster-only is checked first (plan r6 §3): a browser without an anchor stops at `unverified` before the extension is
 * asked for anything, so no ticket is minted and no extension pin is fetched. A browser with an anchor keeps the page's
 * roster peer (D491). The extension is used only where the rules allow a key the server names; an extension that is
 * missing, paused or unlinked hands this connect to the page's peer.
 */
async function openRoute(request: RouteRequest): Promise<RouteSocket> {
  const mode = request.deps.pinMode ?? pinMode;
  const mesh = { ...(request.deps.mesh ?? realDeps), pinMode: mode };
  const anchored = (await mesh.trustedAnchor()) !== undefined;
  if (!anchored && mode === "roster-only") {
    forgetVerified();
    (mesh.status ?? rosterStatus()).last = "unverified";
    throw new MeshRefused("unverified");
  }
  const link = anchored ? undefined : linkRecord(request.deps.storage);
  if (link) {
    try {
      request.via("extension");
      return await openExtensionRoute(link.id, request.hostId, request.sessionId, request.signal, request.deps.extension);
    } catch (error) {
      // Missing, paused or unlinked: this connect uses the page's own peer (plan r3 §3, r4 §4), never another path.
      if (!(error instanceof ExtensionAbsent)) throw extensionFailure(error);
    }
  }
  request.via("page");
  return openToHost(request.hostId, request.sessionId, request.signal, mesh, request.onLeaseSession);
}

/** What a terminal window hears about its private connection, so it can show the matching state. */
export type MeshTerminalState =
  /** A tunnel is ready; the terminal attaches on it. */
  | { kind: "open" }
  /** No tunnel yet, and the connection keeps trying: `unavailable` on the backoff, `no_private_route` every 5 min. */
  | { kind: "waiting"; reason: "unavailable" | "no_private_route" }
  /** The device or server answered with a refusal; nothing retries until the person acts (or, for `unverified`, an anchor arrives). */
  | { kind: "refused"; reason: Exclude<MeshRefusalReason, "unavailable" | "no_private_route"> }
  /** The device's identity could not be established; the terminal stops for good. */
  | { kind: "stopped"; stop: MeshIdentityStop };

/**
 * A terminal window's private connection, as {@link createMeshTerminalConnection} makes it.
 *
 * `retryIfWaiting` is the only kick a hint from outside the window may give (its device came back online in the list):
 * it asks at once when the connection is still trying, and does nothing after a refusal or an identity stop. Those
 * wait for the person ("Try again") or, for `unverified`, for this browser to gain an anchor. `connection.connectNow`
 * is the person's own retry and would restart a stopped connection, so a hint must never call it.
 */
export interface MeshTerminalConnection {
  /** The connection the terminal rides; every socket it gets is a fresh private tunnel. */
  connection: MuxConnection;
  /** Asks now instead of at the end of the wait, only while the connection is still trying (see the interface comment). */
  retryIfWaiting(): void;
  /** Ends the connection, its tunnel and its listeners. The session keeps running on the device. */
  dispose(): void;
}

/** Options for {@link createMeshTerminalConnection}. */
export interface MeshTerminalOptions {
  /** Terminal window identifier, to scope Connection Details route labels per terminal. */
  windowId: string;
  /** The device the terminal runs on, or `undefined` for the server's own device, which has no private route yet. */
  hostId: string | undefined;
  /** The window's current session, read at every connect: a lease attaches to it, or opens a new shell when there is none. */
  sessionId(): string | undefined;
  /** A new-shell lease named its session; store it so a retry attaches instead of opening a second shell. */
  onLeaseSession?(sessionId: string): void;
  /** The connection's state changed (see {@link MeshTerminalState}). */
  onState?(state: MeshTerminalState): void;
  /** Stand-ins for tests; production leaves this out. */
  deps?: TerminalRouteDeps;
}

/**
 * Make a terminal window's connection: a `MuxConnection` whose every socket is a fresh private tunnel to the window's
 * device, leased for its current session (plan r2 §3). Nothing is asked until the terminal opens its stream, and
 * nothing while the tab is hidden. See the module comment for how each failure is handled.
 *
 * `dispose` ends the connection, its tunnel and its listeners. The session keeps running on the device.
 */
export function createMeshTerminalConnection(options: MeshTerminalOptions): MeshTerminalConnection {
  const { windowId } = options;
  const deps = options.deps ?? {};
  let current: RouteSocket | undefined;
  let disposed = false;
  let lastState: MeshTerminalState | undefined;
  /** When the tab was shown again after the tunnel slept, until the fresh tunnel is ready. */
  let wokeAt: number | undefined;

  const status: BrowserMeshPeerStatus = {
    active: false,
    path: "waiting",
    via: "page",
    lastReturnMs: undefined,
    metrics: () => (current && "metrics" in current ? current.metrics() : undefined),
    simulateMeshDrop: () => { if (status.path === "mesh") current?.close(4006, "simulated mesh drop"); },
  };
  const setPath = (path: BrowserMeshPath): void => {
    status.active = path === "mesh";
    status.path = path;
    setWindowRoute(windowId, path);
  };
  const report = (state: MeshTerminalState): void => {
    lastState = state;
    if (!disposed) options.onState?.(state);
  };
  setPath("waiting");

  /** How long to wait after a failed connect, or `undefined` to stop until the person acts. */
  const decide = (error: unknown, failures: number): number | undefined => {
    if (disposed) return undefined;
    current = undefined;
    setPath("waiting");
    if (error instanceof MeshIdentityStop) { report({ kind: "stopped", stop: error }); return undefined; }
    const reason = error instanceof MeshRefused ? error.reason : "unavailable";
    if (reason === "unavailable") { report({ kind: "waiting", reason }); return retryAfter(failures); }
    if (reason === "no_private_route") { report({ kind: "waiting", reason }); return NOT_YET_RETRY_MS; }
    report({ kind: "refused", reason });
    return undefined;
  };

  /** The tunnel ended while the window used it (not a sleep): count an extension drop and show the waiting path. */
  const onConnectionChange = (connected: boolean): void => {
    if (connected || disposed || status.path !== "mesh") return;
    if (status.via === "extension") noteExtensionDrop();
    current = undefined;
    setPath("waiting");
  };

  const connection = new MuxConnection({
    onConnectionChange,
    socketSource: async (signal) => {
      // Preview builds against the test double: its fake device and tunnel, below the same checks (#893). Never in
      // production, and never when a test passes its own deps.
      const preview = previewBuild && previewEntry && !options.deps ? await previewEntry(realDeps) : undefined;
      // The server's own device has no private route yet (plan r2 §3): answered here, with no lease call.
      const hostId = options.hostId ?? preview?.ownDevice;
      if (!hostId) throw new MeshRefused("no_private_route");
      const socket = await openRoute({
        hostId,
        sessionId: options.sessionId(),
        signal,
        deps: preview ? { ...deps, mesh: preview.mesh } : deps,
        onLeaseSession: options.onLeaseSession,
        via: (peer) => { status.via = peer; },
      });
      if (disposed || signal.aborted) {
        socket.close(1000, "terminal closed");
        throw new DOMException("Private connection superseded", "AbortError");
      }
      current = socket;
      setPath("mesh");
      if (wokeAt !== undefined) { status.lastReturnMs = performance.now() - wokeAt; wokeAt = undefined; }
      report({ kind: "open" });
      return socket as unknown as WebSocket;
    },
    onSourceFailure: decide,
  });

  /** Hidden: the tunnel sleeps (zero timers, relay closed). Shown: a fresh lease replaces it at once (D422). */
  const onVisibilityChange = (): void => {
    if (disposed) return;
    if (document.hidden) {
      if (status.path === "mesh" && current) {
        setPath("sleeping");
        current.sleep();
      }
      return;
    }
    if (status.path === "sleeping") {
      wokeAt = performance.now();
      current = undefined;
      setPath("waiting");
      connection.reconnectNow();
    }
  };
  document.addEventListener("visibilitychange", onVisibilityChange);

  // A window that could not open because this browser held no anchor asks again once it has one.
  const offAnchor = onAnchorChanged(() => {
    if (!disposed && lastState?.kind === "refused" && lastState.reason === "unverified") connection.connectNow();
  });
  window.__infraternalBrowserMeshPeer = status;

  return {
    connection,
    retryIfWaiting() {
      // Refused and stopped connections stay put: a device flapping online must not undo a refusal (#893, D422).
      if (disposed || lastState?.kind === "refused" || lastState?.kind === "stopped") return;
      connection.connectNow();
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      offAnchor();
      document.removeEventListener("visibilitychange", onVisibilityChange);
      setWindowRoute(windowId, undefined);
      if (window.__infraternalBrowserMeshPeer === status) delete window.__infraternalBrowserMeshPeer;
      connection.dispose();
      current?.close(1000, "terminal closed");
      current = undefined;
    },
  };
}
