// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal's mux connection through this browser's extension (#580, #784 U7a, #893).
 *
 * When this browser's extension is linked, a terminal could ride the extension's WireGuard peer instead of the peer
 * inside the page. The extension keeps the peer's keys and WebAssembly out of the page the server serves. An open
 * takes these steps:
 *
 *   1. refuse `unverified` at once unless the extension checks device keys against this browser's roster. It can't
 *      yet (D502), so today every open stops here, before it asks the server or the extension for anything (D491:
 *      a key the server names is never used);
 *   2. ask the server for a one-use ticket bound to this profile, device and (to re-attach) session, and check at the
 *      same time that the extension is here, holds the linked profile and is not paused;
 *   3. open the extension's terminal port with the ticket and wait for the worker to admit it.
 *
 * An open ends in one of three ways, and none of them is the server path (D422 as amended):
 * - it opens: an {@link ExtensionRoute};
 * - {@link MeshRefused}: a reason from the shared list (`apps/browser-extension/src/refusal.ts`) that the window
 *   shows as a refusal or a private retry;
 * - {@link ExtensionAbsent}: the extension is missing, paused or no longer linked, so this connect uses the page's
 *   own mesh peer instead.
 *
 * Imported only by `browser-peer.on-demand.ts`, so it loads with that chunk and never on the first screen.
 */
import { ExtensionTerminalSocket, requestBrowserProfile } from "../../browser-extension/src/tab";
import { MESH_REFUSAL_REASONS, readRefusalReason, type MeshRefusalReason } from "../../browser-extension/src/refusal";
import type { LinkRecord } from "./browser-extension-link";

export { MESH_REFUSAL_REASONS, readRefusalReason, type MeshRefusalReason };

/**
 * A private terminal open that was refused, with one reason from the shared list. It is the one class the page's own
 * mesh peer throws too (`packages/browser-peer`), so the window handles both routes alike: `session_gone`,
 * `account_unconfirmed`, `permission` and the device refusals show the refusal with no automatic retry;
 * `no_private_route` retries slowly; `unavailable` backs off; `unverified` waits for this browser to gain a roster
 * anchor.
 */
export { MeshRefused } from "../../../packages/browser-peer/src/index";
import { MeshRefused } from "../../../packages/browser-peer/src/index";

/**
 * Why the extension can't carry this connect, so the caller uses the page's own mesh peer for it instead (never
 * `/v1/ws`):
 * - `missing`: the extension did not answer on this page;
 * - `paused`: the person paused the extension;
 * - `unlinked`: the extension holds no profile or another one than this device remembers, or the server no longer
 *   knows the profile (it was revoked, or belongs to another session).
 */
export type ExtensionAbsence = "missing" | "paused" | "unlinked";

/** The extension can't carry this connect (see {@link ExtensionAbsence}); the caller uses the in-page peer. */
export class ExtensionAbsent extends Error {
  /** Which way the extension is absent; a diagnostic, never shown as product copy. */
  readonly reason: ExtensionAbsence;

  /** Report the extension absent for `reason`, keeping the underlying error as `cause`. */
  constructor(reason: ExtensionAbsence, cause?: unknown) {
    super(`Browser extension can't carry this terminal (${reason})`, cause === undefined ? undefined : { cause });
    this.name = "ExtensionAbsent";
    this.reason = reason;
  }
}

/** Non-secret counters a headed proof reads from the page: opens that worked, and how the others ended. */
export interface ExtensionTerminalStatus {
  /** Extension routes that opened. */
  opens: number;
  /** Opens that ended refused or with the extension absent, by reason. */
  ends: Partial<Record<MeshRefusalReason | ExtensionAbsence, number>>;
  /** Open routes that closed while the tab was visible. */
  drops: number;
  /** The most recent reason an open ended, if any. */
  last: MeshRefusalReason | ExtensionAbsence | undefined;
}

declare global {
  interface Window {
    __infraternalExtensionTerminal?: ExtensionTerminalStatus;
  }
}

/** The counters on `window`, created on first use. */
function counters(): ExtensionTerminalStatus {
  return (window.__infraternalExtensionTerminal ??= { opens: 0, ends: {}, drops: 0, last: undefined });
}

/** Count one open that ended for `reason`. */
function noteEnd(reason: MeshRefusalReason | ExtensionAbsence): void {
  const status = counters();
  status.ends[reason] = (status.ends[reason] ?? 0) + 1;
  status.last = reason;
}

/** Count an open extension route that closed while the tab was visible (the connection then leases a fresh one privately). */
export function noteExtensionDrop(): void {
  counters().drops += 1;
}

/** The page-side socket of the extension's terminal port, as `ExtensionTerminalSocket` implements it. */
export interface TerminalPort {
  binaryType: BinaryType;
  readyState: number;
  onopen: ((event: Event) => void) | null;
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null;
  onclose: ((event: CloseEvent) => void) | null;
  onerror: ((event: Event) => void) | null;
  send(data: ArrayBuffer | ArrayBufferView<ArrayBuffer>): void;
  close(code?: number, reason?: string): void;
}

/** What the extension route touches outside itself, so tests can stand in for the server and the extension. */
export interface ExtensionRouteDeps {
  /**
   * Whether the extension checks each device's key against this browser's roster. False for the real extension
   * until it can (D502), so every real open refuses `unverified` before any request. Tests set it to exercise the
   * steps after; it is never a setting.
   */
  checksRoster: boolean;
  /** The page's `fetch`: same origin, with the session cookie. */
  fetch(input: string, init: RequestInit): Promise<Response>;
  /** The extension's `status` answer (`{ id, paused }`); rejects when no extension answers on this page. */
  status(): Promise<unknown>;
  /** Open the extension's terminal port for profile `id` with `ticket`, to `host`, re-attaching `session`. */
  socket(id: string, ticket: string, host: string, session?: string): TerminalPort;
}

/** The real server and extension. */
export const realExtensionDeps: ExtensionRouteDeps = {
  checksRoster: false,
  fetch: (input, init) => fetch(input, init),
  status: () => requestBrowserProfile({ type: "status" }),
  socket: (id, ticket, host, session) => new ExtensionTerminalSocket(id, ticket, host, session),
};

/** The server route that mints a terminal ticket for a linked extension (built on the server in U7a-1). */
const TICKET_ROUTE = "/v1/mesh/browser-extension/terminal";
/** A ticket is 32 random bytes in URL-safe base64 without padding. */
const TICKET_SHAPE = /^[A-Za-z0-9_-]{43}$/;
/** How long the ticket request may take; a slower server reads as `unavailable` and the window retries. */
const TICKET_MS = 8000;

/** Whether `error` is a cancellation (hide, dispose, switch-off), which is never a refusal. */
function isAbort(error: unknown, signal: AbortSignal): boolean {
  return signal.aborted || (error instanceof DOMException && error.name === "AbortError");
}

/**
 * Ask the server for a one-use terminal ticket for profile `profileId`, device `hostId` and, when re-attaching,
 * `sessionId`.
 *
 * A 404 means the server no longer knows this profile (revoked, or another session's), so it throws
 * {@link ExtensionAbsent} `unlinked` and the caller uses the in-page peer. Any other refusal throws
 * {@link MeshRefused} with the reason in the answer's body (through the shared list, so anything unknown reads
 * `unavailable`); a network failure or an answer that is not a ticket is `unavailable`.
 */
export async function requestTerminalTicket(
  fetchImpl: ExtensionRouteDeps["fetch"],
  profileId: string,
  hostId: string,
  sessionId: string | undefined,
  signal: AbortSignal,
): Promise<string> {
  let response: Response;
  try {
    response = await fetchImpl(TICKET_ROUTE, {
      method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
      signal: AbortSignal.any([signal, AbortSignal.timeout(TICKET_MS)]),
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ profile_id: profileId, target_host_id: hostId, ...(sessionId ? { session_id: sessionId } : {}) }),
    });
  } catch (error) {
    if (isAbort(error, signal)) throw error;
    throw new MeshRefused("unavailable", error);
  }
  if (response.status === 404) {
    void response.body?.cancel().catch(() => undefined);
    throw new ExtensionAbsent("unlinked");
  }
  let answer: { ticket?: unknown; reason?: unknown } | null;
  try {
    answer = (await response.json()) as { ticket?: unknown; reason?: unknown } | null;
  } catch (error) {
    if (isAbort(error, signal)) throw error;
    throw new MeshRefused("unavailable", error);
  }
  // A refusal is a refusal even when its body happens to look like a ticket.
  if (!response.ok) throw new MeshRefused(readRefusalReason(answer?.reason));
  const ticket = answer?.ticket;
  if (typeof ticket !== "string" || !TICKET_SHAPE.test(ticket)) throw new MeshRefused("unavailable");
  return ticket;
}

/**
 * Settle with `work`, or reject with the abort as soon as `signal` fires. `work` keeps running (the extension's own
 * deadline ends it), but nothing waits for it, so a hidden tab or a closed terminal is not held for seconds.
 */
function untilAborted<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    // Nothing will wait for `work`; keep its later failure from surfacing as unhandled.
    work.catch(() => undefined);
    return Promise.reject(abortReason(signal));
  }
  let onAbort: () => void = () => undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(abortReason(signal));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  return Promise.race([work, aborted]).finally(() => signal.removeEventListener("abort", onAbort));
}

/** The abort error to rethrow for `signal`: its own reason when that is a DOMException, else a plain AbortError. */
function abortReason(signal: AbortSignal): DOMException {
  return signal.reason instanceof DOMException ? signal.reason : new DOMException("Extension terminal open aborted", "AbortError");
}

/**
 * Check the extension's own word: it is here, holds `profileId`, and is not paused. An abort ends the wait at once;
 * the extension's answer can otherwise take up to its worker wake deadline.
 */
async function checkExtension(deps: ExtensionRouteDeps, profileId: string, signal: AbortSignal): Promise<void> {
  let answer: unknown;
  try {
    answer = await untilAborted(deps.status(), signal);
  } catch (error) {
    if (isAbort(error, signal)) throw error;
    throw new ExtensionAbsent("missing", error);
  }
  const local = typeof answer === "object" && answer !== null ? answer as { id?: unknown; paused?: unknown } : {};
  if (local.id !== profileId) throw new ExtensionAbsent("unlinked");
  if (local.paused !== false) throw new ExtensionAbsent("paused");
}

/**
 * Wait for `port` to open. A close first is a {@link MeshRefused} with the reason the extension gave as the close
 * reason, read through the shared list (an empty or unknown one is `unavailable`). An abort closes the port and
 * rethrows the abort.
 */
function admitted(port: TerminalPort, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const onAbort = (): void => {
      port.onopen = null;
      port.onclose = null;
      port.close(1000, "terminal open cancelled");
      reject(abortReason(signal));
    };
    if (signal.aborted) { onAbort(); return; }
    signal.addEventListener("abort", onAbort, { once: true });
    port.onopen = () => {
      signal.removeEventListener("abort", onAbort);
      port.onopen = null;
      port.onclose = null;
      resolve();
    };
    port.onclose = (event) => {
      signal.removeEventListener("abort", onAbort);
      port.onopen = null;
      port.onclose = null;
      reject(new MeshRefused(readRefusalReason(event.reason)));
    };
  });
}

/**
 * Open one terminal route through the extension for profile `profileId` to `hostId`, re-attaching `sessionId` when
 * the terminal already has one.
 *
 * Without a roster check in the extension it refuses `unverified` first, asking neither the server nor the
 * extension. Otherwise the ticket request and the extension check run side by side, so the check adds no round trip;
 * a ticket minted for a check that then fails is simply never used and lapses on the server.
 *
 * Resolves once the extension's worker admits the port. Rejects with {@link MeshRefused} or {@link ExtensionAbsent},
 * counted, or with the abort when `signal` fires; either way no port is left open, and nothing here opens `/v1/ws`.
 */
export async function openExtensionRoute(
  profileId: string,
  hostId: string,
  sessionId: string | undefined,
  signal: AbortSignal,
  deps: ExtensionRouteDeps = realExtensionDeps,
): Promise<ExtensionRoute> {
  try {
    // An open that is already cancelled (a wake invalidated while it read the anchor) asks nothing of anyone.
    if (signal.aborted) throw abortReason(signal);
    // The extension would take the device's key from the server, which an active server could swap (D491).
    if (!deps.checksRoster) throw new MeshRefused("unverified");
    const ticket = requestTerminalTicket(deps.fetch, profileId, hostId, sessionId, signal);
    // The ticket's own failure is reported by the await below; this keeps an early one from also being unhandled.
    ticket.catch(() => undefined);
    await checkExtension(deps, profileId, signal);
    const value = await ticket;
    signal.throwIfAborted();
    const port = deps.socket(profileId, value, hostId, sessionId);
    port.binaryType = "arraybuffer";
    await admitted(port, signal);
    // `admitted` resolves on a microtask. In that gap the signal may fire (the tab hid, the terminal closed) or the
    // worker may close the port with its close handler already cleared, so check both before handing the port on.
    if (signal.aborted) {
      port.close(1000, "terminal open cancelled");
      throw abortReason(signal);
    }
    if (port.readyState !== ExtensionRoute.OPEN) throw new MeshRefused("unavailable");
    counters().opens += 1;
    return new ExtensionRoute(port);
  } catch (error) {
    if (isAbort(error, signal)) throw error;
    const failure = error instanceof MeshRefused || error instanceof ExtensionAbsent ? error : new MeshRefused("unavailable", error);
    noteEnd(failure.reason);
    throw failure;
  }
}

/**
 * The extension's open terminal port, shaped like the mesh peer socket that `MuxConnection` already rides.
 *
 * The one difference that matters is a hidden tab (D422): {@link sleep} closes the extension's port at once, so a
 * hidden tab keeps no tunnel or worker busy, yet this object stays "open" and silent, so `MuxConnection` does not
 * try to reconnect while the page is hidden. On return the caller opens a fresh route with a fresh ticket, then
 * {@link notifyWakeClose} reports this one closed so the connection moves onto the fresh one.
 */
export class ExtensionRoute {
  /** WebSocket readyState constant: connecting. */
  static readonly CONNECTING = 0;
  /** WebSocket readyState constant: open. */
  static readonly OPEN = 1;
  /** WebSocket readyState constant: closing. */
  static readonly CLOSING = 2;
  /** WebSocket readyState constant: closed. */
  static readonly CLOSED = 3;

  /** Always binary; kept for `MuxConnection`, which sets it. */
  binaryType: BinaryType = "arraybuffer";
  /** `OPEN` until closed, including while asleep. */
  readyState: number = ExtensionRoute.OPEN;
  /** Mux bytes from the host. */
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null = null;
  /** Fired exactly once, when the route ends (not when it sleeps). */
  onclose: ((event: CloseEvent) => void) | null = null;
  /** Never fired: the extension reports failures as a close. */
  onerror: ((event: Event) => void) | null = null;
  private openHandler: ((event: Event) => void) | null = null;
  private openFired = false;
  private sleeping = false;
  private closed = false;

  /** Wrap `port`, which the extension has already admitted. */
  constructor(private readonly port: TerminalPort) {
    port.onmessage = (event) => {
      if (!this.sleeping && !this.closed) this.onmessage?.(event);
    };
    port.onclose = (event) => {
      // A port closed while asleep is the close `sleep` asked for (or the extension's own on hide): not an end.
      if (!this.sleeping) this.finish(event.code, event.reason);
    };
  }

  /** The `onopen` handler; set while open, it fires once on the next microtask, as the route is already open. */
  get onopen(): ((event: Event) => void) | null {
    return this.openHandler;
  }

  /** Set the `onopen` handler (see the getter). */
  set onopen(handler: ((event: Event) => void) | null) {
    this.openHandler = handler;
    if (handler && !this.closed && !this.openFired) {
      this.openFired = true;
      queueMicrotask(() => {
        if (!this.closed) this.openHandler?.(new Event("open"));
      });
    }
  }

  /** Send mux bytes; dropped while asleep or closed. A frame the port refuses ends the route, and the caller reconnects. */
  send(data: ArrayBuffer | ArrayBufferView<ArrayBuffer>): void {
    if (this.closed || this.sleeping) return;
    try {
      this.port.send(data);
    } catch {
      this.close(4011, "extension refused a frame");
    }
  }

  /** End the route: close the extension's port and fire `onclose` once. */
  close(code = 1000, reason = ""): void {
    if (this.closed) return;
    this.sleeping = false;
    this.port.close(code, reason);
    this.finish(code, reason);
  }

  /** The tab hid: close the extension's port now, but stay "open" and silent until {@link notifyWakeClose}. */
  sleep(): void {
    if (this.closed || this.sleeping) return;
    this.sleeping = true;
    this.port.close(1000, "tab hidden");
  }

  /** The tab is back and a fresh route is ready: report this one closed so the connection moves on. */
  notifyWakeClose(): void {
    this.finish(1000, "tab resumed");
  }

  /** Mark closed and fire `onclose` exactly once. */
  private finish(code: number, reason: string): void {
    if (this.closed) return;
    this.closed = true;
    this.readyState = ExtensionRoute.CLOSED;
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }
}
