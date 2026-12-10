// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal's mux connection through this browser's extension (#580, #784 U7a, design "JEXT-SHIP S3").
 *
 * When Settings, Developer, Browser mesh peer is on and this browser's extension is linked, a terminal on an enrolled
 * host rides the extension's WireGuard peer instead of the peer inside the page. The extension keeps the peer's keys
 * and WebAssembly out of the page the server serves. The steps:
 *
 *   1. ask the server for a one-use ticket bound to this profile, host and (to re-attach) session;
 *   2. check, at the same time, that the extension is here, holds the linked profile and is not paused;
 *   3. open the extension's terminal port with the ticket and wait for the worker to admit it.
 *
 * Every failure becomes an {@link ExtensionRouteError} with a short reason, counted on
 * `window.__infraternalExtensionTerminal` (no ids, no tickets), and the caller falls back to `/v1/ws`. The roster
 * check of the in-page peer (D491, `MeshIdentityStop`) has no meaning here: the extension asks the server for the host
 * key itself (S3 Q1), so nothing on this path can stop a terminal on identity grounds; every failure falls back. For
 * that reason a browser that holds a roster anchor never takes this route ({@link terminalRoute}).
 *
 * Imported only by `browser-peer.on-demand.ts`, so it loads with that chunk and never on the first screen.
 */
import { ExtensionTerminalSocket, requestBrowserProfile } from "../../browser-extension/src/tab";
import type { LinkRecord } from "./browser-extension-link";

/** Which route a new terminal takes: `/v1/ws`, the page's own mesh peer, or the extension's. */
export type TerminalRoute = "server" | "mesh" | "extension";

/**
 * Choose a new terminal's route from the Developer switch, the extension link this device remembers, and whether this
 * browser holds a roster anchor.
 *
 * The switch off keeps every terminal on the server path, linked or not. With the switch on, a linked extension wins
 * over the in-page peer; whether it is paused is only known by asking it, which {@link openExtensionRoute} does.
 *
 * A browser that holds a roster anchor always keeps the in-page peer. That peer takes a host's key only from the
 * passkey-signed roster and stops the terminal when the check fails (D491). The extension still takes the key from the
 * server (S3 Q1) and falls back to `/v1/ws` on any failure. Letting it win would quietly downgrade a browser that has
 * already moved to the roster, so it waits until the extension checks the roster itself.
 */
export function terminalRoute(meshPeerEnabled: boolean, link: LinkRecord | undefined, anchored = false): TerminalRoute {
  if (!meshPeerEnabled) return "server";
  return link && !anchored ? "extension" : "mesh";
}

/**
 * Why a terminal left the extension's route for `/v1/ws`:
 * - `ticket`: the server gave no ticket (refused, unreachable, or an answer that is not one);
 * - `missing`: the extension did not answer on this page;
 * - `paused`: the person paused the extension;
 * - `unlinked`: the extension holds no profile, or another one than this device remembers;
 * - `closed`: the extension's worker closed the port before it opened (refused, or its admission deadline passed);
 * - `dropped`: an open route closed while the tab was visible.
 */
export type ExtensionFallbackReason = "ticket" | "missing" | "paused" | "unlinked" | "closed" | "dropped";

/** An extension open that failed for `reason`; the caller falls back to `/v1/ws`. */
export class ExtensionRouteError extends Error {
  /** What failed; a diagnostic, never shown as product copy. */
  readonly reason: ExtensionFallbackReason;

  /** Fail for `reason`, keeping the underlying error as `cause`. */
  constructor(reason: ExtensionFallbackReason, cause?: unknown) {
    super(`Browser extension terminal fell back (${reason})`, cause === undefined ? undefined : { cause });
    this.name = "ExtensionRouteError";
    this.reason = reason;
  }
}

/** Non-secret counters a headed proof reads from the page: opens that worked and fallbacks by reason. */
export interface ExtensionTerminalStatus {
  /** Extension routes that opened. */
  opens: number;
  /** Fallbacks to `/v1/ws`, by reason. */
  fallbacks: Partial<Record<ExtensionFallbackReason, number>>;
  /** The most recent fallback reason, if any. */
  last: ExtensionFallbackReason | undefined;
}

declare global {
  interface Window {
    __infraternalExtensionTerminal?: ExtensionTerminalStatus;
  }
}

/** The counters on `window`, created on first use. */
function counters(): ExtensionTerminalStatus {
  return (window.__infraternalExtensionTerminal ??= { opens: 0, fallbacks: {}, last: undefined });
}

/** Count one fallback to `/v1/ws` for `reason`. */
export function noteExtensionFallback(reason: ExtensionFallbackReason): void {
  const status = counters();
  status.fallbacks[reason] = (status.fallbacks[reason] ?? 0) + 1;
  status.last = reason;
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
  /** The page's `fetch`: same origin, with the session cookie. */
  fetch(input: string, init: RequestInit): Promise<Response>;
  /** The extension's `status` answer (`{ id, paused }`); rejects when no extension answers on this page. */
  status(): Promise<unknown>;
  /** Open the extension's terminal port for profile `id` with `ticket`, to `host`, re-attaching `session`. */
  socket(id: string, ticket: string, host: string, session?: string): TerminalPort;
}

/** The real server and extension. */
export const realExtensionDeps: ExtensionRouteDeps = {
  fetch: (input, init) => fetch(input, init),
  status: () => requestBrowserProfile({ type: "status" }),
  socket: (id, ticket, host, session) => new ExtensionTerminalSocket(id, ticket, host, session),
};

/** The server route that mints a terminal ticket for a linked extension (built on the server in U7a-1). */
const TICKET_ROUTE = "/v1/mesh/browser-extension/terminal";
/** A ticket is 32 random bytes in URL-safe base64 without padding. */
const TICKET_SHAPE = /^[A-Za-z0-9_-]{43}$/;
/** How long the ticket request may take; a slower server means the server path is the better route anyway. */
const TICKET_MS = 8000;

/** Whether `error` is a cancellation (hide, dispose, switch-off), which is never a fallback reason. */
function isAbort(error: unknown, signal: AbortSignal): boolean {
  return signal.aborted || (error instanceof DOMException && error.name === "AbortError");
}

/**
 * Ask the server for a one-use terminal ticket for profile `profileId`, host `hostId` and, when re-attaching,
 * `sessionId`. Throws `ticket` on a refusal, a network failure or an answer that is not a ticket.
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
    throw new ExtensionRouteError("ticket", error);
  }
  if (!response.ok) {
    void response.body?.cancel().catch(() => undefined);
    throw new ExtensionRouteError("ticket");
  }
  let ticket: unknown;
  try {
    ticket = ((await response.json()) as { ticket?: unknown } | null)?.ticket;
  } catch (error) {
    if (isAbort(error, signal)) throw error;
    throw new ExtensionRouteError("ticket", error);
  }
  if (typeof ticket !== "string" || !TICKET_SHAPE.test(ticket)) throw new ExtensionRouteError("ticket");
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
    throw new ExtensionRouteError("missing", error);
  }
  const local = typeof answer === "object" && answer !== null ? answer as { id?: unknown; paused?: unknown } : {};
  if (local.id !== profileId) throw new ExtensionRouteError("unlinked");
  if (local.paused !== false) throw new ExtensionRouteError("paused");
}

/** Wait for `port` to open; a close first is `closed`, and an abort closes the port and rethrows the abort. */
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
    port.onclose = () => {
      signal.removeEventListener("abort", onAbort);
      port.onopen = null;
      port.onclose = null;
      reject(new ExtensionRouteError("closed"));
    };
  });
}

/**
 * Open one terminal route through the extension for profile `profileId` to `hostId`, re-attaching `sessionId` when
 * the terminal already has one. The ticket request and the extension check run side by side, so the check adds no
 * round trip; a ticket minted for a check that then fails is simply never used and lapses on the server.
 *
 * Resolves once the extension's worker admits the port. Rejects with an {@link ExtensionRouteError}, counted, or with
 * the abort when `signal` fires; either way no port is left open.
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
    if (port.readyState !== ExtensionRoute.OPEN) throw new ExtensionRouteError("closed");
    counters().opens += 1;
    return new ExtensionRoute(port);
  } catch (error) {
    if (isAbort(error, signal)) throw error;
    const failure = error instanceof ExtensionRouteError ? error : new ExtensionRouteError("closed", error);
    noteExtensionFallback(failure.reason);
    throw failure;
  }
}

/**
 * The extension's open terminal port, shaped like the mesh peer socket that `MuxConnection` already rides.
 *
 * The one difference that matters is a hidden tab (D422): {@link sleep} closes the extension's port at once, so a
 * hidden tab keeps no tunnel or worker busy, yet this object stays "open" and silent, so `MuxConnection` does not
 * race to `/v1/ws` while the page is hidden. On return the caller opens a fresh route with a fresh ticket, then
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

  /** Send mux bytes; dropped while asleep or closed. A frame the port refuses ends the route, so the caller falls back. */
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

  /** The tab is back and a fresh route is ready (or the fallback is): report this one closed so the connection moves on. */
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
