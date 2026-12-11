// SPDX-License-Identifier: AGPL-3.0-only
/** Product-side bridge for a terminal action on a signed-in, visible tab. */
import { EXTENSION_CHANNEL, isMuxBuffer, isProfileId, readRequest, record, type Request } from "./channel";
import { readRefusalReason } from "./refusal";

/** Configuration and account actions available through the browser profile. */
export type ProfileRequest = Exclude<Request, { type: "open" }>;

/** How long the page waits for the bridge to acknowledge a request. No answer means no extension on this page. */
const BRIDGE_MS = 2500;
/** How long an acknowledged request may wait for the extension's worker, which the browser may have to wake first. */
const WORKER_MS = 15_000;

/** The enrolling document knows this ID before it asks the worker to commit. */
let enrollmentReceipt: string | undefined;

/** Open a one-use channel only when a product action needs the extension. */
function requestPort(request: Request): MessagePort {
  const { port1, port2 } = new MessageChannel();
  window.postMessage({ channel: EXTENSION_CHANNEL, request }, location.origin, [port2]);
  return port1;
}

/**
 * Calls `listener` each time the extension's bridge arrives in this page after it loaded: access was just granted
 * from the toolbar or the browser's site menu, or the extension was reloaded. Only the page's own window, on its own
 * origin, carrying the channel marker counts. Returns the remover. Idle cost: one message listener, no timer.
 */
export function onExtensionPresent(listener: () => void): () => void {
  const heard = (event: MessageEvent<unknown>): void => {
    const data = record(event.data);
    if (event.source === window && event.origin === location.origin && data?.channel === EXTENSION_CHANNEL && data.present === true) listener();
  };
  window.addEventListener("message", heard);
  return () => window.removeEventListener("message", heard);
}

/** Before requesting a key for approval, check whether a saved profile still exists on the server. */
export async function requestBrowserProfile(request: ProfileRequest): Promise<unknown> {
  if (request.type !== "identity") return runProfileRequest(request);
  const local = record(await runProfileRequest({ type: "status" }));
  if (!isProfileId(local?.id)) return runProfileRequest({ type: "identity" });
  // This endpoint uses the page's session. The extension never receives the cookie.
  const response = await fetch("/v1/mesh/browser-extension/status", {
    method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
    signal: AbortSignal.timeout(2000),
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: local.id }),
  });
  void response.body?.cancel().catch(() => {});
  if (response.status === 404) return runProfileRequest({ type: "identity", staleId: local.id });
  if (!response.ok) throw new Error("Could not check the browser profile");
  return runProfileRequest({ type: "identity" });
}

/** Run one bounded operation on a private page-to-worker port. */
function runProfileRequest(request: ProfileRequest): Promise<unknown> {
  let scoped = request;
  if ((request.type === "pause" || request.type === "signed-out") &&
    request.ids === undefined && request.id === undefined && enrollmentReceipt) {
    scoped = { ...request, id: enrollmentReceipt };
  }
  const port = requestPort(scoped);
  return new Promise((resolve, reject) => {
    // Two one-shot deadlines, alive only while a check or a press waits: the bridge must say "bridged" quickly, or
    // there is no extension on this page; once it has, the worker gets longer to wake and answer.
    let deadline = setTimeout(() => finish(new Error("Browser extension unavailable")), BRIDGE_MS);
    /** Dispose the bridge on success, denial, or timeout. */
    function finish(error?: Error, result?: unknown): void {
      clearTimeout(deadline);
      port.postMessage({ type: "close" });
      port.close();
      if (error) reject(error);
      else resolve(result);
    }
    port.onmessage = ({ data }) => {
      const message = record(data);
      if (message?.type === "bridged") {
        clearTimeout(deadline);
        deadline = setTimeout(() => finish(new Error("Browser extension did not answer")), WORKER_MS);
        return;
      }
      if (request.type === "redeem" && message?.type === "prepared" && isProfileId(message.id)) {
        // Keep this receipt if the worker closes before the final reply reaches the page.
        enrollmentReceipt = message.id;
        port.postMessage({ type: "confirm", id: message.id });
      } else if (message?.type === "result") {
        // The worker forgot this key (sign-out or Disconnect, #784): a later sign-out must not name it again.
        if ((scoped.type === "signed-out" || scoped.type === "disconnect") && enrollmentReceipt &&
          (scoped.id === enrollmentReceipt || (scoped.type === "signed-out" && scoped.ids?.includes(enrollmentReceipt)))) {
          enrollmentReceipt = undefined;
        }
        finish(undefined, message.result);
      } else finish(new Error("Browser profile action refused"));
    };
  });
}

/** Revoke exactly the installations named in the server's committed logout reply. */
export async function revokeSignedOutBrowserProfiles(ids: unknown): Promise<void> {
  const request = readRequest({ type: "signed-out", ids });
  if (request?.type === "signed-out" && request.ids) await requestBrowserProfile(request);
}

/**
 * Open the extension's binary mux channel. A close event follows refusal, worker eviction, or pause.
 *
 * When the extension refuses the open with a reason, the close event's `reason` is that word from the shared list
 * (`refusal.ts`), never server text; any other close has an empty or caller-given reason (#893).
 */
export class ExtensionTerminalSocket extends EventTarget {
  binaryType: BinaryType = "arraybuffer";
  readyState: number = WebSocket.CONNECTING;
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  private readonly port: MessagePort;
  private readonly deadline: ReturnType<typeof setTimeout>;

  /**
   * The tab obtains its one-use, session-bound ticket before constructing the socket. `host` is the host the terminal
   * runs on, and `session` names a terminal to re-attach (#784 U7a); the server binds both into the ticket.
   */
  constructor(id: string, ticket: string, host: string, session?: string) {
    super();
    this.port = requestPort({ type: "open", id, ticket, host, ...(session ? { session } : {}) });
    // Bound outstanding admission only. A ready or closed port owns no deadline.
    this.deadline = setTimeout(() => this.close(), 12_000);
    this.port.onmessage = ({ data }) => {
      const message = record(data);
      if (message?.type === "closed") {
        this.close(1000, message.reason === undefined ? "" : readRefusalReason(message.reason));
      } else if (message?.type === "ready" && this.readyState === WebSocket.CONNECTING) {
        clearTimeout(this.deadline);
        this.readyState = WebSocket.OPEN;
        const event = new Event("open");
        this.onopen?.(event);
        this.dispatchEvent(event);
      } else if (this.readyState === WebSocket.OPEN && message?.type === "bytes" && isMuxBuffer(message.bytes)) {
        const event = new MessageEvent("message", { data: message.bytes });
        this.onmessage?.(event);
        this.dispatchEvent(event);
      }
    };
  }

  /** Send bounded binary frames used by the product's regular terminal multiplexer. */
  send(data: ArrayBuffer | ArrayBufferView<ArrayBuffer>): void {
    if (this.readyState !== WebSocket.OPEN) throw new DOMException("Socket is closed", "InvalidStateError");
    const bytes = ArrayBuffer.isView(data)
      ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
      : data;
    if (!isMuxBuffer(bytes)) throw new RangeError("Invalid mesh frame size");
    this.port.postMessage({ type: "bytes", bytes });
  }

  /** Release the port and report closure exactly once, so the terminal can show why and retry privately. */
  close(code = 1000, reason = ""): void {
    if (this.readyState === WebSocket.CLOSED) return;
    this.readyState = WebSocket.CLOSED;
    clearTimeout(this.deadline);
    this.port.postMessage({ type: "close" });
    this.port.close();
    const event = new CloseEvent("close", { code, reason });
    this.onclose?.(event);
    this.dispatchEvent(event);
  }
}
