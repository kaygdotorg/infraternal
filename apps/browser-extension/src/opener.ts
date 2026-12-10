// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's terminal opener (#784 U7a): it gives one terminal port an end-to-end encrypted mesh link to the host
 * the terminal runs on.
 *
 * The extension, not the server's page, holds the WireGuard key and runs the browser peer WASM, which is packaged
 * inside the extension. The server only relays ciphertext (D427, D432). Each open does three things:
 *
 * 1. It pins the host's identity key with `POST /v1/mesh/browser-extension/pin`. The node must later prove that key
 *    in the post-quantum exchange, so the server cannot swap in another node. The reply has to name the host the tab
 *    asked for. The worker keeps the first pin per server and host ({@link FirstPins}, as each tab does), so a later
 *    open of the same host, such as a reconnect after a hidden tab, skips this step.
 * 2. It asks for a lease at `POST /v1/mesh/browser-lease`.
 * 3. It joins the relay. The browser-peer package does that part.
 *
 * Every request to the server carries the tab's one-use ticket and the installation key's proof over the action and
 * the exact body (`profile.ts` `sign`). None carries cookies. The socket's fetch can reach only the packaged WASM and
 * the lease, so the peer code cannot be steered to any other address with the ticket.
 */
import { FirstPins, type MeshPeerOptions, type NodePin } from "../../../packages/browser-peer/src/index";
import { isUuid, record } from "./channel";
import type { PeerSocket } from "./peer";

/** What the tab asks for: its one-use ticket, the host the terminal runs on, and a session only when re-attaching. */
export interface OpenTerminal {
  /** The one-use ticket the server gave the tab for this terminal. */
  ticket: string;
  /** The host the terminal runs on, as a lower-case UUID. */
  host: string;
  /** The terminal session to re-attach, or none for a new shell. */
  session?: string;
}

/** Signs one action over its exact body with the linked installation's key. */
export type Prove = (action: "pin" | "lease", body: string) => Promise<string>;

/**
 * An opener must abort any pending fetch or relay handshake, close an in-flight relay socket, and release its keys
 * when the signal fires. It may resolve only once the authenticated tunnel to the host can carry mux frames.
 */
export type OpenExtensionPeer = (
  origin: string,
  open: OpenTerminal,
  prove: Prove,
  signal: AbortSignal,
) => Promise<PeerSocket>;

/** What the opener needs from its surroundings. The worker passes the real ones, and tests pass stand-ins. */
export interface OpenerDeps {
  /** The network fetch. */
  fetch: typeof fetch;
  /** Opens the encrypted mesh socket (the browser-peer package). */
  openSocket: (options: MeshPeerOptions) => Promise<PeerSocket>;
  /** Where the packaged browser peer WASM is, inside the extension. */
  wasmUrl: string;
  /** How long the pin may take; tests shorten it. Defaults to {@link PIN_TIMEOUT_MS}. */
  pinTimeoutMs?: number;
  /** The pins this worker keeps; the worker passes one for its whole life. Defaults to a store for this opener only. */
  pins?: FirstPins;
}

/** The pin route. Only the extension uses it; the tab's in-page peer reads `GET /v1/mesh/browser-pin` with its cookie. */
const PIN_PATH = "/v1/mesh/browser-extension/pin";
/** The lease route, shared with the in-page peer. */
const LEASE_PATH = "/v1/mesh/browser-lease";
/** A host id is 16 bytes, the size the browser peer checks too. */
const HOST_ID_BYTES = 16;
/** A node's composite identity key is 1,984 bytes (ML-DSA-65 plus Ed25519), the size the browser peer checks too. */
const IDENTITY_BYTES = 1_984;

/**
 * How long the worker waits for a pin. The socket bounds its own steps (10 s), but the pin comes first, and without a
 * deadline here a stalled server would hold the port's terminal place until the tab gave up.
 */
const PIN_TIMEOUT_MS = 10_000;
/** The most a pin reply may be. A real one is about 2.7 kB; anything larger is refused unread. */
const MAX_PIN_BYTES = 8_192;

/** Decode base64 from a server reply, or throw. */
function fromBase64(encoded: unknown): Uint8Array {
  try {
    if (typeof encoded !== "string") throw new TypeError("not text");
    return Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
  } catch {
    throw new Error("Browser extension pin is malformed");
  }
}

/** Read at most {@link MAX_PIN_BYTES} of a pin reply as JSON, and always let go of the body. */
async function readPin(response: Response): Promise<Record<string, unknown>> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Browser extension pin is malformed");
  try {
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_PIN_BYTES) throw new Error("Browser extension pin is too large");
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let at = 0;
    for (const chunk of chunks) { bytes.set(chunk, at); at += chunk.byteLength; }
    const pin = record(JSON.parse(new TextDecoder().decode(bytes)));
    if (!pin) throw new Error("Browser extension pin is malformed");
    return pin;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

/** The 16 bytes of a lower-case UUID, the form the channel accepts (`channel.ts` `isUuid`). */
function uuidBytes(uuid: string): Uint8Array {
  return Uint8Array.from(uuid.replaceAll("-", "").match(/../g)!, (pair) => parseInt(pair, 16));
}

/** Whether two byte strings are equal. They are public, so a plain comparison is fine. */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

/** The request options every signed call shares: no cookies, no redirects and no cache. */
function signedInit(ticket: string, proof: string, body: string, signal?: AbortSignal | null): RequestInit {
  return {
    method: "POST",
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
    headers: { "content-type": "application/json", authorization: `Infraternal-Extension ${ticket}`, "x-infraternal-proof": proof },
    body,
    ...(signal ? { signal } : {}),
  };
}

/**
 * Pin `host`'s identity key on `origin` with a signed request, and check that the reply is for that host.
 *
 * Shared by every open that asks for the same server and host until it settles, so it ends only at its own deadline,
 * never at one open's cancel: another open may be waiting on it, and a pin that finishes is kept for the next one.
 * Each open waits on it under its own signal ({@link untilAborted}).
 */
async function pinHost(deps: OpenerDeps, origin: string, ticket: string, host: string, prove: Prove): Promise<NodePin> {
  const pinBody = JSON.stringify({ host_id: host });
  const pinSignal = AbortSignal.timeout(deps.pinTimeoutMs ?? PIN_TIMEOUT_MS);
  const pinProof = await prove("pin", pinBody);
  pinSignal.throwIfAborted();
  const pinned = await deps.fetch(new URL(PIN_PATH, origin).toString(), signedInit(ticket, pinProof, pinBody, pinSignal));
  if (!pinned.ok) {
    void pinned.body?.cancel().catch(() => {});
    throw new Error(`Browser extension pin refused (${pinned.status})`);
  }
  const pin = await readPin(pinned);
  const nodeHostId = fromBase64(pin.host_id);
  const nodeIdentity = fromBase64(pin.identity);
  if (nodeHostId.length !== HOST_ID_BYTES || nodeIdentity.length !== IDENTITY_BYTES || !sameBytes(nodeHostId, uuidBytes(host))) {
    throw new Error("Browser extension pin is malformed");
  }
  return { nodeHostId, nodeIdentity };
}

/**
 * Settle with `work`, or reject with the abort as soon as `signal` fires. `work` keeps running for whoever else waits
 * on it; its later failure is handled here so it never surfaces as unhandled.
 */
function untilAborted<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  work.catch(() => undefined);
  if (signal.aborted) return Promise.reject(signal.reason);
  let onAbort: () => void = () => undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
  });
  return Promise.race([work, aborted]).finally(() => signal.removeEventListener("abort", onAbort));
}

/** Build an opener from its dependencies. */
export function createOpener(deps: OpenerDeps): OpenExtensionPeer {
  const pins = deps.pins ?? new FirstPins();
  return async (requestedOrigin, { ticket, host, session }, prove, signal) => {
    signal.throwIfAborted();
    // One spelling per server, so the kept pin is found however the caller wrote the address.
    const origin = new URL(requestedOrigin).origin;
    // The channel already checks both; the opener checks again because it turns them into bytes and signed bodies.
    if (!isUuid(host) || (session !== undefined && !isUuid(session))) throw new Error("Browser extension open is malformed");
    // 1. The host's key: the one this worker pinned first on this server, or a new signed pin. An open that joined
    // another open's pin and saw it fail tries once more with its own ticket: the other ticket may have been refused.
    const key = `${origin} ${host}`;
    const pinOnce = async (): Promise<{ pin: NodePin } | { failed: unknown; mine: boolean }> => {
      let mine = false;
      try {
        const pin = await untilAborted(pins.get(key, () => { mine = true; return pinHost(deps, origin, ticket, host, prove); }), signal);
        return { pin };
      } catch (failed) {
        signal.throwIfAborted();
        return { failed, mine };
      }
    };
    let pinned = await pinOnce();
    if ("failed" in pinned && !pinned.mine) pinned = await pinOnce();
    if ("failed" in pinned) throw pinned.failed;
    const { nodeHostId, nodeIdentity } = pinned.pin;
    signal.throwIfAborted();

    // 2 and 3. The socket fetches the WASM and the lease through this fetch, and nothing else.
    const leaseUrl = new URL(LEASE_PATH, origin).toString();
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      // A Request object is refused outright: its body cannot be read and signed as the exact bytes sent.
      if (input instanceof Request) throw new Error("Browser extension opener refused a request");
      const url = String(input);
      const requestSignal = init?.signal ?? signal;
      if (url === deps.wasmUrl) return deps.fetch(url, { signal: requestSignal });
      // Snapshot the body once, so what is signed is what is sent, whatever happens to `init` meanwhile.
      const body = init?.body;
      if (url !== leaseUrl || init?.method !== "POST" || typeof body !== "string") {
        throw new Error("Browser extension opener refused a request");
      }
      signal.throwIfAborted();
      requestSignal.throwIfAborted();
      const proof = await prove("lease", body);
      signal.throwIfAborted();
      requestSignal.throwIfAborted();
      return deps.fetch(leaseUrl, signedInit(ticket, proof, body, requestSignal));
    }) as typeof fetch;
    return deps.openSocket({
      serverOrigin: origin,
      wasmUrl: deps.wasmUrl,
      credentials: "omit",
      fetchImpl,
      signal,
      targetHostId: host,
      ...(session ? { sessionId: session } : {}),
      nodeHostId,
      nodeIdentity,
    });
  };
}
