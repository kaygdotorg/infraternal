// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's terminal opener (#784 U7a, #893): it gives one terminal port an end-to-end encrypted mesh link to
 * the device the terminal runs on, or refuses with one reason from the shared list (`refusal.ts`).
 *
 * The extension, not the server's page, holds the WireGuard key and runs the browser peer WASM, which is packaged
 * inside the extension. The server only relays ciphertext (D427, D432). Each open does three things, in this order:
 *
 * 1. It takes the device's identity key from this browser's roster check ({@link OpenerDeps.rosterKey}). The node
 *    must later prove that key in the post-quantum exchange. The key never comes from the server: a key the server
 *    names could be swapped by an active server, which would then read the terminal (D491). The extension has no
 *    roster check yet (D502), so the worker passes none and every open refuses `unverified` here, before it asks the
 *    server for anything. Nothing falls back to a server-named key, and nothing falls back to the server path
 *    (D422 as amended).
 * 2. It asks for a lease at `POST /v1/mesh/browser-lease`. A refused lease ends the open with the reason the
 *    browser-peer package read from the answer (`MeshRefused`, through the shared list), so server text never reaches
 *    the tab and both routes read a refusal the same way.
 * 3. It joins the relay. The browser-peer package does that part.
 *
 * Every request to the server carries the tab's one-use ticket and the installation key's proof over the action and
 * the exact body (`profile.ts` `sign`). None carries cookies. The socket's fetch can reach only the packaged WASM and
 * the lease, so the peer code cannot be steered to any other address with the ticket.
 */
import { MeshRefused, NodeIdentityRefusedError, type MeshPeerOptions, type NodePin } from "../../../packages/browser-peer/src/index";
import { isUuid } from "./channel";
import type { PeerSocket } from "./peer";
import { OpenRefused } from "./refusal";

/** What the tab asks for: its one-use ticket, the device the terminal runs on, and a session only when re-attaching. */
export interface OpenTerminal {
  /** The one-use ticket the server gave the tab for this terminal. */
  ticket: string;
  /** The device the terminal runs on, as a lower-case UUID. */
  host: string;
  /** The terminal session to re-attach, or none for a new shell. */
  session?: string;
}

/** Signs one action over its exact body with the linked installation's key. The opener signs only the lease. */
export type Prove = (action: "lease", body: string) => Promise<string>;

/**
 * An opener must abort any pending fetch or relay handshake, close an in-flight relay socket, and release its keys
 * when the signal fires. It may resolve only once the authenticated tunnel to the device can carry mux frames. It
 * rejects with {@link OpenRefused} when it knows why it failed, and with anything else (read as `unavailable`)
 * when it doesn't.
 */
export type OpenExtensionPeer = (
  origin: string,
  open: OpenTerminal,
  prove: Prove,
  signal: AbortSignal,
) => Promise<PeerSocket>;

/**
 * The device key a roster check vouches for. It resolves with the key the browser's own roster lists for `host` on
 * `origin`, and rejects when the device isn't listed or the roster fails its check. It must never ask the server
 * which key to use.
 */
export type RosterKey = (origin: string, host: string, signal: AbortSignal) => Promise<NodePin>;

/** What the opener needs from its surroundings. The worker passes the real ones, and tests pass stand-ins. */
export interface OpenerDeps {
  /** The network fetch. */
  fetch: typeof fetch;
  /** Opens the encrypted mesh socket (the browser-peer package). */
  openSocket: (options: MeshPeerOptions) => Promise<PeerSocket>;
  /** Where the packaged browser peer WASM is, inside the extension. */
  wasmUrl: string;
  /**
   * The roster check that names the device's key. Absent until the extension checks rosters itself (D502); without
   * it every open refuses `unverified` and asks the server for nothing.
   */
  rosterKey?: RosterKey;
}

/** The lease route, shared with the in-page peer. */
const LEASE_PATH = "/v1/mesh/browser-lease";
/** A host id is 16 bytes, the size the browser peer checks too. */
const HOST_ID_BYTES = 16;
/** A node's composite identity key is 1,984 bytes (ML-DSA-65 plus Ed25519), the size the browser peer checks too. */
const IDENTITY_BYTES = 1_984;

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
 * Ask the roster check for `host`'s key, and check that it names that host with a key of the right size. No check,
 * a refusal, or a wrong-shaped key all end the open as `unverified`; only a cancel is passed on as it is.
 */
async function rosterPin(deps: OpenerDeps, origin: string, host: string, signal: AbortSignal): Promise<NodePin> {
  if (!deps.rosterKey) throw new OpenRefused("unverified");
  let pin: NodePin;
  try {
    pin = await deps.rosterKey(origin, host, signal);
  } catch (error) {
    signal.throwIfAborted();
    throw new OpenRefused("unverified", error);
  }
  signal.throwIfAborted();
  if (pin.nodeHostId.length !== HOST_ID_BYTES || pin.nodeIdentity.length !== IDENTITY_BYTES || !sameBytes(pin.nodeHostId, uuidBytes(host))) {
    throw new OpenRefused("unverified");
  }
  return pin;
}

/** Build an opener from its dependencies. */
export function createOpener(deps: OpenerDeps): OpenExtensionPeer {
  return async (requestedOrigin, { ticket, host, session }, prove, signal) => {
    signal.throwIfAborted();
    // One spelling per server, so requests go where the roster check looked.
    const origin = new URL(requestedOrigin).origin;
    // The channel already checks both; the opener checks again because it turns them into bytes and signed bodies.
    if (!isUuid(host) || (session !== undefined && !isUuid(session))) throw new Error("Browser extension open is malformed");
    // 1. The device's key, from the roster and nowhere else. A refusal here means the lease is never asked for, so
    // the server opens no shell for a device this browser couldn't confirm.
    const { nodeHostId, nodeIdentity } = await rosterPin(deps, origin, host, signal);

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
      // A refused answer goes to the socket as it came: the browser-peer package reads its reason (one parser).
      return deps.fetch(leaseUrl, signedInit(ticket, proof, body, requestSignal));
    }) as typeof fetch;
    try {
      return await deps.openSocket({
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
    } catch (error) {
      signal.throwIfAborted();
      // A refused lease, read by the browser-peer package's one parser (`refusalFrom`): its reason as it is, so a 410
      // for an ended session reads `session_gone` and never turns into a retry (#893).
      if (error instanceof MeshRefused) throw new OpenRefused(error.reason, error);
      // The node could not prove the roster's key: this browser can't confirm the device, so no retry helps.
      if (error instanceof NodeIdentityRefusedError) throw new OpenRefused("unverified", error);
      throw new OpenRefused("unavailable", error);
    }
  };
}
