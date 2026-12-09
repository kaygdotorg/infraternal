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
 *    asked for.
 * 2. It asks for a lease at `POST /v1/mesh/browser-lease`.
 * 3. It joins the relay. The browser-peer package does that part.
 *
 * Every request to the server carries the tab's one-use ticket and the installation key's proof over the action and
 * the exact body (`profile.ts` `sign`). None carries cookies. The socket's fetch can reach only the packaged WASM and
 * the lease, so the peer code cannot be steered to any other address with the ticket.
 */
import type { MeshPeerOptions } from "../../../packages/browser-peer/src/index";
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
}

/** The pin route. Only the extension uses it; the tab's in-page peer reads `GET /v1/mesh/browser-pin` with its cookie. */
const PIN_PATH = "/v1/mesh/browser-extension/pin";
/** The lease route, shared with the in-page peer. */
const LEASE_PATH = "/v1/mesh/browser-lease";
/** A host id is 16 bytes, the size the browser peer checks too. */
const HOST_ID_BYTES = 16;
/** A node's composite identity key is 1,984 bytes (ML-DSA-65 plus Ed25519), the size the browser peer checks too. */
const IDENTITY_BYTES = 1_984;

/** Decode base64 from a server reply, or throw. */
function fromBase64(encoded: unknown): Uint8Array {
  if (typeof encoded !== "string") throw new Error("Browser extension pin is malformed");
  return Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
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

/** Build an opener from its dependencies. */
export function createOpener(deps: OpenerDeps): OpenExtensionPeer {
  return async (origin, { ticket, host, session }, prove, signal) => {
    signal.throwIfAborted();
    // 1. Pin the host's key, signed, and check that the reply is for the host the tab named.
    const pinBody = JSON.stringify({ host_id: host });
    const pinProof = await prove("pin", pinBody);
    signal.throwIfAborted();
    const pinned = await deps.fetch(new URL(PIN_PATH, origin).toString(), signedInit(ticket, pinProof, pinBody, signal));
    if (!pinned.ok) throw new Error(`Browser extension pin refused (${pinned.status})`);
    const pin = await pinned.json() as { host_id?: unknown; identity?: unknown };
    const nodeHostId = fromBase64(pin.host_id);
    const nodeIdentity = fromBase64(pin.identity);
    if (nodeHostId.length !== HOST_ID_BYTES || nodeIdentity.length !== IDENTITY_BYTES || !sameBytes(nodeHostId, uuidBytes(host))) {
      throw new Error("Browser extension pin is malformed");
    }
    signal.throwIfAborted();

    // 2 and 3. The socket fetches the WASM and the lease through this fetch, and nothing else.
    const leaseUrl = new URL(LEASE_PATH, origin).toString();
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url === deps.wasmUrl) return deps.fetch(url, init?.signal ? { signal: init.signal } : undefined);
      if (url !== leaseUrl || init?.method !== "POST" || typeof init.body !== "string") {
        throw new Error("Browser extension opener refused a request");
      }
      const proof = await prove("lease", init.body);
      return deps.fetch(leaseUrl, signedInit(ticket, proof, init.body, init.signal));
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
