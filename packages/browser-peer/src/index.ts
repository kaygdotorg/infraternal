// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Browser-side WireGuard mesh peer transport built on `crates/infraternal-browser-peer` (D163, #580).
 *
 * Responsibilities:
 * - Lazily load and instantiate the compiled `infraternal_browser_peer_bg.wasm` module via
 *   `WebAssembly.instantiateStreaming` (with arrayBuffer fallback).
 * - Generate a per-session X25519 WireGuard key pair inside WASM memory (private key never
 *   exported) and a random one-time relay connection secret.
 * - Request a short-lived composite-signed lease from `POST /v1/mesh/browser-lease` that carries
 *   only `SHA-256(domain || secret)`.
 * - Connect over same-origin WSS to `/v1/mesh/browser-relay`, send the lease and reveal the secret
 *   in one message, and link the opaque pair token.
 * - Run the post-quantum exchange with the node over the link (D434): inside WASM, an ML-KEM-1024
 *   key derives the WireGuard preshared key and the node's composite ML-DSA-65 + Ed25519 proof is
 *   checked against the identity key the caller pinned. Then complete the GotaTun Noise handshake
 *   and expose a `WebSocket`-compatible {@link MeshPeerSocket} for `MuxConnection`.
 *
 * Post-quantum by construction (D434): no step uses a classical-only signature or key exchange.
 * The relay proof is a hash preimage, the lease signature is ML-DSA-65 + Ed25519 (checked by the
 * relay), and the tunnel always mixes in the KEM-derived preshared key. The node identity key must
 * come from the passkey-signed roster (D449), never from the lease response. The pin is settled
 * before the lease is asked for, so a device that failed its check never gets a shell opened for
 * it. There is no other path to fall back to (D422 as amended, D491, #893): every failure is a
 * typed answer, {@link MeshRefused} with a fixed reason, {@link NodeIdentityRefusedError} for a
 * device that is not the pinned one, or an abort, and the caller decides whether to retry
 * privately. {@link fetchNodePin} (a key the server names) is kept only for callers that still
 * use it; the web app does not.
 */
import initWasm, {
  BrowserPeer,
  LocalKey,
  PqHandshake,
  type InitOutput,
} from "../vendor/infraternal_browser_peer";
import wasmUrl from "../vendor/infraternal_browser_peer_bg.wasm" with { type: "file" };
import { MESH_REFUSAL_REASONS, readRefusalReason, type MeshRefusalReason } from "../../../apps/browser-extension/src/refusal";

/** Relay handshake tag: browser -> server `[u16 BE lease_len][signed_lease][32-byte secret]`. */
const HANDSHAKE_LEASE = 0x02;
/** Relay handshake tag: server -> browser admission acknowledgement. */
const HANDSHAKE_ADMITTED = 0x03;

/** Relay stream frame kind: control message (`Link`/`Linked`/`Unlink`/`Unlinked`). */
const FRAME_CONTROL = 0x00;
/** Relay stream frame kind: forwarded WireGuard datagram (`[4B link_id][wg_ciphertext]`). */
const FRAME_DATAGRAM = 0x01;

/** Relay control request kind: link opaque 16-byte pair token. */
const CONTROL_LINK = 0x01;
/** Relay control notice kind: pair linked with 4-byte link ID. */
const CONTROL_LINKED = 0x81;
/** Relay control notice kind: pair unlinked. */
const CONTROL_UNLINKED = 0x82;

/** WASM `receive_datagram` output tag: outbound WireGuard datagram for the relay. */
const WASM_TAG_NETWORK = 0;
/** WASM `receive_datagram` output tag: complete decrypted leg-A application message. */
const WASM_TAG_MESSAGE = 1;

/** The text the WASM handshake throws for `PqError::NodeProof` (crates/infraternal-browser-peer/src/pq.rs). */
const NODE_PROOF_REFUSED = "node identity proof refused";

/**
 * The node could not prove the identity key the caller pinned: the post-quantum handshake
 * refused its proof (`PqError::NodeProof`). When the key came from the signed roster, this means
 * the machine answering is not the one the administrators approved, so the caller must stop
 * rather than try another path (D491, #580).
 */
export class NodeIdentityRefusedError extends Error {
  /** A refusal for the host the caller pinned. */
  constructor() {
    super("The node could not prove the pinned identity");
    this.name = "NodeIdentityRefusedError";
  }
}

/**
 * Why a private open did not happen: one word from the fixed list the whole product shares (#893, plan r5 §2). The
 * list lives with the extension (`apps/browser-extension/src/refusal.ts`), which carries the same words from its worker
 * to the page; the page's own peer reads the server's answers through it too, so both routes give the same reasons.
 * Anything not on the list reads `unavailable`.
 */
export { MESH_REFUSAL_REASONS, readRefusalReason, type MeshRefusalReason };

/**
 * A private open that was answered with a refusal, or that failed in a way the caller should treat
 * as one (#893). `reason` is always from {@link MeshRefusalReason}; the message is for logs only.
 */
export class MeshRefused extends Error {
  /** Why, from the fixed list. */
  readonly reason: MeshRefusalReason;

  /** A refusal for `reason`, keeping the underlying error as `cause` when there is one. */
  constructor(reason: MeshRefusalReason, cause?: unknown) {
    super(`Browser mesh refused (${reason})`, cause === undefined ? undefined : { cause });
    this.name = "MeshRefused";
    this.reason = reason;
  }
}

/** Largest refusal body read; a longer one is not a refusal we know. */
const MAX_REFUSAL_BODY_BYTES = 4 * 1024;

/**
 * Read a refused lease or pin answer as a {@link MeshRefused}. The body's `reason` (or `error`) is
 * checked against the list; a 410 with no readable reason is `session_gone`, as the server sends it
 * for a session that ended. Every other status, and an unreadable body, is `unavailable`.
 */
export async function refusalFrom(response: Response): Promise<MeshRefused> {
  let word: unknown;
  try {
    const text = await response.text();
    if (text.length <= MAX_REFUSAL_BODY_BYTES) {
      const body = JSON.parse(text) as { reason?: unknown; error?: unknown } | null;
      word = body?.reason ?? body?.error;
    }
  } catch {
    word = undefined;
  }
  if (word === undefined && response.status === 410) return new MeshRefused("session_gone");
  return new MeshRefused(readRefusalReason(word));
}

/** Domain label hashed before the one-time relay connection secret (matches the relay's `PROOF_DOMAIN`). */
export const PROOF_DOMAIN_LABEL = "infraternal.browser.relay.proof.v2";
/** {@link PROOF_DOMAIN_LABEL} as the bytes that go into the hash. */
const PROOF_DOMAIN = new TextEncoder().encode(PROOF_DOMAIN_LABEL);
/** Length of the one-time relay connection secret in bytes. */
const PROOF_SECRET_BYTES = 32;

/**
 * The lease's proof commitment for a one-time relay connection secret: `SHA-256(PROOF_DOMAIN || secret)`.
 * The browser sends only this when it asks for a lease, and reveals the secret to the relay later. The relay
 * computes the same value (`proof_commitment` in crates/plugins/relay/src/browser_lease.rs); both sides test
 * against contracts/vectors/browser-relay/proof-commitment-v2.json.
 */
export async function proofCommitment(secret: Uint8Array): Promise<Uint8Array> {
  if (secret.length !== PROOF_SECRET_BYTES) throw new Error(`relay connection secret must be ${PROOF_SECRET_BYTES} bytes`);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concat(PROOF_DOMAIN, secret)));
}
/** First byte of a post-quantum handshake fragment on the link (never a WireGuard message type). */
const PQ_TAG = 0xf1;

/** Raw length of a composite ML-DSA-65 + Ed25519 public key (`infraternal-sig`). */
const NODE_IDENTITY_BYTES = 1_984;

/** Length of a host identifier as the lease and the post-quantum transcript carry it. */
const NODE_HOST_ID_BYTES = 16;

/**
 * One-shot rekey check delay after outbound application traffic (matches WireGuard REKEY_AFTER_TIME).
 * When the open peer is idle, no timer is armed at all so idle open tabs incur zero peer wakeups.
 */
const REKEY_CHECK_MS = 120_000;

/** One-shot follow-up delay after `poll_timer()` emits a rekey/keepalive packet (WireGuard REKEY_TIMEOUT). */
const REKEY_RETRY_MS = 5_000;

/** Maximum relay control frame payload size in bytes (`CONTROL_LINKED`: 1 + 16 + 4 = 21 B). */
export const MAX_RELAY_CONTROL_BYTES = 21;
/** Maximum relay datagram frame payload size in bytes (4-byte `linkId` + 1,500-byte MTU). */
export const MAX_RELAY_DATAGRAM_BYTES = 1_504;
/** Maximum reassembled leg-A message size in bytes (4 MiB, matching `infraternal-protocol`). */
export const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;
/** Maximum outbound WebSocket `bufferedAmount` before closing cleanly for backpressure resume. */
export const MAX_BUFFERED_AMOUNT_BYTES = 4 * 1024 * 1024;
/**
 * Queued leg-A bytes that leave at once instead of waiting for the end of the task: one tunnel
 * segment's payload (`MAX_SEGMENT_PAYLOAD` in `infraternal-browser-peer`), so a joined message
 * still fits one WireGuard datagram and the queue stays small.
 */
export const OUTBOX_FLUSH_BYTES = 1_024;
/** Maximum UTF-8 byte length permitted by the WebSocket spec for a close reason string. */
const MAX_CLOSE_REASON_BYTES = 123;

/** Handshake timeout covering WASM fetch, keygen, lease fetch, relay admission, and WireGuard Noise exchange. */
const CONNECT_TIMEOUT_MS = 10_000;

/** Response shape returned by `POST /v1/mesh/browser-lease`. */
export interface BrowserLeaseResponse {
  /** Base64-encoded wire bytes of the coordinator-signed browser relay lease. */
  lease: string;
  /** Base64-encoded 16-byte opaque relay pair token linking browser and target node. */
  pair_token: string;
  /** Base64-encoded 16-byte host identifier the lease authorizes (bound into the PQ transcript). */
  target_host_id: string;
  /** Base64-encoded 32-byte `WireGuard` public key of the target node. */
  server_wg_public_key: string;
  /** Mesh IPv4 address assigned to this browser peer inside the `WireGuard` tunnel. */
  browser_ipv4: string;
  /** Mesh IPv4 address of the target node inside the `WireGuard` tunnel. */
  server_ipv4: string;
  /** Same-origin WebSocket path for the browser relay entrance. */
  relay_path: string;
  /** Unix timestamp in seconds when the lease expires. */
  expires_at: number;
  /** The terminal session the lease lets the node serve (a new shell, or the one asked to attach). */
  session_id?: string;
}

/** Response shape returned by `GET /v1/mesh/browser-pin`. */
export interface BrowserPinResponse {
  /** Base64-encoded 16-byte host identifier the identity key belongs to. */
  host_id: string;
  /** Base64-encoded raw composite ML-DSA-65 + Ed25519 public key of the node (1,984 bytes). */
  identity: string;
}

/** A node identity pin ready for {@link MeshPeerOptions}. */
export interface NodePin {
  /** The 16-byte host identifier. */
  nodeHostId: Uint8Array;
  /** The raw composite identity key. */
  nodeIdentity: Uint8Array;
}

/**
 * Read the node identity pin for `hostId` from `GET /v1/mesh/browser-pin` on the same origin.
 *
 * Interim source (#580 U6): the server relays the key the node reported over its authenticated
 * connection, until the passkey-signed roster (D449) reaches the tab. It is fetched apart from the
 * lease, so a lease response can never name a node key, and callers keep the first pin they get
 * for the life of the tab. Rejects on any refusal or a malformed key.
 */
export async function fetchNodePin(
  hostId: string,
  options: { serverOrigin?: string; fetchImpl?: typeof fetch; signal?: AbortSignal } = {},
): Promise<NodePin> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const origin = options.serverOrigin ?? (typeof location !== "undefined" ? location.origin : "");
  const path = `/v1/mesh/browser-pin?host_id=${encodeURIComponent(hostId)}`;
  const response = await fetchFn(origin ? new URL(path, origin).toString() : path, {
    credentials: options.serverOrigin ? "include" : "same-origin",
    ...(options.signal ? { signal: options.signal } : {}),
  });
  if (!response.ok) throw await refusalFrom(response);
  const body = (await response.json()) as BrowserPinResponse;
  const nodeHostId = fromBase64(body.host_id);
  const nodeIdentity = fromBase64(body.identity);
  if (nodeHostId.length !== NODE_HOST_ID_BYTES || nodeIdentity.length !== NODE_IDENTITY_BYTES) {
    throw new Error("Browser mesh pin is malformed");
  }
  return { nodeHostId, nodeIdentity };
}

/**
 * The node identity pins one page or one extension worker has seen, by host (D449 interim, #580, #784).
 *
 * The first pin for a host wins for the life of its holder: a tab keeps it until it reloads, the extension's worker
 * until the browser stops it. A later answer can never swap a node key under a terminal, and a reconnect needs no new
 * pin request (owner, Q-EXT3). Asks that overlap share one fetch. A failed fetch is forgotten, so the next ask tries
 * again. The keys are public; nothing here is secret.
 */
export class FirstPins {
  /** The kept pin, or the fetch in flight, for each key. */
  readonly #pins = new Map<string, Promise<NodePin>>();

  /**
   * The pin kept for `key`, or the one `fetchPin` gets when there is none yet. `key` names everything the pin depends
   * on: the host, and for a holder that serves more than one server, the server too.
   */
  get(key: string, fetchPin: () => Promise<NodePin>): Promise<NodePin> {
    let pin = this.#pins.get(key);
    if (!pin) {
      pin = fetchPin();
      this.#pins.set(key, pin);
      pin.catch(() => {
        if (this.#pins.get(key) === pin) this.#pins.delete(key);
      });
    }
    return pin;
  }
}

/** Non-secret performance and memory telemetry for an active browser mesh peer tunnel. */
export interface MeshPeerMetrics {
  /** Time spent fetching the signed lease from the server in milliseconds. */
  leaseMs: number;
  /** Time spent opening the WSS relay and passing lease admission in milliseconds. */
  relayConnectMs: number;
  /** Time spent on the post-quantum exchange (hello, reply, proof check, decapsulation) in milliseconds. */
  pqMs: number;
  /** Time spent completing the WireGuard Noise handshake in milliseconds. */
  handshakeMs: number;
  /** Committed WebAssembly linear memory size in bytes. */
  wasmMemoryBytes: number;
  /** Number of WireGuard timer ticks fired while this socket has been alive. */
  timerTicks: number;
  /** Number of WebSocket binary frames sent to the relay. */
  wsFramesTx: number;
  /** Number of WebSocket binary frames received from the relay. */
  wsFramesRx: number;
}

/**
 * Options for {@link openMeshPeerSocket}.
 *
 * All fields are optional so same-origin tabs can call `openMeshPeerSocket()` with no arguments,
 * while browser extensions (J1601) and cross-origin clients (J1602) can supply an explicit
 * `serverOrigin`, `wasmUrl`, or custom `fetchImpl` with zero same-origin assumptions.
 */
export interface MeshPeerOptions {
  /** Base HTTP(S) origin of the infraternal server (defaults to `globalThis.location.origin`). */
  serverOrigin?: string;
  /** Lease endpoint path relative to `serverOrigin` (defaults to `"/v1/mesh/browser-lease"`). */
  leasePath?: string;
  /** Optional explicit URL for `infraternal_browser_peer_bg.wasm`. */
  wasmUrl?: string | URL;
  /** Fetch credentials mode (defaults to `"same-origin"`, or `"include"` when `serverOrigin` is set). */
  credentials?: RequestCredentials;
  /** Optional `fetch` implementation for extension or worker hosts. */
  fetchImpl?: typeof fetch;
  /** Optional `AbortSignal` to cancel WASM fetch, lease fetch, relay admission, and Noise handshake immediately. */
  signal?: AbortSignal;
  /** Optional overall deadline in milliseconds covering WASM fetch, lease fetch, and handshake (defaults to 10,000 ms). */
  timeoutMs?: number;
  /** Host the terminal runs on; sent in the lease request (the server refuses a request without one). */
  targetHostId?: string;
  /**
   * An existing terminal session on that host to attach (a tab waking or reconnecting). Without
   * it the lease grants one new shell.
   */
  sessionId?: string;
  /**
   * The target node's raw composite identity key (1,984 bytes), pinned from the D449 roster. The
   * node must prove this key over the post-quantum exchange. Without it the attempt refuses at once.
   */
  nodeIdentity?: Uint8Array;
  /**
   * The 16-byte host identifier that {@link nodeIdentity} belongs to, from the same roster entry.
   * The lease must name this host, and the node proof must be for it. Without it the attempt
   * refuses at once.
   */
  nodeHostId?: Uint8Array;
  /**
   * The pin ({@link nodeHostId} and {@link nodeIdentity}) as a promise, for a caller that is still
   * checking it: the lease request runs meanwhile, and the open waits for the pin before it
   * connects to the relay, so no post-quantum exchange starts without it. A rejection ends the
   * open with that same error, at once. Used instead of the two fields above.
   */
  nodePin?: Promise<NodePin>;
  /**
   * Called with the lease's session once the lease is checked (it names the pinned host), before
   * the relay connection opens. A caller stores it so that a tunnel that then fails is retried as
   * an attach to that session, never as a second new shell (#893, plan r6 §2).
   */
  onLeaseSession?: (sessionId: string) => void;
}

/**
 * The WebSocket address of the relay named by a lease reply's `relay_path`, on `serverOrigin`.
 *
 * The path is resolved against the server that issued the lease and must stay on its scheme, host and port: a reply
 * that names another place is refused, so a lease (and the one-time secret revealed after it) never goes anywhere but
 * the server it came from (#784 U7a review). `https` becomes `wss` and `http` becomes `ws`.
 */
export function relaySocketUrl(relayPath: string, serverOrigin: string): string {
  const server = new URL(serverOrigin);
  const relay = new URL(relayPath, server);
  if (relay.origin !== server.origin || (relay.protocol !== "https:" && relay.protocol !== "http:")) {
    throw new Error("Browser mesh lease names a relay on another server");
  }
  relay.protocol = relay.protocol === "https:" ? "wss:" : "ws:";
  return relay.toString();
}

/**
 * Normalize a WebSocket close code into a valid browser `WebSocket.close()` code (`1000` or
 * `4000..4999`) so tearing down the relay carrier never throws `InvalidAccessError` on `1006`
 * or `1011` and leaves the underlying socket open.
 */
export function safeCloseCode(code: number): number {
  if (code === 1000 || (Number.isInteger(code) && code >= 4000 && code <= 4999)) {
    return code;
  }
  if (code === 1006) return 4006;
  if (code === 1011) return 4011;
  return 4000;
}

/**
 * Truncate a WebSocket close reason to at most 123 UTF-8 bytes so `WebSocket.close()` never
 * throws `SyntaxError` and leaves the underlying relay carrier open.
 */
export function safeCloseReason(reason: string): string {
  const encoder = new TextEncoder();
  const encoded = encoder.encode(reason);
  if (encoded.length <= MAX_CLOSE_REASON_BYTES) return reason;
  const sliced = encoded.subarray(0, MAX_CLOSE_REASON_BYTES);
  return new TextDecoder("utf-8", { fatal: false }).decode(sliced).replace(/\uFFFD+$/, "");
}

/**
 * Convert an `ArrayBuffer` or `ArrayBufferView` (including cross-realm buffers from iframes or
 * test runners) into a `Uint8Array<ArrayBuffer>`, or return `undefined` for non-binary payloads.
 */
export function toUint8Array(data: unknown): Uint8Array<ArrayBuffer> | undefined {
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    const copy = new Uint8Array(data.byteLength);
    copy.set(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
    return copy;
  }
  if (Object.prototype.toString.call(data) === "[object ArrayBuffer]") {
    return new Uint8Array(data as ArrayBuffer);
  }
  return undefined;
}

/** Decoded relay stream frame returned by {@link parseRelayFrames}. */
export interface ParsedRelayFrame {
  /** Frame kind (`0x00` control or `0x01` datagram). */
  kind: number;
  /** Validated frame payload slice. */
  body: Uint8Array<ArrayBuffer>;
}

/**
 * Parse zero or more complete relay stream frames (`[kind: 1B][len: u16 BE][body]`) from `buf`,
 * enforcing strict frame kind and size bounds (`<= 21 B` control, `4..=1504 B` datagram).
 * Throws an `Error` immediately on any malformed frame so the caller can close the carrier.
 */
export function parseRelayFrames(buf: Uint8Array<ArrayBuffer>): {
  frames: ParsedRelayFrame[];
  remainder: Uint8Array<ArrayBuffer>;
} {
  const frames: ParsedRelayFrame[] = [];
  let offset = 0;
  while (offset + 3 <= buf.length) {
    const kind = buf[offset]!;
    const len = (buf[offset + 1]! << 8) | buf[offset + 2]!;
    if (kind === FRAME_CONTROL) {
      if (len === 0 || len > MAX_RELAY_CONTROL_BYTES) {
        throw new Error(`Invalid relay control frame length: ${len}`);
      }
    } else if (kind === FRAME_DATAGRAM) {
      if (len < 5 || len > MAX_RELAY_DATAGRAM_BYTES) {
        throw new Error(`Invalid relay datagram frame length: ${len}`);
      }
    } else {
      throw new Error(`Unknown relay frame kind: ${kind}`);
    }
    if (offset + 3 + len > buf.length) break;
    frames.push({ kind, body: buf.slice(offset + 3, offset + 3 + len) });
    offset += 3 + len;
  }
  const remainder = offset === buf.length ? new Uint8Array(0) : buf.slice(offset);
  return { frames, remainder };
}

/** Compare two equal-length byte arrays in constant-length order. */
function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/** Race `promise` against `signal` so a caller's abort or deadline rejects immediately. */
function raceWithSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(abortError(signal));
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(abortError(signal));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

/** Build an `AbortError` from `signal` for immediate handshake cancellation. */
function abortError(signal?: AbortSignal): Error {
  if (signal?.reason instanceof Error) return signal.reason;
  return new DOMException("Browser mesh peer connection aborted", "AbortError");
}

/** Throw immediately if `signal` is already aborted. */
function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw abortError(signal);
}

/** Cached single-flight promise for loading and instantiating the browser peer WASM module. */
let wasmModulePromise: Promise<InitOutput> | undefined;

/**
 * Lazily load and instantiate the browser-peer WebAssembly module once per origin/worker.
 * Cleared on failure so a subsequent attempt can retry. Respects `signal` so a stalled WASM fetch
 * cancels immediately under the caller's shared handshake deadline.
 */
export function loadBrowserPeerWasm(
  wasmUrlOverride?: string | URL,
  fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis),
  signal?: AbortSignal,
): Promise<InitOutput> {
  throwIfAborted(signal);
  if (!wasmModulePromise) {
    const attempt = (async () => {
      const response = await fetchImpl(
        String(wasmUrlOverride ?? wasmUrl),
        signal ? { signal } : undefined,
      );
      if (!response.ok) {
        throw new Error(`Failed to fetch browser mesh WASM: ${response.status}`);
      }
      return initWasm({ module_or_path: response });
    })();
    wasmModulePromise = attempt;
    attempt.catch(() => {
      if (wasmModulePromise === attempt) wasmModulePromise = undefined;
    });
  }
  return raceWithSignal(wasmModulePromise, signal);
}

/** Encode bytes to standard base64 without logging or leaking key material. */
function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

/** Decode standard base64 into a byte array. */
function fromBase64(encoded: string): Uint8Array {
  const binary = atob(encoded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** Parse a dotted-quad IPv4 string into its 4 raw bytes. */
function parseIpv4(text: string): Uint8Array {
  const parts = text.split(".");
  if (parts.length !== 4) throw new Error(`Invalid IPv4 address: ${text}`);
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) {
    const value = Number(parts[i]);
    if (!Number.isInteger(value) || value < 0 || value > 255) {
      throw new Error(`Invalid IPv4 octet in ${text}`);
    }
    out[i] = value;
  }
  return out;
}

/** Concatenate multiple byte arrays into a single buffer. */
function concat(...chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/** Frame a relay stream message (`[kind: 1B][len: u16 BE][payload]`). */
function encodeRelayFrame(kind: number, payload: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(3 + payload.length);
  out[0] = kind;
  out[1] = (payload.length >> 8) & 0xff;
  out[2] = payload.length & 0xff;
  out.set(payload, 3);
  return out;
}

/**
 * WebSocket-compatible encrypted transport backed by a WASM GotaTun WireGuard peer over
 * the authenticated WSS relay. Plugs directly into `MuxConnection` via `socketFactory`.
 */
export class MeshPeerSocket {
  /** WebSocket readyState constant: connecting. */
  static readonly CONNECTING = 0;
  /** WebSocket readyState constant: open. */
  static readonly OPEN = 1;
  /** WebSocket readyState constant: closing. */
  static readonly CLOSING = 2;
  /** WebSocket readyState constant: closed. */
  static readonly CLOSED = 3;

  /** WebSocket-compatible binary payload type (always `"arraybuffer"`). */
  binaryType: BinaryType = "arraybuffer";
  /** Current WebSocket-compatible lifecycle state. */
  readyState: number = MeshPeerSocket.OPEN;
  private _onopen: ((event: Event) => void) | null = null;
  private openFired = false;
  /** Callback invoked for each decrypted leg-A application message. */
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null = null;
  /** Callback invoked once when the tunnel closes. */
  onclose: ((event: CloseEvent) => void) | null = null;
  /** Callback invoked when the underlying relay WebSocket reports an error. */
  onerror: ((event: Event) => void) | null = null;

  /** Callback invoked when the encrypted tunnel is open; fires immediately if attached after open. */
  /** Attach or inspect the WebSocket-compatible `onopen` handler, firing once when already open. */
  get onopen(): ((event: Event) => void) | null {
    return this._onopen;
  }

  /** Set the `onopen` handler, invoking it once asynchronously if the tunnel is already open. */
  set onopen(handler: ((event: Event) => void) | null) {
    this._onopen = handler;
    if (handler && !this.closed && !this.openFired && this.readyState === MeshPeerSocket.OPEN) {
      this.openFired = true;
      queueMicrotask(() => {
        if (!this.closed) this._onopen?.(new Event("open"));
      });
    }
  }

  private timerId: ReturnType<typeof setTimeout> | undefined;
  /** Leg-A messages sent in the current task, not yet encrypted (see {@link MeshPeerSocket.send}). */
  private outbox: Uint8Array[] = [];
  private outboxBytes = 0;
  private flushQueued = false;
  private rxBuf: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  private closed = false;
  private sleeping = false;
  private timerTicks = 0;
  private wsFramesTx = 0;
  private wsFramesRx = 0;

  /** Construct a live socket after relay admission, pair linking, and WireGuard handshake succeed. */
  constructor(
    private readonly relayWs: WebSocket,
    private readonly peer: BrowserPeer,
    private readonly localKey: LocalKey,
    private readonly linkId: number,
    private readonly wasm: InitOutput,
    private readonly initialMetrics: Omit<
      MeshPeerMetrics,
      "wasmMemoryBytes" | "timerTicks" | "wsFramesTx" | "wsFramesRx"
    >,
    initialPending: Uint8Array<ArrayBuffer>,
  ) {
    this.relayWs.onmessage = (event: MessageEvent<unknown>) => {
      if (this.closed || this.sleeping) return;
      const bytes = toUint8Array(event.data);
      if (!bytes) return;
      this.wsFramesRx += 1;
      this.ingestRelayBytes(bytes);
    };
    this.relayWs.onclose = (event: CloseEvent) => {
      if (this.sleeping) return;
      this.finishClose(event.code, event.reason);
    };
    this.relayWs.onerror = (event: Event) => {
      if (this.sleeping) return;
      this.onerror?.(event);
    };
    // No fixed periodic interval: an idle open peer arms zero timers until outbound traffic
    // or an explicit `pokeTimer()` event requires a WireGuard rekey check.

    if (initialPending.length > 0) {
      this.ingestRelayBytes(initialPending);
    }
  }

  /** Number of outbound bytes currently buffered on the underlying relay WebSocket. */
  get bufferedAmount(): number {
    return this.relayWs.bufferedAmount;
  }

  /** Return non-secret handshake timings, frame counts, and live WASM linear memory usage. */
  metrics(): MeshPeerMetrics {
    return {
      ...this.initialMetrics,
      wasmMemoryBytes: this.wasm.memory.buffer.byteLength,
      timerTicks: this.timerTicks,
      wsFramesTx: this.wsFramesTx,
      wsFramesRx: this.wsFramesRx,
    };
  }

  /**
   * Put the peer to sleep while the tab is hidden (D422): stop all WireGuard keepalive/rekey
   * timers, close the relay WebSocket, and free WASM peer objects without firing `onclose`.
   */
  sleep(): void {
    if (this.closed || this.sleeping) return;
    this.sleeping = true;
    // Keep readyState === OPEN while sleeping so MuxConnection does not race ahead to /v1/ws
    // on visibilitychange before the fresh WireGuard lease finishes reconnecting.
    if (this.timerId !== undefined) {
      globalThis.clearTimeout(this.timerId);
      this.timerId = undefined;
    }
    this.rxBuf = new Uint8Array(0);
    this.outbox = [];
    this.outboxBytes = 0;
    try {
      this.relayWs.close(1000, "tab hidden");
    } catch {
      // Ignore close errors during sleep.
    }
    try {
      this.peer.free();
    } catch {
      // Already freed.
    }
    try {
      this.localKey.free();
    } catch {
      // Already freed.
    }
  }

  /** Trigger `onclose` on a sleeping socket when the tab returns so `MuxConnection` reconnects immediately. */
  notifyWakeClose(): void {
    if (this.closed) return;
    this.closed = true;
    this.readyState = MeshPeerSocket.CLOSED;
    this.onclose?.(new CloseEvent("close", { code: 1000, reason: "tab resumed" }));
  }

  /**
   * Poll WireGuard timers once on demand (event-driven hook for rekey or network resume).
   * If GotaTun emits a control datagram, forwards it and arms a single follow-up retry check;
   * otherwise leaves no timer armed so an idle peer incurs zero periodic wakeups.
   */
  pokeTimer(): void {
    if (this.closed || this.sleeping) return;
    this.timerTicks += 1;
    try {
      const packet = this.peer.poll_timer();
      if (packet.length > 0) {
        this.sendWgDatagram(packet);
        this.armOneShotTimer(REKEY_RETRY_MS);
      }
    } catch {
      this.close(4011, "wireguard timer failure");
    }
  }

  /** Arm a single one-shot WireGuard timer check if none is already pending. */
  private armOneShotTimer(delayMs: number): void {
    if (this.closed || this.sleeping || this.timerId !== undefined) return;
    this.timerId = globalThis.setTimeout(() => {
      this.timerId = undefined;
      this.pokeTimer();
    }, delayMs);
  }

  /**
   * Queue one leg-A wire message; every message sent in the same task leaves together.
   *
   * A keystroke sends its Input and a Ping from one handler. Each message encrypted alone costs a
   * WireGuard datagram, a relay message and a leg-B frame of its own, and the node reads the Ping
   * only after the Input's datagram. So messages queue here and leave in one encrypted message
   * from a microtask: that runs before the browser does anything else, so nothing waits for a
   * timer or for later input. Leg A is a byte stream of whole frames, so the node reads the
   * joined message exactly as the separate ones.
   *
   * A joined message never passes one tunnel segment ({@link OUTBOX_FLUSH_BYTES}): a message
   * that would push the queue past it sends the queue first, and the queue leaves at once when it
   * fills a segment. So a message that is a segment or larger on its own goes alone, exactly as
   * it did before joining, and joining never makes a valid message too large or splits a joined
   * one across datagrams.
   */
  send(data: ArrayBufferLike | ArrayBufferView | string): void {
    if (this.closed || this.sleeping) return;
    if (this.relayWs.bufferedAmount >= MAX_BUFFERED_AMOUNT_BYTES) {
      this.close(4008, "relay backpressure exceeded");
      return;
    }
    let bytes: Uint8Array;
    if (typeof data === "string") {
      bytes = new TextEncoder().encode(data);
    } else if (ArrayBuffer.isView(data)) {
      // A copy: callers reuse their encode buffers as soon as send() returns.
      bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice();
    } else {
      bytes = new Uint8Array(data).slice();
    }
    if (this.outboxBytes > 0 && this.outboxBytes + bytes.length > OUTBOX_FLUSH_BYTES) {
      this.flushOutbox();
      if (this.closed) return;
    }
    this.outbox.push(bytes);
    this.outboxBytes += bytes.length;
    if (this.outboxBytes >= OUTBOX_FLUSH_BYTES) {
      this.flushOutbox();
      return;
    }
    if (!this.flushQueued) {
      this.flushQueued = true;
      // Only this callback clears the flag: a flush that runs earlier (the queue filled a
      // segment) leaves the pending microtask to take whatever is queued after it.
      queueMicrotask(() => {
        this.flushQueued = false;
        this.flushOutbox();
      });
    }
  }

  /**
   * Encrypt every queued leg-A message as one and forward its WireGuard datagrams over the relay.
   * It runs from a microtask or from send() and close(), so it never throws: a tunnel or relay
   * failure closes the socket (code 4011), which frees the WASM peer and tells the caller once.
   */
  private flushOutbox(): void {
    if (this.outbox.length === 0) return;
    const bytes = this.outbox.length === 1 ? this.outbox[0]! : concat(...this.outbox);
    this.outbox = [];
    this.outboxBytes = 0;
    if (this.closed || this.sleeping) return;
    if (this.relayWs.bufferedAmount >= MAX_BUFFERED_AMOUNT_BYTES) {
      this.close(4008, "relay backpressure exceeded");
      return;
    }
    try {
      const batch = this.peer.send_message(bytes);
      let offset = 0;
      while (offset + 2 <= batch.length) {
        const len = (batch[offset]! << 8) | batch[offset + 1]!;
        offset += 2;
        if (offset + len > batch.length) break;
        if (this.relayWs.bufferedAmount >= MAX_BUFFERED_AMOUNT_BYTES) {
          this.close(4008, "relay backpressure exceeded");
          return;
        }
        this.sendWgDatagram(batch.subarray(offset, offset + len));
        offset += len;
      }
    } catch {
      this.close(4011, "wireguard send failure");
      return;
    }
    // Schedule a single rekey check only after outbound traffic; stays disarmed while idle.
    this.armOneShotTimer(REKEY_CHECK_MS);
  }

  /** Close the relay WebSocket using a valid browser close code and safe <=123-byte reason, and free WASM memory. */
  close(code = 1000, reason = ""): void {
    if (this.closed) return;
    const wireCode = safeCloseCode(code);
    const wireReason = safeCloseReason(reason);
    // Whatever happens below, teardown runs: WASM objects are freed and `onclose` fires once.
    try {
      // Messages sent before close() leave first, as a WebSocket sends its queue before closing.
      // A flush that fails closes the socket itself (4011), and that close is the one reported.
      if (!this.sleeping && this.outbox.length > 0) this.flushOutbox();
      if (this.closed) return;
      this.readyState = MeshPeerSocket.CLOSING;
      try {
        this.relayWs.close(wireCode, wireReason);
      } catch {
        // Fallback to 1000 with empty reason if the host WebSocket rejects even normalized args.
        try {
          this.relayWs.close(1000);
        } catch {
          // Ignore teardown errors.
        }
      }
    } finally {
      this.finishClose(wireCode, wireReason);
    }
  }

  /** Wrap one WireGuard datagram with the 4-byte relay `linkId` and send as a relay Datagram frame. */
  private sendWgDatagram(wgFrame: Uint8Array): void {
    if (this.closed || this.sleeping || this.relayWs.readyState !== WebSocket.OPEN) return;
    const payload = new Uint8Array(4 + wgFrame.length);
    const view = new DataView(payload.buffer);
    view.setUint32(0, this.linkId, false);
    payload.set(wgFrame, 4);
    this.wsFramesTx += 1;
    this.relayWs.send(encodeRelayFrame(FRAME_DATAGRAM, payload));
  }

  /** Parse relay stream frames from `chunk` with strict bounds and route WireGuard datagrams to GotaTun. */
  private ingestRelayBytes(chunk: Uint8Array<ArrayBuffer>): void {
    this.rxBuf = this.rxBuf.length === 0 ? chunk : concat(this.rxBuf, chunk);
    let parsed: { frames: ParsedRelayFrame[]; remainder: Uint8Array<ArrayBuffer> };
    try {
      parsed = parseRelayFrames(this.rxBuf);
    } catch {
      this.close(4002, "malformed relay frame");
      return;
    }
    this.rxBuf = parsed.remainder;
    for (const { kind, body } of parsed.frames) {
      if (this.closed || this.sleeping) return;
      if (kind === FRAME_CONTROL) {
        if (body.length === 17 && body[0] === CONTROL_UNLINKED) {
          this.close(1000, "relay peer unlinked");
          return;
        }
        this.close(4002, "unexpected relay control frame");
        return;
      } else if (kind === FRAME_DATAGRAM) {
        const frameLinkId = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, false);
        if (frameLinkId !== this.linkId) {
          this.close(4002, "relay link id mismatch");
          return;
        }
        if (body.length > 4) {
          this.handleWgDatagram(body.subarray(4));
        }
      }
    }
  }

  /** Decrypt one incoming WireGuard datagram and dispatch outbound control packets or leg-A messages. */
  private handleWgDatagram(ciphertext: Uint8Array): void {
    let encoded: Uint8Array;
    try {
      encoded = this.peer.receive_datagram(ciphertext);
    } catch {
      this.close(4011, "wireguard decrypt failure");
      return;
    }
    let offset = 0;
    while (offset < encoded.length) {
      const tag = encoded[offset]!;
      offset += 1;
      if (tag === WASM_TAG_NETWORK) {
        if (offset + 2 > encoded.length) break;
        const len = (encoded[offset]! << 8) | encoded[offset + 1]!;
        offset += 2;
        if (offset + len > encoded.length) break;
        this.sendWgDatagram(encoded.subarray(offset, offset + len));
        offset += len;
      } else if (tag === WASM_TAG_MESSAGE) {
        if (offset + 4 > encoded.length) break;
        const view = new DataView(encoded.buffer, encoded.byteOffset + offset, 4);
        const len = view.getUint32(0, false);
        offset += 4;
        if (offset + len > encoded.length) break;
        const copy = encoded.slice(offset, offset + len);
        offset += len;
        this.onmessage?.(new MessageEvent("message", { data: copy.buffer }));
      } else {
        break;
      }
    }
  }

  /** Tear down timers, WASM objects, and fire `onclose` exactly once. */
  private finishClose(code: number, reason: string): void {
    if (this.closed) return;
    this.closed = true;
    this.readyState = MeshPeerSocket.CLOSED;
    // Messages still queued can never leave now; do not hold them until the socket is collected.
    this.outbox = [];
    this.outboxBytes = 0;
    if (this.timerId !== undefined) {
      globalThis.clearTimeout(this.timerId);
      this.timerId = undefined;
    }
    try {
      this.peer.free();
    } catch {
      // Already freed.
    }
    try {
      this.localKey.free();
    } catch {
      // Already freed.
    }
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }
}

/**
 * Join the mesh as a browser peer and return an encrypted {@link MeshPeerSocket} ready for
 * `MuxConnection`.
 *
 * Order (#893, plan r6 §2): the pin is settled first (given directly, or awaited from `nodePin`),
 * and only then is the lease asked for, so a device whose check failed never gets a shell opened
 * for it. Then the lease must name the pinned host, `onLeaseSession` hears the session, and the
 * relay, post-quantum exchange and WireGuard handshake run.
 *
 * Rejects with: the pin's own error; {@link MeshRefused} for a refused lease (its reason), a relay
 * or transport failure, a malformed post-quantum reply or a timeout (`unavailable`);
 * {@link NodeIdentityRefusedError} when the lease names another host or the device cannot prove
 * the pinned key; or the abort. Nothing is left open on a rejection.
 */
export async function openMeshPeerSocket(options: MeshPeerOptions = {}): Promise<MeshPeerSocket> {
  // D434/D449: never build a tunnel the node has not proved with its roster key. A pin given
  // directly is checked before any network request, so a browser without it costs nothing.
  if (!options.nodePin) checkPin(options);
  const timeoutMs = options.timeoutMs ?? CONNECT_TIMEOUT_MS;
  const combinedController = new AbortController();
  const onExternalAbort = (): void => {
    combinedController.abort(abortError(options.signal));
  };
  if (options.signal?.aborted) {
    throw abortError(options.signal);
  }
  options.signal?.addEventListener("abort", onExternalAbort, { once: true });
  const deadlineTimer = globalThis.setTimeout(() => {
    combinedController.abort(new Error("Browser mesh handshake timed out"));
  }, timeoutMs);
  const signal = combinedController.signal;
  // A pin still being checked: its failure ends the open at once, with its own error.
  let pinError: { error: unknown } | undefined;
  options.nodePin?.catch((error: unknown) => {
    pinError = { error };
    combinedController.abort(error);
  });

  let localKey: LocalKey | undefined;
  let ws: WebSocket | undefined;
  // Wiped in `finally` whatever happens; it is single use (D434).
  let connectionSecret: Uint8Array | undefined;
  try {
    throwIfAborted(signal);
    const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    // The WebAssembly loads while the pin is checked; it asks the server for nothing.
    const wasmLoading = loadBrowserPeerWasm(options.wasmUrl, fetchFn, signal);
    wasmLoading.catch(() => undefined);
    // The pin gates everything, the lease included: a refused check never reaches the server.
    const { nodeHostId, nodeIdentity } = checkPin(options.nodePin ? await raceWithSignal(options.nodePin, signal) : options);
    throwIfAborted(signal);
    const wasm = await wasmLoading;
    throwIfAborted(signal);
    const origin = options.serverOrigin ?? (typeof location !== "undefined" ? location.origin : "");
    const leasePath = options.leasePath ?? "/v1/mesh/browser-lease";
    const leaseUrl = origin ? new URL(leasePath, origin).toString() : leasePath;
    const credentials = options.credentials ?? (options.serverOrigin ? "include" : "same-origin");

    // One-time relay connection secret; the lease carries only its SHA-256 commitment (D434).
    connectionSecret = crypto.getRandomValues(new Uint8Array(PROOF_SECRET_BYTES));
    const commitment = await raceWithSignal(proofCommitment(connectionSecret), signal);
    throwIfAborted(signal);

    // Generate the WireGuard X25519 key inside WASM (private key never leaves WASM).
    localKey = new LocalKey();
    const wgPubRaw = localKey.public_bytes();

    // 1. Request a short-lived signed lease from the coordinator for this signed-in session.
    const leaseStart = performance.now();
    const leaseResp = await fetchFn(leaseUrl, {
      method: "POST",
      credentials,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        wg_public_key: toBase64(wgPubRaw),
        proof_commitment: toBase64(commitment),
        target_host_id: options.targetHostId,
        ...(options.sessionId ? { session_id: options.sessionId } : {}),
      }),
      signal,
    });
    if (!leaseResp.ok) {
      throw await raceWithSignal(refusalFrom(leaseResp), signal);
    }
    const leaseData = (await raceWithSignal(leaseResp.json(), signal)) as BrowserLeaseResponse;
    throwIfAborted(signal);
    const leaseMs = performance.now() - leaseStart;

    const signedLease = fromBase64(leaseData.lease);
    const pairToken = fromBase64(leaseData.pair_token);
    const targetHostId = fromBase64(leaseData.target_host_id);
    // The coordinator must not swap the host: the lease has to name the host the caller pinned.
    // A swap is an identity failure, never a passing one (#893, plan r6 §4). The WASM node proof
    // check enforces this again against the pinned host (D427).
    if (!bytesEqual(targetHostId, nodeHostId)) {
      throw new NodeIdentityRefusedError();
    }
    // Only a lease for the pinned host names the session the caller keeps (plan r7 §2).
    if (typeof leaseData.session_id === "string" && leaseData.session_id) options.onLeaseSession?.(leaseData.session_id);
    // The coordinator names the node key, but the PQ exchange only completes if the node proves
    // its pinned identity over a transcript that binds this key (J1689 P1, D427).
    const serverWgPub = fromBase64(leaseData.server_wg_public_key);
    const browserIpv4 = parseIpv4(leaseData.browser_ipv4);
    const serverIpv4 = parseIpv4(leaseData.server_ipv4);

    // 2. Connect to the WSS relay: lease admission, Link, post-quantum exchange, WireGuard handshake.
    const relayStart = performance.now();
    ws = new WebSocket(relaySocketUrl(leaseData.relay_path, origin || location.origin));
    ws.binaryType = "arraybuffer";

    const key = localKey;
    const established = await driveRelayAndWireGuardHandshake(
      ws,
      {
        signedLease,
        connectionSecret,
        pairToken,
        startPq: () =>
          new PqHandshake(nodeHostId, nodeIdentity, wgPubRaw, serverWgPub, targetHostId, pairToken),
        makePeer: (handshake) => key.peer(handshake, browserIpv4, serverIpv4),
      },
      relayStart,
      signal,
    );
    throwIfAborted(signal);

    return new MeshPeerSocket(
      ws,
      established.peer,
      localKey,
      established.linkId,
      wasm,
      {
        leaseMs,
        relayConnectMs: established.relayConnectMs,
        pqMs: established.pqMs,
        handshakeMs: established.handshakeMs,
      },
      established.remainder,
    );
  } catch (error) {
    try {
      ws?.close(1000, "handshake failed");
    } catch {
      // Ignore teardown errors.
    }
    try {
      localKey?.free();
    } catch {
      // Ignore teardown errors.
    }
    if (pinError) throw pinError.error;
    throw privateFailure(error);
  } finally {
    connectionSecret?.fill(0);
    globalThis.clearTimeout(deadlineTimer);
    options.signal?.removeEventListener("abort", onExternalAbort);
  }
}

/**
 * The typed form of a failed open: identity refusals, refusals and aborts pass through as they
 * are; any other failure (a WASM load, a malformed lease, the relay, a timeout, a post-quantum
 * reply that does not parse) is `unavailable`, which the caller retries privately (#893, plan r6
 * §4). Nothing here leads to another path.
 */
function privateFailure(error: unknown): unknown {
  if (error instanceof NodeIdentityRefusedError || error instanceof MeshRefused) return error;
  if (error instanceof DOMException && error.name === "AbortError") return error;
  return new MeshRefused("unavailable", error);
}

/** The pin's two parts, checked for size; throws when either is missing (D434, D449). */
function checkPin(pin: { nodeHostId?: Uint8Array | undefined; nodeIdentity?: Uint8Array | undefined }): NodePin {
  const { nodeHostId, nodeIdentity } = pin;
  if (nodeIdentity?.length !== NODE_IDENTITY_BYTES) {
    throw new Error("Browser mesh needs the node's pinned roster identity key (#580)");
  }
  if (nodeHostId?.length !== NODE_HOST_ID_BYTES) {
    throw new Error("Browser mesh needs the pinned roster host ID with the identity key (#580)");
  }
  return { nodeHostId, nodeIdentity };
}

/** What the relay handshake driver needs from {@link openMeshPeerSocket}. */
interface RelayHandshakeInput {
  /** Wire bytes of the composite-signed lease. */
  signedLease: Uint8Array;
  /** One-time connection secret whose commitment the lease carries. */
  connectionSecret: Uint8Array;
  /** Opaque relay pair token to link. */
  pairToken: Uint8Array;
  /** Start the post-quantum exchange once the link exists. */
  startPq: () => PqHandshake;
  /** Build the WireGuard peer from a completed exchange (node key and PSK stay in WASM). */
  makePeer: (handshake: PqHandshake) => BrowserPeer;
}

/** Result of {@link driveRelayAndWireGuardHandshake}. */
interface RelayHandshakeResult {
  /** The WireGuard peer with a confirmed session. */
  peer: BrowserPeer;
  /** Relay link ID assigned for the pair token. */
  linkId: number;
  /** Time from opening the relay to admission, in milliseconds. */
  relayConnectMs: number;
  /** Time of the post-quantum exchange, in milliseconds. */
  pqMs: number;
  /** Time of the WireGuard handshake, in milliseconds. */
  handshakeMs: number;
  /** Bytes received after the handshake, handed to the socket. */
  remainder: Uint8Array<ArrayBuffer>;
}

/**
 * Drive lease admission, pair linking, the post-quantum exchange and the initial WireGuard Noise
 * handshake over `ws`. The browser speaks first, so admission needs no extra round trip.
 */
function driveRelayAndWireGuardHandshake(
  ws: WebSocket,
  input: RelayHandshakeInput,
  relayStart: number,
  signal?: AbortSignal,
): Promise<RelayHandshakeResult> {
  const { signedLease, connectionSecret, pairToken } = input;
  return new Promise((resolve, reject) => {
    let phase: "admitted" | "linking" | "pq" | "wg" = "admitted";
    let buf: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    let linkId = 0;
    let relayConnectMs = 0;
    let pqStart = 0;
    let pqMs = 0;
    let wgStart = 0;
    let settled = false;
    let pq: PqHandshake | undefined;
    let peer: BrowserPeer | undefined;

    const onAbort = (): void => {
      try {
        ws.close(1000, "aborted");
      } catch {
        // Ignore close errors during abort.
      }
      fail(abortError(signal));
    };

    const cleanup = (): void => {
      signal?.removeEventListener("abort", onAbort);
      try {
        pq?.free();
      } catch {
        // Already freed.
      }
      pq = undefined;
    };

    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        peer?.free();
      } catch {
        // Already freed.
      }
      ws.onopen = null;
      ws.onmessage = null;
      ws.onclose = null;
      ws.onerror = null;
      reject(error);
    };

    const succeed = (remainder: Uint8Array<ArrayBuffer>): void => {
      if (settled || !peer) return;
      settled = true;
      cleanup();
      resolve({
        peer,
        linkId,
        relayConnectMs,
        pqMs,
        handshakeMs: performance.now() - wgStart,
        remainder,
      });
    };

    /** Send one relay datagram on the link. */
    const sendDatagram = (datagram: Uint8Array): void => {
      const payload = new Uint8Array(4 + datagram.length);
      new DataView(payload.buffer).setUint32(0, linkId, false);
      payload.set(datagram, 4);
      ws.send(encodeRelayFrame(FRAME_DATAGRAM, payload));
    };

    /** Send every `[u16 BE len][datagram]` record in `records`. */
    const sendRecords = (records: Uint8Array): void => {
      let offset = 0;
      while (offset + 2 <= records.length) {
        const len = (records[offset]! << 8) | records[offset + 1]!;
        offset += 2;
        sendDatagram(records.subarray(offset, offset + len));
        offset += len;
      }
    };

    /** Pop the next complete relay frame from `buf`, or return undefined. */
    const nextFrame = (): ParsedRelayFrame | undefined => {
      const parsed = parseRelayFrames(buf);
      if (parsed.frames.length === 0) return undefined;
      const frame = parsed.frames[0]!;
      const rest = parsed.frames.slice(1);
      buf = rest.length === 0
        ? parsed.remainder
        : concat(...rest.map((f) => encodeRelayFrame(f.kind, f.body)), parsed.remainder);
      return frame;
    };

    /** Return the datagram body of `frame` on our link, failing on another link ID. */
    const linkDatagram = (frame: ParsedRelayFrame): Uint8Array | undefined => {
      if (frame.kind !== FRAME_DATAGRAM || frame.body.length <= 4) return undefined;
      const frameLinkId = new DataView(frame.body.buffer, frame.body.byteOffset, 4).getUint32(0, false);
      if (frameLinkId !== linkId) {
        fail(new Error("Relay datagram link ID mismatch during handshake"));
        return undefined;
      }
      return frame.body.subarray(4);
    };

    if (signal?.aborted) {
      onAbort();
      return;
    }
    signal?.addEventListener("abort", onAbort, { once: true });

    ws.onerror = () => fail(new Error("Browser relay WebSocket error"));
    ws.onclose = (event) => fail(new Error(`Browser relay closed (${event.code})`));

    const sendLease = (): void => {
      if (settled) return;
      const message = new Uint8Array(3 + signedLease.length + connectionSecret.length);
      message[0] = HANDSHAKE_LEASE;
      message[1] = (signedLease.length >> 8) & 0xff;
      message[2] = signedLease.length & 0xff;
      message.set(signedLease, 3);
      message.set(connectionSecret, 3 + signedLease.length);
      ws.send(message);
      // `send` copies the bytes, so the one-time secret can leave JavaScript memory now (D434).
      message.fill(0);
      connectionSecret.fill(0);
    };
    if (ws.readyState === WebSocket.OPEN) {
      sendLease();
    } else {
      ws.onopen = () => {
        ws.onopen = null;
        sendLease();
      };
    }

    ws.onmessage = (event: MessageEvent<unknown>) => {
      if (settled) return;
      const bytes = toUint8Array(event.data);
      if (!bytes) return;
      buf = buf.length === 0 ? bytes : concat(buf, bytes);
      advance();
    };

    const advance = (): void => {
      try {
        while (!settled) {
          if (phase === "admitted") {
            if (buf.length < 1) return;
            if (buf[0] !== HANDSHAKE_ADMITTED) {
              fail(new Error("Relay refused admission"));
              return;
            }
            buf = buf.slice(1);
            relayConnectMs = performance.now() - relayStart;
            phase = "linking";
            // Request a relay link for the opaque pair token.
            const linkReq = new Uint8Array(17);
            linkReq[0] = CONTROL_LINK;
            linkReq.set(pairToken, 1);
            ws.send(encodeRelayFrame(FRAME_CONTROL, linkReq));
            continue;
          }

          if (phase === "linking") {
            const frame = nextFrame();
            if (!frame) return;
            if (
              frame.kind === FRAME_CONTROL &&
              frame.body.length === 21 &&
              frame.body[0] === CONTROL_LINKED
            ) {
              if (!bytesEqual(frame.body.subarray(1, 17), pairToken)) {
                fail(new Error("Relay Linked notice pair token mismatch"));
                return;
              }
              const view = new DataView(frame.body.buffer, frame.body.byteOffset + 17, 4);
              linkId = view.getUint32(0, false);
              if (linkId === 0) {
                fail(new Error("Relay assigned zero link ID"));
                return;
              }
              phase = "pq";
              pqStart = performance.now();
              pq = input.startPq();
              sendRecords(pq.hello());
            }
            continue;
          }

          if (phase === "pq") {
            const frame = nextFrame();
            if (!frame) return;
            const datagram = linkDatagram(frame);
            if (settled) return;
            if (!datagram) continue;
            if (datagram[0] !== PQ_TAG) {
              fail(new Error("Node sent WireGuard traffic before the post-quantum exchange"));
              return;
            }
            let finished: boolean;
            try {
              finished = pq!.receive(datagram);
            } catch (error) {
              // Keep the node proof refusal distinct from transport failures: callers fail closed on it.
              fail(String(error) === NODE_PROOF_REFUSED ? new NodeIdentityRefusedError() : error instanceof Error ? error : new Error(String(error)));
              return;
            }
            if (!finished) continue;
            pqMs = performance.now() - pqStart;
            peer = input.makePeer(pq!);
            pq!.free();
            pq = undefined;
            phase = "wg";
            wgStart = performance.now();
            sendDatagram(peer.initiate());
            continue;
          }

          if (phase === "wg") {
            const frame = nextFrame();
            if (!frame) return;
            const datagram = linkDatagram(frame);
            if (settled) return;
            if (!datagram) continue;
            const encoded = peer!.receive_datagram(datagram);
            let offset = 0;
            let sentReply = false;
            while (offset < encoded.length) {
              const tag = encoded[offset]!;
              offset += 1;
              if (tag === WASM_TAG_NETWORK) {
                const dlen = (encoded[offset]! << 8) | encoded[offset + 1]!;
                offset += 2;
                sendDatagram(encoded.subarray(offset, offset + dlen));
                offset += dlen;
                sentReply = true;
              } else if (tag === WASM_TAG_MESSAGE) {
                const mlen = new DataView(encoded.buffer, encoded.byteOffset + offset, 4).getUint32(0, false);
                offset += 4 + mlen;
              } else {
                break;
              }
            }
            if (sentReply) {
              succeed(buf);
              return;
            }
          }
        }
      } catch (error) {
        fail(error instanceof Error ? error : new Error(String(error)));
      }
    };
  });
}
