// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Browser-side WireGuard mesh peer transport built on `crates/infraternal-browser-peer` (D163, #580).
 *
 * Responsibilities:
 * - Lazily load and instantiate the compiled `infraternal_browser_peer_bg.wasm` module via
 *   `WebAssembly.instantiateStreaming` (with arrayBuffer fallback).
 * - Generate a per-session non-extractable WebCrypto Ed25519 key pair for relay challenge proofs
 *   and a per-session X25519 WireGuard key pair inside WASM memory (private key never exported).
 * - Request a short-lived signed lease from `POST /v1/mesh/browser-lease` for the signed-in session.
 * - Connect over same-origin WSS to `/v1/mesh/browser-relay`, answer the 32-byte connection
 *   challenge, link the opaque pair token, complete the GotaTun Noise handshake, and expose a
 *   `WebSocket`-compatible {@link MeshPeerSocket} for `MuxConnection`.
 */
import initWasm, {
  BrowserPeer,
  LocalKey,
  type InitOutput,
} from "../vendor/infraternal_browser_peer";
import wasmUrl from "../vendor/infraternal_browser_peer_bg.wasm" with { type: "file" };

/** Relay handshake tag: server -> browser 32-byte random challenge. */
const HANDSHAKE_CHALLENGE = 0x01;
/** Relay handshake tag: browser -> server `[u16 BE lease_len][signed_lease][64B sig]`. */
const HANDSHAKE_RESPONSE = 0x02;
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

/** Domain prefix signed by the browser's Ed25519 key on each relay connection challenge. */
const CHALLENGE_DOMAIN = new TextEncoder().encode("infraternal.browser.relay.challenge.v1");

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
/** Maximum UTF-8 byte length permitted by the WebSocket spec for a close reason string. */
const MAX_CLOSE_REASON_BYTES = 123;

/** Handshake timeout covering WASM fetch, keygen, lease fetch, relay admission, and WireGuard Noise exchange. */
const CONNECT_TIMEOUT_MS = 10_000;

/** Response shape returned by `POST /v1/mesh/browser-lease`. */
export interface BrowserLeaseResponse {
  /** Base64-encoded wire bytes of the coordinator-signed browser relay lease. */
  lease: string;
  /** Base64-encoded 16-byte unique lease identifier used in challenge signing. */
  lease_id: string;
  /** Base64-encoded 16-byte opaque relay pair token linking browser and target node. */
  pair_token: string;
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
}

/** Non-secret performance and memory telemetry for an active browser mesh peer tunnel. */
export interface MeshPeerMetrics {
  /** Time spent fetching the signed lease from the server in milliseconds. */
  leaseMs: number;
  /** Time spent opening the WSS relay and passing challenge admission in milliseconds. */
  relayConnectMs: number;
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

  /** Encrypt one leg-A wire message via GotaTun and forward every WireGuard datagram over the relay. */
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
      bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    } else {
      bytes = new Uint8Array(data);
    }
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
    // Schedule a single rekey check only after outbound traffic; stays disarmed while idle.
    this.armOneShotTimer(REKEY_CHECK_MS);
  }

  /** Close the relay WebSocket using a valid browser close code and safe <=123-byte reason, and free WASM memory. */
  close(code = 1000, reason = ""): void {
    if (this.closed) return;
    this.readyState = MeshPeerSocket.CLOSING;
    const wireCode = safeCloseCode(code);
    const wireReason = safeCloseReason(reason);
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
    this.finishClose(wireCode, wireReason);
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
 * `MuxConnection`. Rejects cleanly if WebCrypto Ed25519, WASM, lease issuance, relay admission,
 * or the WireGuard handshake fails so the caller can fall back to `/v1/ws`.
 */
export async function openMeshPeerSocket(options: MeshPeerOptions = {}): Promise<MeshPeerSocket> {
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

  let localKey: LocalKey | undefined;
  let peer: BrowserPeer | undefined;
  let ws: WebSocket | undefined;
  try {
    throwIfAborted(signal);
    const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const wasm = await loadBrowserPeerWasm(options.wasmUrl, fetchFn, signal);
    throwIfAborted(signal);
    const origin = options.serverOrigin ?? (typeof location !== "undefined" ? location.origin : "");
    const leasePath = options.leasePath ?? "/v1/mesh/browser-lease";
    const leaseUrl = origin ? new URL(leasePath, origin).toString() : leasePath;
    const credentials = options.credentials ?? (options.serverOrigin ? "include" : "same-origin");

    // Generate a non-extractable Ed25519 signing key for the relay challenge proof.
    const signKeyPair = (await raceWithSignal(
      crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]) as Promise<CryptoKeyPair>,
      signal,
    ));
    const signPubRaw = new Uint8Array(
      await raceWithSignal(crypto.subtle.exportKey("raw", signKeyPair.publicKey), signal),
    );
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
        sign_public_key: toBase64(signPubRaw),
      }),
      signal,
    });
    if (!leaseResp.ok) {
      throw new Error(`Browser mesh lease refused (${leaseResp.status})`);
    }
    const leaseData = (await raceWithSignal(leaseResp.json(), signal)) as BrowserLeaseResponse;
    throwIfAborted(signal);
    const leaseMs = performance.now() - leaseStart;

    const signedLease = fromBase64(leaseData.lease);
    const leaseId = fromBase64(leaseData.lease_id);
    const pairToken = fromBase64(leaseData.pair_token);
    const serverWgPub = fromBase64(leaseData.server_wg_public_key);
    const browserIpv4 = parseIpv4(leaseData.browser_ipv4);
    const serverIpv4 = parseIpv4(leaseData.server_ipv4);

    peer = localKey.peer(serverWgPub, browserIpv4, serverIpv4);

    // 2. Connect to the WSS relay and complete challenge + Link + WireGuard handshake.
    const relayStart = performance.now();
    const relayHttpUrl = new URL(leaseData.relay_path, origin || location.href);
    relayHttpUrl.protocol = relayHttpUrl.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(relayHttpUrl.toString());
    ws.binaryType = "arraybuffer";

    const established = await driveRelayAndWireGuardHandshake(
      ws,
      peer,
      signedLease,
      leaseId,
      pairToken,
      signKeyPair.privateKey,
      relayStart,
      signal,
    );
    throwIfAborted(signal);

    return new MeshPeerSocket(
      ws,
      peer,
      localKey,
      established.linkId,
      wasm,
      {
        leaseMs,
        relayConnectMs: established.relayConnectMs,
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
      peer?.free();
    } catch {
      // Ignore teardown errors.
    }
    try {
      localKey?.free();
    } catch {
      // Ignore teardown errors.
    }
    throw error;
  } finally {
    globalThis.clearTimeout(deadlineTimer);
    options.signal?.removeEventListener("abort", onExternalAbort);
  }
}

/** Drive relay challenge admission, pair linking, and the initial WireGuard Noise handshake. */
function driveRelayAndWireGuardHandshake(
  ws: WebSocket,
  peer: BrowserPeer,
  signedLease: Uint8Array,
  leaseId: Uint8Array,
  pairToken: Uint8Array,
  signPrivateKey: CryptoKey,
  relayStart: number,
  signal?: AbortSignal,
): Promise<{ linkId: number; relayConnectMs: number; handshakeMs: number; remainder: Uint8Array<ArrayBuffer> }> {
  return new Promise((resolve, reject) => {
    let phase: "challenge" | "admitted" | "linking" | "wg" = "challenge";
    let buf: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    let linkId = 0;
    let relayConnectMs = 0;
    let wgStart = 0;
    let settled = false;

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
    };

    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      ws.onmessage = null;
      ws.onclose = null;
      ws.onerror = null;
      reject(error);
    };

    const succeed = (remainder: Uint8Array<ArrayBuffer>): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({
        linkId,
        relayConnectMs,
        handshakeMs: performance.now() - wgStart,
        remainder,
      });
    };

    if (signal?.aborted) {
      onAbort();
      return;
    }
    signal?.addEventListener("abort", onAbort, { once: true });

    ws.onerror = () => fail(new Error("Browser relay WebSocket error"));
    ws.onclose = (event) => fail(new Error(`Browser relay closed (${event.code})`));

    ws.onmessage = (event: MessageEvent<unknown>) => {
      if (settled) return;
      const bytes = toUint8Array(event.data);
      if (!bytes) return;
      buf = buf.length === 0 ? bytes : concat(buf, bytes);
      void advance();
    };

    const advance = async (): Promise<void> => {
      try {
        while (!settled) {
          if (phase === "challenge") {
            if (buf.length < 33) return;
            if (buf[0] !== HANDSHAKE_CHALLENGE) {
              fail(new Error("Unexpected relay challenge tag"));
              return;
            }
            const challenge = buf.slice(1, 33);
            buf = buf.slice(33);
            phase = "admitted";
            const toSign = concat(CHALLENGE_DOMAIN, challenge, leaseId);
            const signature = new Uint8Array(
              await crypto.subtle.sign({ name: "Ed25519" }, signPrivateKey, toSign),
            );
            if (settled) return;
            const response = new Uint8Array(3 + signedLease.length + 64);
            response[0] = HANDSHAKE_RESPONSE;
            response[1] = (signedLease.length >> 8) & 0xff;
            response[2] = signedLease.length & 0xff;
            response.set(signedLease, 3);
            response.set(signature, 3 + signedLease.length);
            ws.send(response);
            continue;
          }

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
            const parsed = parseRelayFrames(buf);
            if (parsed.frames.length === 0) return;
            const frame = parsed.frames[0]!;
            const rest = parsed.frames.slice(1);
            buf = rest.length === 0
              ? parsed.remainder
              : concat(...rest.map((f) => encodeRelayFrame(f.kind, f.body)), parsed.remainder);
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
              phase = "wg";
              wgStart = performance.now();
              const initDatagram = peer.initiate();
              const payload = new Uint8Array(4 + initDatagram.length);
              new DataView(payload.buffer).setUint32(0, linkId, false);
              payload.set(initDatagram, 4);
              ws.send(encodeRelayFrame(FRAME_DATAGRAM, payload));
            }
            continue;
          }

          if (phase === "wg") {
            const parsed = parseRelayFrames(buf);
            if (parsed.frames.length === 0) return;
            const frame = parsed.frames[0]!;
            const rest = parsed.frames.slice(1);
            buf = rest.length === 0
              ? parsed.remainder
              : concat(...rest.map((f) => encodeRelayFrame(f.kind, f.body)), parsed.remainder);
            if (frame.kind !== FRAME_DATAGRAM || frame.body.length <= 4) continue;
            const frameLinkId = new DataView(frame.body.buffer, frame.body.byteOffset, 4).getUint32(0, false);
            if (frameLinkId !== linkId) {
              fail(new Error("Relay datagram link ID mismatch during handshake"));
              return;
            }
            const encoded = peer.receive_datagram(frame.body.subarray(4));
            let offset = 0;
            let sentReply = false;
            while (offset < encoded.length) {
              const tag = encoded[offset]!;
              offset += 1;
              if (tag === WASM_TAG_NETWORK) {
                const dlen = (encoded[offset]! << 8) | encoded[offset + 1]!;
                offset += 2;
                const dg = encoded.subarray(offset, offset + dlen);
                offset += dlen;
                const payload = new Uint8Array(4 + dg.length);
                new DataView(payload.buffer).setUint32(0, linkId, false);
                payload.set(dg, 4);
                ws.send(encodeRelayFrame(FRAME_DATAGRAM, payload));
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
