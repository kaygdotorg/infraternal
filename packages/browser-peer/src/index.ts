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

/** Handshake timeout covering relay admission, link notice, and WireGuard Noise exchange. */
const CONNECT_TIMEOUT_MS = 10_000;

/** Response shape returned by `POST /v1/mesh/browser-lease`. */
export interface BrowserLeaseResponse {
  lease: string;
  lease_id: string;
  pair_token: string;
  server_wg_public_key: string;
  browser_ipv4: string;
  server_ipv4: string;
  relay_path: string;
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
  /** Optional `AbortSignal` to cancel lease fetch, relay WebSocket admission, and Noise handshake immediately. */
  signal?: AbortSignal;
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
 * Cleared on failure so a subsequent attempt can retry.
 */
export function loadBrowserPeerWasm(
  wasmUrlOverride?: string | URL,
  fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis),
): Promise<InitOutput> {
  if (!wasmModulePromise) {
    const attempt = (async () => {
      const response = await fetchImpl(String(wasmUrlOverride ?? wasmUrl));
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
  return wasmModulePromise;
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
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  binaryType: BinaryType = "arraybuffer";
  readyState: number = MeshPeerSocket.OPEN;
  private _onopen: ((event: Event) => void) | null = null;
  private openFired = false;
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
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
    this.relayWs.onmessage = (event: MessageEvent<ArrayBuffer>) => {
      if (this.closed || this.sleeping || !(event.data instanceof ArrayBuffer)) return;
      this.wsFramesRx += 1;
      this.ingestRelayBytes(new Uint8Array(event.data));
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
      this.close(1011, "wireguard timer failure");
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
      this.sendWgDatagram(batch.subarray(offset, offset + len));
      offset += len;
    }
    // Schedule a single rekey check only after outbound traffic; stays disarmed while idle.
    this.armOneShotTimer(REKEY_CHECK_MS);
  }

  /** Close the relay WebSocket and free WASM peer and key memory. */
  close(code = 1000, reason = ""): void {
    if (this.closed) return;
    this.readyState = MeshPeerSocket.CLOSING;
    try {
      this.relayWs.close(code, reason);
    } catch {
      // Ignore invalid close codes during teardown.
    }
    this.finishClose(code, reason);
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

  /** Parse relay stream frames from `chunk` and route WireGuard datagrams to GotaTun. */
  private ingestRelayBytes(chunk: Uint8Array<ArrayBuffer>): void {
    this.rxBuf = this.rxBuf.length === 0 ? chunk : concat(this.rxBuf, chunk);
    let offset = 0;
    while (offset + 3 <= this.rxBuf.length) {
      const kind = this.rxBuf[offset]!;
      const len = (this.rxBuf[offset + 1]! << 8) | this.rxBuf[offset + 2]!;
      if (offset + 3 + len > this.rxBuf.length) break;
      const body = this.rxBuf.subarray(offset + 3, offset + 3 + len);
      offset += 3 + len;
      if (kind === FRAME_CONTROL) {
        if (body.length >= 1 && body[0] === CONTROL_UNLINKED) {
          this.close(1000, "relay peer unlinked");
          return;
        }
      } else if (kind === FRAME_DATAGRAM && body.length > 4) {
        this.handleWgDatagram(body.subarray(4));
      }
    }
    this.rxBuf = offset === this.rxBuf.length ? new Uint8Array(0) : this.rxBuf.slice(offset);
  }

  /** Decrypt one incoming WireGuard datagram and dispatch outbound control packets or leg-A messages. */
  private handleWgDatagram(ciphertext: Uint8Array): void {
    let encoded: Uint8Array;
    try {
      encoded = this.peer.receive_datagram(ciphertext);
    } catch {
      this.close(1011, "wireguard decrypt failure");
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
  const { signal } = options;
  throwIfAborted(signal);
  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const wasm = await loadBrowserPeerWasm(options.wasmUrl, fetchFn);
  throwIfAborted(signal);
  const origin = options.serverOrigin ?? (typeof location !== "undefined" ? location.origin : "");
  const leasePath = options.leasePath ?? "/v1/mesh/browser-lease";
  const leaseUrl = origin ? new URL(leasePath, origin).toString() : leasePath;
  const credentials = options.credentials ?? (options.serverOrigin ? "include" : "same-origin");

  // Generate a non-extractable Ed25519 signing key for the relay challenge proof.
  const signKeyPair = (await crypto.subtle.generateKey(
    { name: "Ed25519" },
    false,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const signPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", signKeyPair.publicKey));
  throwIfAborted(signal);

  // Generate the WireGuard X25519 key inside WASM (private key never leaves WASM).
  const localKey = new LocalKey();
  const wgPubRaw = localKey.public_bytes();

  let peer: BrowserPeer | undefined;
  let ws: WebSocket | undefined;
  try {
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
      ...(signal ? { signal } : {}),
    });
    if (!leaseResp.ok) {
      throw new Error(`Browser mesh lease refused (${leaseResp.status})`);
    }
    const leaseData = (await leaseResp.json()) as BrowserLeaseResponse;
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
      ws?.close();
    } catch {
      // Ignore teardown errors.
    }
    try {
      peer?.free();
    } catch {
      // Ignore teardown errors.
    }
    try {
      localKey.free();
    } catch {
      // Ignore teardown errors.
    }
    throw error;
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
      globalThis.clearTimeout(timeoutId);
      signal?.removeEventListener("abort", onAbort);
    };

    const timeoutId = globalThis.setTimeout(() => {
      fail(new Error("Browser mesh handshake timed out"));
    }, CONNECT_TIMEOUT_MS);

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

    ws.onmessage = (event: MessageEvent<ArrayBuffer>) => {
      if (settled || !(event.data instanceof ArrayBuffer)) return;
      buf = buf.length === 0 ? new Uint8Array(event.data) : concat(buf, new Uint8Array(event.data));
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
            if (buf.length < 3) return;
            const kind = buf[0]!;
            const len = (buf[1]! << 8) | buf[2]!;
            if (buf.length < 3 + len) return;
            const body = buf.slice(3, 3 + len);
            buf = buf.slice(3 + len);
            if (kind === FRAME_CONTROL && body.length === 21 && body[0] === CONTROL_LINKED) {
              const view = new DataView(body.buffer, body.byteOffset + 17, 4);
              linkId = view.getUint32(0, false);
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
            if (buf.length < 3) return;
            const kind = buf[0]!;
            const len = (buf[1]! << 8) | buf[2]!;
            if (buf.length < 3 + len) return;
            const body = buf.slice(3, 3 + len);
            buf = buf.slice(3 + len);
            if (kind !== FRAME_DATAGRAM || body.length <= 4) continue;
            const encoded = peer.receive_datagram(body.subarray(4));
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
