// SPDX-License-Identifier: AGPL-3.0-only
/**
 * PREVIEW BUILDS ONLY: the private terminal path against the test double (#893, D422, D491).
 *
 * Every web terminal opens only through the private path: a trusted roster anchor, the passkey-signed roster verified
 * from it, the device's key taken from that roster, a lease, and a tunnel whose far end must hold that key
 * (`browser-peer.on-demand.ts`). The test double (`test/mock-server.ts` with `test/private-path-double.ts`) serves a real
 * signed roster and plays one device. This module connects the preview build to it. It changes only the two steps that
 * need the device's Rust side, and leaves every check in `openToHost` as it is.
 *
 * What runs as in the product:
 * - the anchor, read from IndexedDB by `trustedAnchor` after the sign-in hand-over;
 * - the roster check: `rosterKey` fetches `POST /auth/roster` and verifies it in the real WASM `RosterPin`, then saves
 *   it with `keepVerifiedRoster`;
 * - the rules in `openToHost`: no anchor refuses `unverified` before any request, a refused roster or an unlisted device
 *   stops the window, and the lease comes only after the check;
 * - the lease request and its refusal words (`refusalFrom`), and the rule that the lease must name the pinned device.
 *
 * What is faked, and why:
 * - **How the anchor arrives.** A browser of the double has no account key to unseal one, so this module adopts the pin
 *   code the double offers through `adoptAnchorCode`, the call a pin code from a trusted device uses. The double can
 *   withhold it or offer one for another roster, to test the refusals.
 * - **The tunnel.** {@link mockOpen} replaces `openMeshPeerSocket` below the checks. The relay connection carries the
 *   terminal wire in the clear, with no post-quantum exchange and no WireGuard. Those need the device side in Rust, and
 *   the double runs where Rust is not built.
 * - **The device's proof.** The fake device states its device ID and key as its first message, and the open compares
 *   the bytes with the pin. A mismatch is the same `NodeIdentityRefusedError` a failed proof raises. The vector holds no
 *   private key, so the fake device cannot sign.
 *
 * Production builds never contain this module. `build.ts` resolves its import to an empty module unless the build is a
 * preview (`INFRATERNAL_CLUSTERS_PREVIEW=1`), and `mock-path-gate.ts` fails the build check if {@link MOCK_PATH_MARKER}
 * shows up in the output. Even in a preview build it does nothing unless the server answers its probe as the test
 * double. A preview build served by a real server keeps the real path.
 */
import {
  MeshRefused,
  NodeIdentityRefusedError,
  refusalFrom,
  relaySocketUrl,
  type MeshPeerOptions,
  type MeshPeerSocket,
} from "../../../packages/browser-peer/src/index";
import { adoptAnchorCode } from "./roster-anchor.on-demand";
import type { MeshOpenDeps } from "./browser-peer.on-demand";

/**
 * A string only this module contains. `mock-path-gate.ts` fails when it appears in a production build. It is also sent
 * with every probe, so the bundler cannot drop it from a preview build.
 */
export const MOCK_PATH_MARKER = "infraternal-mock-private-path-v1";

/**
 * The double's probe answer: the device its own terminals run on, the pin code to adopt (`null` for none), and whether
 * it plays the server's own computer (`own_device`; absent means it does).
 */
interface Probe {
  device: string;
  anchor: string | null;
  ownDevice: boolean;
}

/** What the preview path gives a terminal connection: the device for the server's own terminals, and the open's deps. */
export interface PreviewPrivatePath {
  /**
   * The device the double's own terminals run on, used when a window has no device of its own; absent when the double
   * doesn't play the server's own computer.
   */
  ownDevice?: string;
  /** The real deps with the anchor's arrival and the tunnel replaced (see the module comment). */
  mesh: MeshOpenDeps;
}

/** The probe, asked once per page; `undefined` when the server is not the test double. */
let probing: Promise<Probe | undefined> | undefined;

/** Ask the server whether it is the test double with a private path. Any other answer means no. */
async function probe(): Promise<Probe | undefined> {
  try {
    const response = await fetch("/__mock/private-path", { cache: "no-store", headers: { "X-Infraternal-Mock-Path": MOCK_PATH_MARKER } });
    if (!response.ok || response.headers.get("X-Infraternal-Test-Double") !== "true") return undefined;
    const body = (await response.json()) as Partial<Omit<Probe, "ownDevice">> & { own_device?: unknown };
    if (typeof body.device !== "string" || (body.anchor !== null && typeof body.anchor !== "string")) return undefined;
    return { device: body.device, anchor: body.anchor, ownDevice: body.own_device !== false };
  } catch {
    return undefined;
  }
}

/** Bytes of standard base64 `text`. */
function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

/** Whether two byte arrays are equal. */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * A terminal socket over the fake device's relay connection: the WebSocket surface `MuxConnection` uses, plus the
 * `sleep` the hidden tab calls. The fake device's statement has already been read and checked.
 */
class MockTunnelSocket {
  /** WebSocket open state. */
  static readonly OPEN = 1;
  /** Always `arraybuffer`, as the real tunnel. */
  binaryType: BinaryType = "arraybuffer";
  /** OPEN until closed, then CLOSED (3). */
  readyState = 1;
  /** Each terminal wire message from the device. */
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null = null;
  /** Once, when the tunnel ends (not when it sleeps). */
  onclose: ((event: CloseEvent) => void) | null = null;
  /** Relay errors. */
  onerror: ((event: Event) => void) | null = null;
  private openHandler: ((event: Event) => void) | null = null;
  private done = false;

  /** Take over `ws` after the statement: its messages, errors and close go to this socket's handlers. */
  constructor(private readonly ws: WebSocket) {
    ws.onmessage = (event: MessageEvent<unknown>) => {
      if (!this.done && event.data instanceof ArrayBuffer) this.onmessage?.(new MessageEvent("message", { data: event.data }));
    };
    ws.onerror = (event) => { if (!this.done) this.onerror?.(event); };
    ws.onclose = (event) => this.finish(event.code, event.reason);
  }

  /** The open handler; set on an open tunnel, it runs once from a microtask, as on the real tunnel. */
  get onopen(): ((event: Event) => void) | null {
    return this.openHandler;
  }

  /** Set the open handler (see the getter). */
  set onopen(handler: ((event: Event) => void) | null) {
    this.openHandler = handler;
    if (handler) queueMicrotask(() => { if (!this.done) this.openHandler?.(new Event("open")); });
  }

  /** Bytes queued on the relay connection. */
  get bufferedAmount(): number {
    return this.ws.bufferedAmount;
  }

  /** Send one terminal wire message. */
  send(data: ArrayBufferLike | ArrayBufferView | string): void {
    if (!this.done) this.ws.send(data as ArrayBufferView<ArrayBuffer>);
  }

  /** No tunnel metrics: there is no WireGuard peer. */
  metrics(): undefined {
    return undefined;
  }

  /** The hidden tab: close the relay connection without telling the handlers, as the real tunnel does. */
  sleep(): void {
    if (this.done) return;
    this.done = true;
    this.ws.close(1000, "tab hidden");
  }

  /** Close the tunnel; `onclose` runs once. */
  close(code = 1000, reason = ""): void {
    if (this.done) return;
    try { this.ws.close(code === 1000 || (code >= 4000 && code <= 4999) ? code : 1000, reason.slice(0, 120)); } catch { /* already closing */ }
    this.finish(code, reason);
  }

  /** Mark closed and tell `onclose` once. */
  private finish(code: number, reason: string): void {
    if (this.done) return;
    this.done = true;
    this.readyState = 3;
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }
}

/** Wait for the relay connection to open and the fake device's statement to arrive, or fail. */
function readStatement(ws: WebSocket, signal: AbortSignal | undefined): Promise<{ host_id: string; identity: string }> {
  return new Promise((resolve, reject) => {
    const fail = (error: unknown): void => { ws.onmessage = ws.onclose = ws.onerror = null; try { ws.close(); } catch { /* closing */ } reject(error); };
    const onAbort = (): void => fail(signal?.reason ?? new DOMException("Aborted", "AbortError"));
    signal?.addEventListener("abort", onAbort, { once: true });
    ws.onerror = () => fail(new MeshRefused("unavailable"));
    ws.onclose = () => fail(new MeshRefused("unavailable"));
    ws.onmessage = (event: MessageEvent<unknown>) => {
      signal?.removeEventListener("abort", onAbort);
      try {
        resolve(JSON.parse(String(event.data)) as { host_id: string; identity: string });
      } catch (error) {
        fail(new MeshRefused("unavailable", error));
      }
    };
  });
}

/**
 * The open below the checks: lease the tunnel, require the lease to name the pinned device, connect the relay and
 * require the device to state the pinned key. Rejects as `openMeshPeerSocket` does: `MeshRefused` for a refused lease
 * or a failed relay, `NodeIdentityRefusedError` for another device or key, or the abort.
 */
async function mockOpen(options: MeshPeerOptions): Promise<MeshPeerSocket> {
  const { nodeHostId, nodeIdentity, signal } = options;
  if (!nodeHostId || !nodeIdentity) throw new Error("Browser mesh needs the pinned roster identity key (#580)");
  let response: Response;
  try {
    response = await fetch("/v1/mesh/browser-lease", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ target_host_id: options.targetHostId, ...(options.sessionId ? { session_id: options.sessionId } : {}) }),
      ...(signal ? { signal } : {}),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new MeshRefused("unavailable", error);
  }
  if (!response.ok) throw await refusalFrom(response);
  const lease = (await response.json()) as { target_host_id: string; relay_path: string; session_id?: string };
  // The same rule as the real open: the lease must name the device the roster check pinned.
  if (!sameBytes(fromBase64(lease.target_host_id), nodeHostId)) throw new NodeIdentityRefusedError();
  if (typeof lease.session_id === "string" && lease.session_id) options.onLeaseSession?.(lease.session_id);
  const ws = new WebSocket(relaySocketUrl(lease.relay_path, location.origin));
  ws.binaryType = "arraybuffer";
  const statement = await readStatement(ws, signal);
  // Stands in for the device's proof: the device must be the pinned one and hold the pinned key.
  if (!sameBytes(fromBase64(statement.host_id), nodeHostId) || !sameBytes(fromBase64(statement.identity), nodeIdentity)) {
    ws.onmessage = ws.onclose = ws.onerror = null;
    ws.close();
    throw new NodeIdentityRefusedError();
  }
  return new MockTunnelSocket(ws) as unknown as MeshPeerSocket;
}

/**
 * Whether the test double plays the server's own device in this page: `true` only when the server answers the probe as
 * the double. The Console uses it so that device's New terminal is not dimmed in a preview build (`live.ts`). It sends
 * the same probe as {@link previewPrivatePath}, so the gate's `/__mock/private-path` sign covers it too.
 */
export async function previewOwnDevice(): Promise<boolean> {
  return (await (probing ??= probe()))?.ownDevice === true;
}

/**
 * The preview path for this page, or `undefined` when the server is not the test double. `real` is the production deps
 * of `openToHost`; the result keeps its roster check and pin source, and replaces how the anchor arrives and the open.
 */
export async function previewPrivatePath(real: MeshOpenDeps): Promise<PreviewPrivatePath | undefined> {
  const found = await (probing ??= probe());
  if (!found) return undefined;
  return {
    ...(found.ownDevice ? { ownDevice: found.device } : {}),
    mesh: {
      ...real,
      trustedAnchor: async () => {
        // The pin code path: an anchor for the same roster raises the floor, one for another roster is ignored.
        if (found.anchor) await adoptAnchorCode(found.anchor).catch(() => false);
        return real.trustedAnchor();
      },
      open: mockOpen,
    },
  };
}
