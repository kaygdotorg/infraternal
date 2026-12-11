// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The order and the answers of a private open (#893 S7, plan r5 §2, r6 §2 and §4, r7 §2): the pin settles before the
 * lease is asked for, a refused lease is a typed reason, a lease naming another device is an identity refusal, the
 * session reaches the caller before the relay opens, and a post-quantum reply that does not parse is a passing
 * failure (`unavailable`), never a reason to leave the private path. The server and relay are stand-ins; the real
 * WebAssembly peer runs.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  MeshRefused,
  NodeIdentityRefusedError,
  openMeshPeerSocket,
  readRefusalReason,
  refusalFrom,
  type MeshPeerOptions,
} from "./index";

/** The pinned host, as 16 bytes and as base64. */
const HOST_BYTES = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
/** Another host a swapping lease could name. */
const OTHER_BYTES = Uint8Array.from({ length: 16 }, (_, i) => 200 - i);
/** A correctly sized identity key; the exchange never reaches its proof in these tests. */
const IDENTITY = new Uint8Array(1984).fill(3);
/** The pair token in the stand-in lease. */
const PAIR = new Uint8Array(16).fill(9);

/** Base64 of `bytes`, as the lease answer carries them. */
const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));

/** A lease answer for `host`, naming `session`. */
function lease(host: Uint8Array, session = "5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11"): Record<string, unknown> {
  return {
    lease: b64(new Uint8Array(40).fill(1)),
    pair_token: b64(PAIR),
    target_host_id: b64(host),
    server_wg_public_key: b64(new Uint8Array(32).fill(5)),
    browser_ipv4: "100.64.0.2",
    server_ipv4: "100.64.0.1",
    relay_path: "/v1/mesh/browser-relay",
    expires_at: 0,
    session_id: session,
  };
}

/** What the stand-in server and relay saw, in order. */
let events: string[];
/** What the relay does after the link: send this datagram body (after the 4-byte link id), or nothing. */
let relayReply: Uint8Array | undefined;

/** The globals the tests replace. */
const globals = globalThis as unknown as Record<string, unknown>;
/** The real `WebSocket`, put back after each test. */
let originalWebSocket: unknown;

/** A relay socket: admits the lease, links the pair, records the post-quantum hello and answers it with `relayReply`. */
class RelaySocket {
  static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
  readyState = 0;
  binaryType = "";
  onopen: (() => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((event: { data: ArrayBuffer }) => void) | null = null;
  /** Record the address and open on the next task, like a browser. */
  constructor(url: string) {
    events.push(`ws:${new URL(url).pathname}`);
    setTimeout(() => { this.readyState = 1; this.onopen?.(); }, 0);
  }
  /** Play the relay's side of each message the browser sends. */
  send(data: Uint8Array): void {
    const bytes = new Uint8Array(data);
    if (bytes[0] === 0x02) { events.push("relay:lease"); this.reply(Uint8Array.of(0x03)); return; }
    if (bytes[0] === 0x00 && bytes[3] === 0x01) {
      events.push("relay:link");
      const linked = new Uint8Array(21);
      linked[0] = 0x81; linked.set(PAIR, 1); new DataView(linked.buffer).setUint32(17, 7);
      this.reply(Uint8Array.of(0x00, 0, 21, ...linked));
      return;
    }
    if (bytes[0] === 0x01) {
      if (!events.includes("relay:pq-hello")) events.push("relay:pq-hello");
      if (relayReply) {
        const body = Uint8Array.of(0, 0, 0, 7, ...relayReply);
        relayReply = undefined;
        this.reply(Uint8Array.of(0x01, body.length >> 8, body.length & 0xff, ...body));
      }
    }
  }
  /** Deliver bytes to the browser on the next task. */
  private reply(bytes: Uint8Array): void {
    setTimeout(() => this.onmessage?.({ data: bytes.slice().buffer as ArrayBuffer }), 0);
  }
  /** Close and report it. */
  close(code = 1000): void { if (this.readyState === 3) return; this.readyState = 3; this.onclose?.({ code }); }
}

beforeEach(() => {
  events = [];
  relayReply = undefined;
  originalWebSocket = globals.WebSocket;
  globals.WebSocket = RelaySocket;
});

afterEach(() => { globals.WebSocket = originalWebSocket; });

/** The real WebAssembly, served from the vendor folder. */
const wasmBytes = await Bun.file(new URL("../vendor/infraternal_browser_peer_bg.wasm", import.meta.url)).arrayBuffer();

/** A fetch that serves the WebAssembly and answers the lease with `answer`. */
function server(answer: () => Response): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith(".wasm")) return new Response(wasmBytes, { headers: { "content-type": "application/wasm" } });
    events.push(`fetch:${new URL(url).pathname}`);
    return answer();
  }) as typeof fetch;
}

/** Options for one open against the stand-ins. */
function options(answer: () => Response, over: Partial<MeshPeerOptions> = {}): MeshPeerOptions {
  return {
    serverOrigin: "https://server.example.test",
    wasmUrl: "https://server.example.test/peer.wasm",
    fetchImpl: server(answer),
    targetHostId: "01020304-0506-0708-090a-0b0c0d0e0f10",
    nodeHostId: HOST_BYTES,
    nodeIdentity: IDENTITY,
    timeoutMs: 5_000,
    ...over,
  };
}

describe("a private open asks the server only after the pin (#893, plan r6 §2)", () => {
  test("a roster refusal makes 0 lease calls", async () => {
    const stop = new Error("unlisted");
    const { nodeHostId: _host, nodeIdentity: _key, ...unpinned } = options(() => Response.json(lease(HOST_BYTES)));
    const error = await openMeshPeerSocket({ ...unpinned, nodePin: Promise.reject(stop) }).catch((e: unknown) => e);
    expect(error).toBe(stop);
    expect(events).toEqual([]);
  });

  test("a lease naming another device stops with identity refusal, before the session is kept or the relay opens", async () => {
    const sessions: string[] = [];
    const error = await openMeshPeerSocket(options(() => Response.json(lease(OTHER_BYTES)), { onLeaseSession: (id) => sessions.push(id) })).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(NodeIdentityRefusedError);
    expect(sessions).toEqual([]);
    expect(events).toEqual(["fetch:/v1/mesh/browser-lease"]);
  });

  test("the lease's session reaches the caller before the relay socket opens", async () => {
    relayReply = Uint8Array.of(0xf1); // ends the open early; this test looks at the order only
    const error = await openMeshPeerSocket(options(() => Response.json(lease(HOST_BYTES)), {
      onLeaseSession: (id) => events.push(`session:${id}`),
    })).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(MeshRefused);
    expect(events.slice(0, 3)).toEqual(["fetch:/v1/mesh/browser-lease", "session:5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11", "ws:/v1/mesh/browser-relay"]);
  });

  test("truncated PQ reply → private retry: a typed unavailable refusal, not an identity stop", async () => {
    relayReply = Uint8Array.of(0xf1, 0x00);
    const error = await openMeshPeerSocket(options(() => Response.json(lease(HOST_BYTES)))).catch((e: unknown) => e);
    // The hello really went out, so the failure is the reply's, not an earlier step's.
    expect(events).toContain("relay:pq-hello");
    expect(error).toBeInstanceOf(MeshRefused);
    expect((error as MeshRefused).reason).toBe("unavailable");
  });

  test("WireGuard traffic before the post-quantum exchange is a passing failure too", async () => {
    relayReply = Uint8Array.of(0x01, 0, 0, 0);
    const error = await openMeshPeerSocket(options(() => Response.json(lease(HOST_BYTES)))).catch((e: unknown) => e);
    expect((error as MeshRefused).reason).toBe("unavailable");
  });
});

describe("lease and pin refusals become one fixed reason (#893, plan r5 §2)", () => {
  test("a refused lease carries its reason; an unknown or missing one reads unavailable", async () => {
    for (const [status, body, reason] of [
      [503, { reason: "no_private_route" }, "no_private_route"],
      [410, { reason: "session_gone" }, "session_gone"],
      [410, null, "session_gone"],
      [403, { reason: "account_unconfirmed" }, "account_unconfirmed"],
      [403, { error: "permission" }, "permission"],
      [503, { reason: "links_full" }, "unavailable"],
      [503, { reason: "use the server instead" }, "unavailable"],
      [503, null, "unavailable"],
      [500, "<html>", "unavailable"],
    ] as const) {
      const answer = () => new Response(body === null ? "" : typeof body === "string" ? body : JSON.stringify(body), { status });
      const error = await openMeshPeerSocket(options(answer)).catch((e: unknown) => e);
      expect(error, `${status} ${JSON.stringify(body)}`).toBeInstanceOf(MeshRefused);
      expect((error as MeshRefused).reason, `${status} ${JSON.stringify(body)}`).toBe(reason);
      expect(events.filter((e) => e.startsWith("ws:"))).toEqual([]);
      events = [];
    }
  });

  test("the reason list is closed: server text never passes through", async () => {
    expect(readRefusalReason("host_memory_low")).toBe("host_memory_low");
    expect(readRefusalReason("unverified")).toBe("unverified");
    expect(readRefusalReason("Server says hi")).toBe("unavailable");
    expect(readRefusalReason(7)).toBe("unavailable");
    expect((await refusalFrom(new Response("x".repeat(5000), { status: 503 }))).reason).toBe("unavailable");
  });
});
