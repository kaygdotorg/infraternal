// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for browser mesh peer cancellation, shared deadline, zero idle timers,
 * safe WebSocket close codes, and strict relay frame parser bounds (D422, #580).
 */
import { describe, expect, test } from "bun:test";
import {
  MAX_BUFFERED_AMOUNT_BYTES,
  MAX_MESSAGE_BYTES,
  MAX_RELAY_CONTROL_BYTES,
  MAX_RELAY_DATAGRAM_BYTES,
  fetchNodePin,
  FirstPins,
  MeshPeerSocket,
  openMeshPeerSocket,
  relaySocketUrl,
  OUTBOX_FLUSH_BYTES,
  parseRelayFrames,
  PROOF_DOMAIN_LABEL,
  proofCommitment,
  safeCloseCode,
  safeCloseReason,
  toUint8Array,
} from "./index";

/** A correctly sized node identity pin; these tests stop before the exchange uses it. */
const nodeIdentity = new Uint8Array(1984);

/** The host ID that goes with {@link nodeIdentity} in a roster entry. */
const nodeHostId = new Uint8Array(16);

/** Counter that makes each {@link freshOpen} import a distinct module instance. */
let freshCopies = 0;

/**
 * `openMeshPeerSocket` from a fresh copy of `./index`, whose WASM module has not been loaded yet.
 *
 * The module caches its loaded WASM for the life of the process, and bun runs every test file of
 * a row in one process. Once any earlier file (open-order.test.ts, for one) has loaded the real
 * module, the shared copy never fetches it again, so a test that needs a WASM request in flight
 * would have nothing to abort. Which file runs first depends on the host (#988). Tests about
 * aborting that request use this copy so they always start from an unloaded module.
 */
async function freshOpen(): Promise<typeof openMeshPeerSocket> {
  freshCopies += 1;
  const copy = (await import(`./index.ts?fresh=${freshCopies}`)) as typeof import("./index");
  return copy.openMeshPeerSocket;
}

describe("browser-peer hardening (#580)", () => {
  test("MAX_MESSAGE_BYTES matches the 4 MiB protocol limit", () => {
    expect(MAX_MESSAGE_BYTES).toBe(4 * 1024 * 1024);
  });

  test("safeCloseCode normalizes forbidden browser close codes", () => {
    expect(safeCloseCode(1000)).toBe(1000);
    expect(safeCloseCode(4002)).toBe(4002);
    expect(safeCloseCode(4999)).toBe(4999);
    expect(safeCloseCode(1006)).toBe(4006);
    expect(safeCloseCode(1011)).toBe(4011);
    expect(safeCloseCode(1005)).toBe(4000);
  });

  test("parseRelayFrames enforces control and datagram bounds and rejects unknown kinds", () => {
    // Valid 21-byte control frame passes.
    const validControl = new Uint8Array(3 + MAX_RELAY_CONTROL_BYTES);
    validControl[0] = 0x00;
    validControl[1] = 0x00;
    validControl[2] = MAX_RELAY_CONTROL_BYTES;
    const parsedControl = parseRelayFrames(validControl);
    expect(parsedControl.frames.length).toBe(1);
    expect(parsedControl.frames[0]?.kind).toBe(0x00);
    expect(parsedControl.remainder.length).toBe(0);

    // Oversized control frame (>21 bytes) throws.
    const overControl = new Uint8Array(3 + MAX_RELAY_CONTROL_BYTES + 1);
    overControl[0] = 0x00;
    overControl[1] = 0x00;
    overControl[2] = MAX_RELAY_CONTROL_BYTES + 1;
    expect(() => parseRelayFrames(overControl)).toThrow(/control frame length/i);

    // 4-byte datagram (empty ciphertext) throws to match native stream.rs.
    const emptyDg = new Uint8Array([0x01, 0x00, 0x04, 0, 0, 0, 1]);
    expect(() => parseRelayFrames(emptyDg)).toThrow(/datagram frame length/i);

    // Oversized datagram (>1504 bytes) throws.
    const overLen = MAX_RELAY_DATAGRAM_BYTES + 1;
    const overDg = new Uint8Array(3 + overLen);
    overDg[0] = 0x01;
    overDg[1] = (overLen >> 8) & 0xff;
    overDg[2] = overLen & 0xff;
    expect(() => parseRelayFrames(overDg)).toThrow(/datagram frame length/i);

    // Unknown frame kind throws.
    const unknownKind = new Uint8Array([0x02, 0x00, 0x04, 1, 2, 3, 4]);
    expect(() => parseRelayFrames(unknownKind)).toThrow(/unknown relay frame kind/i);
  });

  test("toUint8Array converts ArrayBuffer and ArrayBufferView payloads", () => {
    const src = new Uint8Array([10, 20, 30, 40]);
    expect(Array.from(toUint8Array(src.buffer) ?? [])).toEqual([10, 20, 30, 40]);
    expect(Array.from(toUint8Array(src.subarray(1, 3)) ?? [])).toEqual([20, 30]);
    expect(toUint8Array("text-not-binary")).toBeUndefined();
  });

  test("fetchNodePin asks for one host and refuses a refusal or a malformed key", async () => {
    const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
    const host = "0b6f3a4e-2a43-4f61-9a3b-0c1d2e3f4a5b";
    let asked = "";
    const answer = (status: number, body: unknown): typeof fetch =>
      ((url: string | URL | Request) => {
        asked = String(url);
        return Promise.resolve(new Response(JSON.stringify(body), { status }));
      }) as typeof fetch;
    const good = { host_id: b64(nodeHostId), identity: b64(nodeIdentity) };
    const pin = await fetchNodePin(host, { serverOrigin: "https://test.example", fetchImpl: answer(200, good) });
    expect(asked).toBe(`https://test.example/v1/mesh/browser-pin?host_id=${host}`);
    expect(pin.nodeHostId.length).toBe(16);
    expect(pin.nodeIdentity.length).toBe(1984);
    await expect(
      fetchNodePin(host, { serverOrigin: "https://test.example", fetchImpl: answer(403, { reason: "no_private_route" }) }),
    ).rejects.toMatchObject({ name: "MeshRefused", reason: "no_private_route" });
    await expect(
      fetchNodePin(host, {
        serverOrigin: "https://test.example",
        fetchImpl: answer(200, { ...good, identity: b64(new Uint8Array(32)) }),
      }),
    ).rejects.toThrow(/malformed/);
  });

  test("openMeshPeerSocket refuses before any request without the node's roster identity pin", async () => {
    let fetched = false;
    const countingFetch: typeof fetch = (() => {
      fetched = true;
      return Promise.reject(new Error("must not be called"));
    }) as typeof fetch;
    await expect(
      openMeshPeerSocket({ wasmUrl: "https://test.example/peer.wasm", fetchImpl: countingFetch }),
    ).rejects.toThrow(/pinned roster identity/i);
    expect(fetched).toBe(false);
  });

  test("openMeshPeerSocket refuses before any request without the pinned roster host ID", async () => {
    let fetched = false;
    const countingFetch: typeof fetch = (() => {
      fetched = true;
      return Promise.reject(new Error("must not be called"));
    }) as typeof fetch;
    for (const badHostId of [undefined, new Uint8Array(15)]) {
      await expect(
        openMeshPeerSocket({
          wasmUrl: "https://test.example/peer.wasm",
          fetchImpl: countingFetch,
          nodeIdentity,
          nodeHostId: badHostId,
        }),
      ).rejects.toThrow(/pinned roster host ID/i);
    }
    expect(fetched).toBe(false);
  });

  test("openMeshPeerSocket aborts a stalled WASM fetch under the shared timeoutMs deadline", async () => {
    const openMeshPeerSocket = await freshOpen();
    let observedAbort = false;
    const stalledFetch: typeof fetch = ((_input: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          observedAbort = true;
          reject(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
        });
      })) as typeof fetch;

    await expect(
      openMeshPeerSocket({
        wasmUrl: "https://test.example/peer.wasm",
        fetchImpl: stalledFetch,
        timeoutMs: 25,
        nodeIdentity,
        nodeHostId,
      }),
      // A timeout is a passing failure: the caller retries privately (#893).
    ).rejects.toMatchObject({ name: "MeshRefused", reason: "unavailable", cause: { message: expect.stringMatching(/timed out/i) } });
    expect(observedAbort).toBe(true);
  });

  test("openMeshPeerSocket aborts immediately when external AbortSignal fires during WASM fetch", async () => {
    const openMeshPeerSocket = await freshOpen();
    const controller = new AbortController();
    let observedAbort = false;
    const stalledFetch: typeof fetch = ((_input: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          observedAbort = true;
          reject(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
        });
        queueMicrotask(() => controller.abort(new DOMException("Tab hidden", "AbortError")));
      })) as typeof fetch;

    await expect(
      openMeshPeerSocket({
        wasmUrl: "https://test.example/peer.wasm",
        fetchImpl: stalledFetch,
        signal: controller.signal,
        timeoutMs: 5_000,
        nodeIdentity,
        nodeHostId,
      }),
    ).rejects.toThrow(/hidden|aborted/i);
    expect(observedAbort).toBe(true);
  });

  test("openMeshPeerSocket ends at once with a pin check's own error, aborting the requests in flight (#580 review P2.7)", async () => {
    const openMeshPeerSocket = await freshOpen();
    const stop = new Error("roster stop");
    let observedAbort = false;
    const stalledFetch: typeof fetch = ((_input: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          observedAbort = true;
          reject(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
        });
      })) as typeof fetch;
    let failPin!: (error: unknown) => void;
    const nodePin = new Promise<never>((_resolve, reject) => { failPin = reject; });
    const opening = openMeshPeerSocket({ wasmUrl: "https://test.example/peer.wasm", fetchImpl: stalledFetch, timeoutMs: 5_000, nodePin });
    queueMicrotask(() => failPin(stop));
    await expect(opening).rejects.toBe(stop);
    expect(observedAbort).toBe(true);
  });

  test("MeshPeerSocket arms zero idle timers and normalizes close(1006)/close(1011) on teardown", () => {
    const closedCodes: number[] = [];
    const strictWs = {
      readyState: 1,
      bufferedAmount: 0,
      onmessage: null,
      onclose: null,
      onerror: null,
      send() {},
      close(code?: number) {
        if (code !== undefined && code !== 1000 && (code < 4000 || code > 4999)) {
          throw new DOMException("Invalid close code", "InvalidAccessError");
        }
        closedCodes.push(code ?? 1000);
      },
    } as unknown as WebSocket;

    let peerFreed = false;
    let keyFreed = false;
    const fakePeer = { free() { peerFreed = true; } } as never;
    const fakeKey = { free() { keyFreed = true; } } as never;
    const fakeWasm = { memory: { buffer: new ArrayBuffer(1024) } } as never;

    const sock = new MeshPeerSocket(
      strictWs,
      fakePeer,
      fakeKey,
      42,
      fakeWasm,
      { leaseMs: 1, relayConnectMs: 2, handshakeMs: 3 },
      new Uint8Array(0),
    );
    expect(sock.metrics().timerTicks).toBe(0);

    // Calling close(1006) with a >123-byte reason must normalize code and truncate reason safely.
    const longReason = "x".repeat(200);
    expect(new TextEncoder().encode(safeCloseReason(longReason)).length).toBeLessThanOrEqual(123);
    sock.close(1006, longReason);
    expect(closedCodes).toEqual([4006]);
    expect(peerFreed).toBe(true);
    expect(keyFreed).toBe(true);
  });

  test("MeshPeerSocket closes cleanly with 4008 when relayWs.bufferedAmount hits backpressure cap", () => {
    const closedCodes: number[] = [];
    const strictWs = {
      readyState: 1,
      bufferedAmount: MAX_BUFFERED_AMOUNT_BYTES,
      onmessage: null,
      onclose: null,
      onerror: null,
      send() {},
      close(code?: number) {
        closedCodes.push(code ?? 1000);
      },
    } as unknown as WebSocket;

    const fakePeer = { free() {}, send_message() { return new Uint8Array(0); } } as never;
    const fakeKey = { free() {} } as never;
    const fakeWasm = { memory: { buffer: new ArrayBuffer(1024) } } as never;

    const sock = new MeshPeerSocket(
      strictWs,
      fakePeer,
      fakeKey,
      9,
      fakeWasm,
      { leaseMs: 1, relayConnectMs: 2, handshakeMs: 3 },
      new Uint8Array(0),
    );
    sock.send(new Uint8Array([1, 2, 3]));
    expect(closedCodes).toEqual([4008]);
  });

  test("MeshPeerSocket joins the messages of one task into one encrypted message, in order (#580)", async () => {
    const sent: number[][] = [];
    const encrypted: number[][] = [];
    const ws = {
      readyState: 1, bufferedAmount: 0, onmessage: null, onclose: null, onerror: null,
      send(data: Uint8Array) { sent.push([...data]); },
      close() {},
    } as unknown as WebSocket;
    // The fake tunnel returns one length-prefixed "datagram" holding the plaintext it was given.
    const fakePeer = {
      free() {},
      send_message(bytes: Uint8Array) {
        encrypted.push([...bytes]);
        return Uint8Array.from([0, bytes.length, ...bytes]);
      },
    } as never;
    const sock = new MeshPeerSocket(ws, fakePeer, { free() {} } as never, 7, { memory: { buffer: new ArrayBuffer(8) } } as never,
      { leaseMs: 1, relayConnectMs: 1, handshakeMs: 1 }, new Uint8Array(0));
    // The caller reuses its buffer straight after send(), as MuxConnection does.
    const scratch = new Uint8Array([1, 2]);
    sock.send(scratch);
    scratch.set([9, 9]);
    sock.send(new Uint8Array([3]));
    expect(encrypted).toEqual([]);
    await Promise.resolve();
    expect(encrypted).toEqual([[1, 2, 3]]);
    expect(sent.length).toBe(1);
    // A queue that reaches one segment leaves at once, without waiting for the microtask.
    sock.send(new Uint8Array(OUTBOX_FLUSH_BYTES));
    expect(encrypted.length).toBe(2);
    // close() sends what was queued before closing.
    sock.send(new Uint8Array([4]));
    sock.close();
    expect(encrypted[2]).toEqual([4]);
  });

  test("MeshPeerSocket never joins messages past one segment; a large message goes alone (#580)", async () => {
    const encrypted: number[][] = [];
    const ws = {
      readyState: 1, bufferedAmount: 0, onmessage: null, onclose: null, onerror: null,
      send() {},
      close() {},
    } as unknown as WebSocket;
    const fakePeer = {
      free() {},
      send_message(bytes: Uint8Array) {
        encrypted.push([...bytes]);
        return Uint8Array.from([bytes.length >> 8, bytes.length & 0xff, ...bytes]);
      },
    } as never;
    const sock = new MeshPeerSocket(ws, fakePeer, { free() {} } as never, 7, { memory: { buffer: new ArrayBuffer(8) } } as never,
      { leaseMs: 1, relayConnectMs: 1, handshakeMs: 1 }, new Uint8Array(0));
    // Two messages that each fit a segment but not together: the first leaves before the second joins.
    const half = Math.floor(OUTBOX_FLUSH_BYTES / 2) + 10;
    sock.send(new Uint8Array(half).fill(1));
    sock.send(new Uint8Array(half).fill(2));
    await Promise.resolve();
    expect(encrypted.map((m) => m.length)).toEqual([half, half]);
    expect(encrypted[0]!.every((b) => b === 1) && encrypted[1]!.every((b) => b === 2)).toBe(true);
    // A small message then a large one: the small one leaves first, the large one alone, in order.
    encrypted.length = 0;
    sock.send(new Uint8Array([7]));
    sock.send(new Uint8Array(3 * OUTBOX_FLUSH_BYTES).fill(8));
    expect(encrypted.map((m) => m.length)).toEqual([1, 3 * OUTBOX_FLUSH_BYTES]);
    await Promise.resolve();
    expect(encrypted.length).toBe(2);
    expect(encrypted.every((m) => m.length <= OUTBOX_FLUSH_BYTES || m.every((b) => b === 8))).toBe(true);
  });

  test("MeshPeerSocket closes cleanly when sending its queue fails, in the microtask or in close() (#580)", async () => {
    /** A socket whose tunnel (or relay) throws on send, recording frees and close codes. */
    const failing = (where: "tunnel" | "relay") => {
      const state = { peerFreed: false, keyFreed: false, closes: [] as number[] };
      const ws = {
        readyState: 1, bufferedAmount: 0, onmessage: null, onclose: null, onerror: null,
        send() { if (where === "relay") throw new Error("relay gone"); },
        close() {},
      } as unknown as WebSocket;
      const peer = {
        free() { state.peerFreed = true; },
        send_message(bytes: Uint8Array) {
          if (where === "tunnel") throw new Error("MessageTooLarge");
          return Uint8Array.from([0, bytes.length, ...bytes]);
        },
      } as never;
      const sock = new MeshPeerSocket(ws, peer, { free() { state.keyFreed = true; } } as never, 7,
        { memory: { buffer: new ArrayBuffer(8) } } as never, { leaseMs: 1, relayConnectMs: 1, handshakeMs: 1 }, new Uint8Array(0));
      sock.onclose = (event) => state.closes.push(event.code);
      return { sock, state };
    };
    for (const where of ["tunnel", "relay"] as const) {
      // In the microtask: nothing throws out of it, and the socket ends instead of staying stuck open.
      const queued = failing(where);
      queued.sock.send(new Uint8Array([1]));
      await Promise.resolve();
      expect(queued.state.closes).toEqual([4011]);
      expect(queued.sock.readyState).toBe(MeshPeerSocket.CLOSED);
      expect(queued.state.peerFreed && queued.state.keyFreed).toBe(true);
      // In close(): it does not throw, frees the WASM objects and reports one close.
      const closing = failing(where);
      closing.sock.send(new Uint8Array([2]));
      expect(() => closing.sock.close(1000, "done")).not.toThrow();
      expect(closing.state.closes).toEqual([4011]);
      expect(closing.state.peerFreed && closing.state.keyFreed).toBe(true);
      await Promise.resolve();
      expect(closing.state.closes).toEqual([4011]);
    }
  });

  test("MeshPeerSocket keeps one pending flush and drops its queue when the relay closes it (#580)", async () => {
    const encrypted: number[][] = [];
    const ws = {
      readyState: 1, bufferedAmount: 0, onmessage: null, onclose: null as ((event: CloseEvent) => void) | null, onerror: null,
      send() {},
      close() {},
    };
    const fakePeer = {
      free() {},
      send_message(bytes: Uint8Array) {
        encrypted.push([...bytes]);
        return Uint8Array.from([bytes.length >> 8, bytes.length & 0xff, ...bytes]);
      },
    } as never;
    const sock = new MeshPeerSocket(ws as unknown as WebSocket, fakePeer, { free() {} } as never, 7,
      { memory: { buffer: new ArrayBuffer(8) } } as never, { leaseMs: 1, relayConnectMs: 1, handshakeMs: 1 }, new Uint8Array(0));
    const realQueue = globalThis.queueMicrotask;
    let scheduled = 0;
    globalThis.queueMicrotask = (callback) => { scheduled += 1; realQueue(callback); };
    try {
      // A segment-sized send flushes early while the first microtask is still pending; the next
      // small send rides that same microtask instead of scheduling another.
      sock.send(new Uint8Array([1]));
      sock.send(new Uint8Array(OUTBOX_FLUSH_BYTES));
      sock.send(new Uint8Array([2]));
      await Promise.resolve();
      expect(scheduled).toBe(1);
      expect(encrypted.map((m) => m.length)).toEqual([1, OUTBOX_FLUSH_BYTES, 1]);
    } finally {
      globalThis.queueMicrotask = realQueue;
    }
    // The relay ends the socket with a message still queued: the queue is let go at once.
    sock.send(new Uint8Array([3]));
    ws.onclose?.(new CloseEvent("close", { code: 1006 }));
    expect((sock as unknown as { outbox: Uint8Array[] }).outbox.length).toBe(0);
    await Promise.resolve();
    expect(encrypted.length).toBe(3);
  });

  test("MeshPeerSocket stays open when the tunnel answers a datagram with nothing; a refused one still closes with 4011 (#974)", () => {
    // A late handshake answer after a rekey is the case this pins: since #974 the WASM tunnel
    // drops it and returns no events, where it used to throw and end the link. The socket must
    // treat an empty answer as "nothing to do", and keep closing on a real refusal.
    const closedCodes: number[] = [];
    const ws = {
      readyState: 1, bufferedAmount: 0, onmessage: null, onclose: null, onerror: null,
      send() {},
      close(code?: number) { closedCodes.push(code ?? 1000); },
    } as unknown as WebSocket;
    const linkId = 7;
    /** One relay datagram frame for this link: `[0x01][u16 len][u32 link id][wire bytes]`. */
    const datagramFrame = (wire: number[]): Uint8Array => {
      const len = 4 + wire.length;
      return Uint8Array.from([0x01, len >> 8, len & 0xff, 0, 0, 0, linkId, ...wire]);
    };
    // A WireGuard handshake response is message type 2, 92 bytes long.
    const lateAnswer = [2, ...new Array<number>(91).fill(0)];
    const answers: Array<Uint8Array | Error> = [
      new Uint8Array(0),
      Uint8Array.from([1, 0, 0, 0, 2, 0xaa, 0xbb]),
      new Error("Tunnel(\"InvalidMac\")"),
    ];
    const fakePeer = {
      free() {},
      receive_datagram() {
        const answer = answers.shift()!;
        if (answer instanceof Error) throw answer;
        return answer;
      },
    } as never;
    const sock = new MeshPeerSocket(ws, fakePeer, { free() {} } as never, linkId, { memory: { buffer: new ArrayBuffer(8) } } as never,
      { leaseMs: 1, relayConnectMs: 1, handshakeMs: 1 }, new Uint8Array(0));
    const received: number[][] = [];
    sock.onmessage = (event) => received.push([...new Uint8Array(event.data)]);
    const deliver = (frame: Uint8Array) => (ws.onmessage as unknown as (event: { data: ArrayBuffer }) => void)({ data: frame.slice().buffer });

    deliver(datagramFrame(lateAnswer));
    expect(closedCodes).toEqual([]);
    expect(sock.readyState).toBe(MeshPeerSocket.OPEN);
    // The tunnel still carries messages after the dropped answer.
    deliver(datagramFrame([4, 0, 0, 0]));
    expect(received).toEqual([[0xaa, 0xbb]]);
    deliver(datagramFrame([4, 0, 0, 0]));
    expect(closedCodes).toEqual([4011]);
  });
});

/** One fixed vector from contracts/vectors/browser-relay/proof-commitment-v2.json. */
interface ProofVector {
  name: string;
  secret_hex: string;
  commitment_hex: string;
}

/** Decode lowercase hex into bytes. */
const fromHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));

/** Encode bytes as lowercase hex. */
const toHex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

describe("relay proof commitment (#580, D434)", () => {
  test("matches the vectors the relay also tests", async () => {
    const doc = (await Bun.file(new URL("../../../contracts/vectors/browser-relay/proof-commitment-v2.json", import.meta.url)).json()) as {
      domain: string;
      vectors: ProofVector[];
    };
    expect(doc.domain).toBe(PROOF_DOMAIN_LABEL);
    expect(doc.vectors.length).toBeGreaterThan(0);
    for (const vector of doc.vectors) {
      expect(toHex(await proofCommitment(fromHex(vector.secret_hex))), vector.name).toBe(vector.commitment_hex);
    }
  });

  test("refuses a secret that is not 32 bytes", async () => {
    await expect(proofCommitment(new Uint8Array(31))).rejects.toThrow("32 bytes");
  });
});

/** One refusal from contracts/vectors/browser-relay/framing-v1.json. */
interface FramingRefusal {
  name: string;
  stream_hex: string;
  frame_level: boolean;
}

describe("relay framing vectors (#899 U8-1)", () => {
  /** Load the framing vectors the relay and the Rust browser peer core also test. */
  const load = async () =>
    (await Bun.file(new URL("../../../contracts/vectors/browser-relay/framing-v1.json", import.meta.url)).json()) as {
      link_request_hex: string;
      linked_frame_hex: string;
      unlinked_frame_hex: string;
      datagram_frame_hex: string;
      relay_stream_hex: string;
      max_control_bytes: number;
      max_datagram_bytes: number;
      refusals: FramingRefusal[];
    };

  test("the tab's parser reads the relay's frames byte for byte", async () => {
    const doc = await load();
    expect(doc.max_control_bytes).toBe(MAX_RELAY_CONTROL_BYTES);
    expect(doc.max_datagram_bytes).toBe(MAX_RELAY_DATAGRAM_BYTES);
    // The stream starts with the admission byte, which the tab reads before any frame.
    const stream = fromHex(doc.relay_stream_hex);
    expect(stream[0]).toBe(0x03);
    const { frames, remainder } = parseRelayFrames(new Uint8Array(stream.subarray(1)));
    expect(remainder.length).toBe(0);
    const whole = [doc.linked_frame_hex, doc.datagram_frame_hex, doc.unlinked_frame_hex];
    expect(frames.map((frame) => toHex(Uint8Array.of(frame.kind, frame.body.length >> 8, frame.body.length & 0xff, ...frame.body)))).toEqual(whole);
    // The Link request the tab sends is a control frame of the same layout.
    const [link] = parseRelayFrames(new Uint8Array(fromHex(doc.link_request_hex))).frames;
    expect(link?.kind).toBe(0x00);
    expect(link?.body[0]).toBe(0x01);
  });

  test("the tab's parser refuses every header-level refusal", async () => {
    const doc = await load();
    const headerLevel = doc.refusals.filter((refusal) => refusal.frame_level);
    expect(headerLevel.length).toBeGreaterThan(0);
    for (const refusal of headerLevel) {
      const frames = new Uint8Array(fromHex(refusal.stream_hex).subarray(1));
      expect(() => parseRelayFrames(frames), refusal.name).toThrow();
    }
  });
});

describe("relay address (#784 U7a)", () => {
  test("the relay is always on the server that issued the lease", () => {
    expect(relaySocketUrl("/v1/mesh/browser-relay", "https://ssh.example.org")).toBe("wss://ssh.example.org/v1/mesh/browser-relay");
    expect(relaySocketUrl("/v1/mesh/browser-relay", "http://localhost:8080")).toBe("ws://localhost:8080/v1/mesh/browser-relay");
    // A lease reply cannot move the socket to another host, port or scheme.
    for (const path of ["https://elsewhere.example/v1/mesh/browser-relay", "//elsewhere.example/relay", "https://ssh.example.org:8443/relay", "ftp://ssh.example.org/relay"]) {
      expect(() => relaySocketUrl(path, "https://ssh.example.org")).toThrow();
    }
  });
});

describe("first pin per host (D449, #784 U7a)", () => {
  /** A pin whose key bytes are all `fill`, so two pins can be told apart. */
  const pinOf = (fill: number) => ({ nodeHostId, nodeIdentity: new Uint8Array(1984).fill(fill) });

  test("the first pin for a host is kept: later asks neither fetch nor see another key", async () => {
    const pins = new FirstPins();
    let fetches = 0;
    const first = await pins.get("h", async () => { fetches += 1; return pinOf(1); });
    const again = await pins.get("h", async () => { fetches += 1; return pinOf(2); });
    expect(fetches).toBe(1);
    expect(again).toBe(first);
    expect(again.nodeIdentity[0]).toBe(1);
  });

  test("asks that overlap share one fetch", async () => {
    const pins = new FirstPins();
    let fetches = 0;
    let finish: (pin: ReturnType<typeof pinOf>) => void = () => undefined;
    const fetch = () => { fetches += 1; return new Promise<ReturnType<typeof pinOf>>((resolve) => { finish = resolve; }); };
    const both = Promise.all([pins.get("h", fetch), pins.get("h", fetch)]);
    finish(pinOf(3));
    const [a, b] = await both;
    expect(fetches).toBe(1);
    expect(a).toBe(b);
  });

  test("a failed fetch is forgotten, so the next ask tries again", async () => {
    const pins = new FirstPins();
    await expect(pins.get("h", async () => { throw new Error("refused"); })).rejects.toThrow("refused");
    expect((await pins.get("h", async () => pinOf(4))).nodeIdentity[0]).toBe(4);
  });

  test("each host keeps its own pin", async () => {
    const pins = new FirstPins();
    await pins.get("a", async () => pinOf(5));
    expect((await pins.get("b", async () => pinOf(6))).nodeIdentity[0]).toBe(6);
  });
});
