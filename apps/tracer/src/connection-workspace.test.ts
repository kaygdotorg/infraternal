// SPDX-License-Identifier: AGPL-3.0-only

/** A maximum-size workspace save and restore share the attached terminal's browser socket. */
import { expect, test } from "bun:test";
import { MuxConnection, type StreamHandler } from "./connection";
import { encodeMuxedFrame, WebSocketFrameDecoder, type WireFrame } from "../../../packages/protocol/src/codec";

/** Test the normal browser send path and keep the socket open on an oversized call. */
test("maximum workspace frames travel beside terminal input and output", async () => {
  const globals = globalThis as unknown as Record<string, unknown>;
  const original = { window: globals.window, location: globals.location, WebSocket: globals.WebSocket };
  const frames: Array<{ stream: number; frame: WireFrame }> = [];
  let socket: Socket | undefined;
  /** In-memory browser transport with the same synchronous send and message delivery API. */
  class Socket {
    /** Browser open-state constant. */
    static OPEN = 1;
    /** Current connection state. */
    readyState = 1;
    /** Browser-selected representation for received bytes. */
    binaryType = "";
    /** Runs when the fixture opens the socket. */
    onopen?: () => void;
    /** Receives test frames through the production message handler. */
    onmessage?: (event: { data: ArrayBuffer }) => void;
    /** Allow the test to drive the most recent connection. */
    constructor() { socket = this; }
    /** Record a real encoded frame without performing network I/O. */
    send(bytes: Uint8Array) {
      new WebSocketFrameDecoder().feed(bytes, (stream, frame) => frames.push({ stream, frame }));
    }
    /** Mirror the browser's closed state. */
    close() { this.readyState = 3; }
    /** Deliver a server frame through the browser's normal decoder. */
    deliver(stream: number, frame: WireFrame) {
      const bytes = encodeMuxedFrame(stream, frame);
      this.onmessage?.({ data: bytes.slice().buffer as ArrayBuffer });
    }
  }

  let connection: MuxConnection | undefined;
  const received: WireFrame[] = [];
  const events: Record<string, unknown>[] = [];
  const handler: StreamHandler = {
    onSocketOpen() {}, onWelcome() {}, onFrame: (frame) => received.push(frame),
    onDisconnected() {}, hasSession: () => true, onStatus() {},
  };
  try {
    globals.window = { setTimeout: () => 1, clearTimeout() {}, addEventListener() {}, removeEventListener() {} };
    globals.location = { protocol: "https:", host: "workspace.example.test" };
    globals.WebSocket = Socket;
    connection = new MuxConnection();
    const stream = connection.openStream(handler);
    socket!.onopen?.();
    const incarnation = "A".repeat(43);
    socket!.deliver(0, { type: "Welcome", connectionId: new Uint8Array(16), resumeToken: new Uint8Array(32), resumeWindowSeconds: 120, sessionIncarnation: incarnation });
    connection.send(stream, { type: "AttachTerm", sessionId: new Uint8Array(16), lastOutSeq: 0n, lastInSeq: 0n });
    connection.subscribe({ topic: "workspace.state" }, (event) => events.push(event));
    const workspace = frames.filter(({ frame }) => frame.type === "Subscribe").at(-1)?.frame;
    if (workspace?.type !== "Subscribe") throw new Error("workspace subscription missing");

    // 48 KiB of document, 60 bytes of cryptographic overhead, base64url without padding.
    const envelope = { revision: 2, parent: { revision: 1, digest: Array.from({ length: 32 }, () => 255) }, sealed: "A".repeat(65_616) };
    const saved = connection.call("workspace.save", { session_incarnation: incarnation, envelope });
    const call = frames.at(-1)?.frame;
    if (call?.type !== "Call") throw new Error("workspace save missing");
    expect(JSON.parse(new TextDecoder().decode(call.inputJson))).toEqual({ session_incarnation: incarnation, envelope });
    const encode = new TextEncoder();
    socket!.deliver(0, { type: "Result", callId: call.callId, ok: true, json: encode.encode('{"status":"saved"}') });
    expect(await saved).toEqual({ status: "saved" });
    socket!.deliver(0, { type: "Event", subId: workspace.subId, eventJson: encode.encode(JSON.stringify({ envelope })) });
    expect(events).toEqual([{ envelope }]);

    await expect(connection.call("workspace.save", { envelope: { ...envelope, sealed: "A".repeat(72 * 1024) } })).rejects.toThrow("workspace data is too large");
    /** A refusal must occur before the JSON serializer can call this hook. */
    const oversized = { sealed: "A".repeat(65_617), toJSON() { throw new Error("serialized oversized workspace"); } };
    await expect(connection.call("workspace.save", { session_incarnation: incarnation, envelope: oversized })).rejects.toThrow("workspace data is too large");
    connection.send(stream, { type: "Input", inSeq: 0n, bytes: Uint8Array.of(65) });
    expect(frames.some((entry) => entry.stream === stream && entry.frame.type === "Input")).toBe(true);
    const output: WireFrame = { type: "Output", outSeq: 0n, bytes: Uint8Array.of(42) };
    socket!.deliver(stream, output);
    expect(received).toContainEqual(output);
    expect(frames.find((entry) => entry.stream === stream)?.frame.type).toBe("AttachTerm");
    expect(socket!.readyState).toBe(Socket.OPEN);
  } finally {
    connection?.dispose();
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete globals[key];
      else globals[key] = value;
    }
  }
});
