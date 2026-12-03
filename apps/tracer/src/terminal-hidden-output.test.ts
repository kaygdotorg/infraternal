/** Exercises server-path output and credit while the browser has no animation frames. */
import { expect, test } from "bun:test";
import { TerminalClient } from "./terminal";
import type { WireFrame } from "../../../packages/protocol/src/codec";

for (const snapshot of [false, true]) test(`a hidden shell reports exit after its final ${snapshot ? "snapshot" : "160 KiB of output"}`, () => {
  const originalDocument = globalThis.document;
  const originalChannel = globalThis.MessageChannel;
  const posted: Array<() => void> = [];
  const writes: Uint8Array[] = [];
  const credits: number[] = [];
  const exits: number[] = [];
  let canvasClears = 0;
  const renderer = { clear() { canvasClears++; } };
  const output = new Uint8Array(160 * 1024).map((_, index) => index % 251);
  let queued: Uint8Array = new Uint8Array();
  const outputQueue = {
    get length() { return queued.length; },
    push(bytes: Uint8Array) { queued = bytes; return true; },
    peek() { return queued; },
    consume(bytes: number) { queued = queued.subarray(bytes); },
    discardAfter() { const size = queued.length; queued = new Uint8Array(); return size; },
  };
  const client = Object.assign(Object.create(TerminalClient.prototype), {
    attached: true,
    config: { hooks: {
      onPaintedOutput() { throw new Error("hidden output was reported as painted"); },
      onExited(status: number) { exits.push(status); },
    } },
    sessionId: new Uint8Array(16),
    terminal: { renderer, reset() { renderer.clear(); } },
    setStatus() {},
    cancelStreamRetry() {},
    creditAvailable: output.length,
    receivedOutSeq: 0n,
    lastOutSeq: 0n,
    cursorEpoch: 0,
    parsedOutputVersion: 0,
    outputQueue,
    synchronizedOutput: { feed() {}, reset() {}, holdsPaint: false, requiresAtomicPaint: false },
    wakeTerminal() {},
    traceRange() {},
    requestSymbolsIfNeeded() {},
    writeQueryResponses(bytes: Uint8Array) { writes.push(bytes); },
    writeSuppressingTerminalResponses(bytes: Uint8Array) { writes.push(bytes.slice()); },
    predictionUnsafe() { return false; },
    predictionScreenUnsafe() { return false; },
    sendFrame(_stream: number, frame: { type: string; bytes: number }) {
      expect(frame.type).toBe("Credit");
      credits.push(frame.bytes);
    },
  }) as { handleTerminalFrame(frame: WireFrame, message: Uint8Array, at: number): void; lastOutSeq: bigint };
  try {
    globalThis.document = { visibilityState: "hidden" } as Document;
    globalThis.MessageChannel = class {
      port1 = { onmessage: () => {} };
      port2 = { postMessage: () => posted.push(() => this.port1.onmessage()) };
    } as unknown as typeof MessageChannel;
    const bytes = snapshot ? output.subarray(0, 48 * 1024) : output;
    client.handleTerminalFrame(snapshot
      ? { type: "Snapshot", outSeq: BigInt(output.length), bytes }
      : { type: "Output", outSeq: 0n, bytes }, bytes, 0);
    const exit = new TextEncoder().encode(JSON.stringify({
      type: "terminal.exited", session_id: "00000000-0000-0000-0000-000000000000", status: 7, final_seq: output.length,
    }));
    client.handleTerminalFrame({ type: "Event", subId: 0, eventJson: exit }, exit, 0);
    expect(posted).toHaveLength(1);
    expect(writes).toHaveLength(0);
    for (let slice = 0; slice < 3; slice++) {
      expect(exits).toEqual([]);
      expect(posted).toHaveLength(1);
      posted.shift()!();
    }
    expect(posted).toHaveLength(0);
    expect(credits).toEqual(snapshot ? [48 * 1024] : [65536, 65536, 32768]);
    expect(canvasClears).toBe(0);
    renderer.clear();
    expect(canvasClears).toBe(1);
    expect(Buffer.concat(writes)).toEqual(Buffer.from(bytes));
    expect(exits).toEqual([7]);
    expect(client.lastOutSeq).toBe(BigInt(output.length));
    expect(outputQueue.length).toBe(0);
  } finally {
    globalThis.document = originalDocument;
    globalThis.MessageChannel = originalChannel;
  }
});
