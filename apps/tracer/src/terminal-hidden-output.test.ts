/** Exercises server-path output and credit while the browser has no animation frames. */
import { expect, test } from "bun:test";
import { TerminalClient } from "./terminal";

test("hidden server output returns credit in bounded tasks and becomes idle", () => {
  const originalDocument = globalThis.document;
  const originalChannel = globalThis.MessageChannel;
  const posted: Array<() => void> = [];
  const writes: Uint8Array[] = [];
  const credits: number[] = [];
  const output = new Uint8Array(160 * 1024).map((_, index) => index % 251);
  let queued: Uint8Array = new Uint8Array();
  const outputQueue = {
    get length() { return queued.length; },
    push(bytes: Uint8Array) { queued = bytes; return true; },
    peek() { return queued; },
    consume(bytes: number) { queued = queued.subarray(bytes); },
  };
  const client = Object.assign(Object.create(TerminalClient.prototype), {
    attached: true,
    config: { hooks: { onPaintedOutput() { throw new Error("hidden output was reported as painted"); } } },
    creditAvailable: output.length,
    receivedOutSeq: 0n,
    lastOutSeq: 0n,
    cursorEpoch: 0,
    parsedOutputVersion: 0,
    outputQueue,
    synchronizedOutput: { feed() {}, holdsPaint: false, requiresAtomicPaint: false },
    wakeTerminal() {},
    traceRange() {},
    requestSymbolsIfNeeded() {},
    writeQueryResponses(bytes: Uint8Array) { writes.push(bytes); },
    predictionUnsafe() { return false; },
    predictionScreenUnsafe() { return false; },
    sendFrame(_stream: number, frame: { type: string; bytes: number }) {
      expect(frame.type).toBe("Credit");
      credits.push(frame.bytes);
    },
  }) as { acceptOutput(seq: bigint, bytes: Uint8Array, message: Uint8Array): void; lastOutSeq: bigint };
  try {
    globalThis.document = { visibilityState: "hidden" } as Document;
    globalThis.MessageChannel = class {
      port1 = { onmessage: () => {} };
      port2 = { postMessage: () => posted.push(() => this.port1.onmessage()) };
    } as unknown as typeof MessageChannel;
    client.acceptOutput(0n, output, output);
    expect(posted).toHaveLength(1);
    expect(writes).toHaveLength(0);
    for (let slice = 0; slice < 3; slice++) {
      expect(posted).toHaveLength(1);
      posted.shift()!();
    }
    expect(posted).toHaveLength(0);
    expect(credits).toEqual([65536, 65536, 32768]);
    expect(Buffer.concat(writes)).toEqual(Buffer.from(output));
    expect(client.lastOutSeq).toBe(BigInt(output.length));
    expect(outputQueue.length).toBe(0);
  } finally {
    globalThis.document = originalDocument;
    globalThis.MessageChannel = originalChannel;
  }
});
