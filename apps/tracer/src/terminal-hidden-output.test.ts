/** Exercises server-path output and credit while the browser has no animation frames. */
import { expect, test } from "bun:test";
import { terminalClientProbe } from "../test/helpers/terminal-client-probe";
import type { WireFrame } from "../../../packages/protocol/src/codec";

/**
 * Installs page globals for one test and returns the function that puts the process back as it was.
 * It saves and restores property descriptors rather than values: bun has no `document` or `matchMedia`,
 * and writing the saved `undefined` back would leave an own property that later files read as present
 * (#904: settings-icons then skipped its `matchMedia` stand-in, canvas/dom.ts failed to load, and every
 * later importer got that cached failure).
 */
function stubGlobals(values: Record<string, unknown>): () => void {
  const saved = Object.keys(values).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)] as const);
  for (const [name, value] of Object.entries(values)) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  return () => {
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else Reflect.deleteProperty(globalThis, name);
    }
  };
}

for (const snapshot of [false, true]) test(`a hidden shell reports exit after its final ${snapshot ? "snapshot" : "160 KiB of output"}`, () => {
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
  const client = terminalClientProbe<{ handleTerminalFrame(frame: WireFrame, message: Uint8Array, at: number): void; lastOutSeq: bigint }>({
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
  });
  const restore = stubGlobals({
    document: { visibilityState: "hidden" },
    MessageChannel: class {
      port1 = { onmessage: () => {} };
      port2 = { postMessage: () => posted.push(() => this.port1.onmessage()) };
    },
  });
  try {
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
    restore();
  }
});

/** The private snapshot members the stale-snapshot tests drive and read. */
interface SnapshotProbe {
  acceptSnapshot(outSeq: bigint, bytes: Uint8Array): void;
  retarget(sessionId: string): void;
  attached: boolean;
  creditAvailable: number;
  hiddenSnapshot: unknown;
  snapshotWriteInFlight: boolean;
  lastOutSeq: bigint;
}

for (const hidden of [true, false]) test(`a stale ${hidden ? "hidden task" : "paint callback"} leaves the replacement snapshot in flight`, () => {
  const page = { visibilityState: hidden ? "hidden" : "visible" };
  const tasks: Array<() => void> = [];
  const callbacks: Array<() => void> = [];
  const id = new Uint8Array(16);
  const returned: number[] = [];
  const client = terminalClientProbe<SnapshotProbe>({
    attached: true, sessionId: id, config: {}, streamId: 1, cursorEpoch: 0,
    receivedOutSeq: 0n, lastOutSeq: 0n, parsedOutputVersion: 0, creditAvailable: 100_000,
    conn: { closeStream() {}, openStream() { return 3; } },
    terminal: { reset() {} },
    cancelStreamRetry() {}, restartWriter() {}, setStatus() {}, resumeInputIfRoom() {},
    wakeTerminal() {}, traceRange() {}, requestSymbolsIfNeeded() {}, repaintAll() {},
    sendFrame(_stream: number, frame: WireFrame) {
      if (frame.type === "Credit") returned.push(frame.bytes);
    },
    outputQueue: { length: 0, discardAfter() { return 0; }, clear() {} },
    clipboardWrites: { reset() {} },
    synchronizedOutput: { reset() {}, holdsPaint: false },
    writeSuppressingTerminalResponses(_bytes: Uint8Array, onPaint?: () => void) {
      if (onPaint) callbacks.push(onPaint);
    },
  });
  const restore = stubGlobals({
    document: page,
    matchMedia: () => ({ matches: true }),
    MessageChannel: class {
      port1 = { onmessage: () => {} };
      port2 = { postMessage: () => tasks.push(() => this.port1.onmessage()) };
    },
  });
  try {
    client.acceptSnapshot(50_000n, new Uint8Array(48 * 1024));
    if (hidden) {
      tasks.shift()!();
      expect(client.hiddenSnapshot).toBeDefined();
      expect(tasks).toHaveLength(1);
    }
    const stale = (hidden ? tasks : callbacks).shift()!;
    page.visibilityState = "visible";
    client.retarget("00000000-0000-4000-8000-000000000001");
    client.attached = true;
    client.creditAvailable = 100_000;
    client.acceptSnapshot(5000n, new Uint8Array(100));
    expect(callbacks).toHaveLength(1);
    expect(client.snapshotWriteInFlight).toBe(true);
    stale();
    expect(client.hiddenSnapshot).toBeUndefined();
    expect(client.snapshotWriteInFlight).toBe(true);
    expect(client.lastOutSeq).toBe(0n);
    expect(returned).toEqual([]);

    callbacks.shift()!();
    expect(client.snapshotWriteInFlight).toBe(false);
    expect(client.lastOutSeq).toBe(5000n);
    expect(returned).toEqual([100]);
  } finally {
    restore();
  }
});
