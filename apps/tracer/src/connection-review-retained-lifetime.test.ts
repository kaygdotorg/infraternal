/** Independent #244 retained-typing lifetime and consent controls; all input is synthetic. */
import { KeyAckRtt } from "./key-ack-rtt";
import { expect, test } from "bun:test";
import { Osc52Scanner } from "./osc52";
import { TerminalClient } from "./terminal";
import { terminalClientProbe } from "../test/helpers/terminal-client-probe";
import { ActionRefused, type StreamHandler } from "./connection";
import type { ToastMessage } from "../../../packages/ui/src/toast";
import type { WireFrame } from "../../../packages/protocol/src/codec";

/** The private terminal state and methods these checks drive, reached through the prototype. */
interface Probe {
  inputNeedsResend: boolean;
  retainedInput?: Uint8Array;
  attachmentConfirmed: boolean;
  closed: boolean;
  nextInSeq: bigint;
  ackedInSeq: bigint;
  sessionId: Uint8Array | undefined;
  /** A fresh writer for the same session (#569): input at zero, unacknowledged typing kept for consent. */
  restartWriter(retain: boolean): void;
  showInputResendNotice(): void;
  resendRetainedInput(): void;
  discardRetainedInput(): void;
  resendUnacknowledgedInput(): void;
  handleInput(text: string): void;
  streamHandler(): StreamHandler;
  /** Finish replay once the terminal has applied output through the replay fence. */
  releaseReplayResponsesAfterApply(): void;
}

/** Keep transport and renderer out of these state-transition checks; execute production consent methods. */
function fixture() {
  const bytes: number[] = [];
  const sent: WireFrame[] = [];
  let notice: ToastMessage | undefined;
  let dismissals = 0;
  const queue = {
    get length() { return bytes.length; },
    get free() { return 1024 * 1024 - bytes.length; },
    clear() { bytes.fill(0); bytes.length = 0; },
    consume(length: number) { bytes.splice(0, length); },
    push(value: Uint8Array) { bytes.push(...value); return true; },
    copyOut(offset: number, target: Uint8Array) {
      const value = Uint8Array.from(bytes).subarray(offset, offset + target.length);
      target.set(value); return value.length;
    },
  };
  const client = terminalClientProbe<Probe>({
    synchronizedOutput: { reset() {}, dispose() {} },
    // The constructor builds this private field, and Object.create skips it; a real scanner keeps the OSC 52 path honest (#440).
    clipboardWrites: new Osc52Scanner(),
    parsedOutputVersion: 0,
    closed: false, attachmentConfirmed: false, inputNeedsResend: false, retainedInput: undefined,
    inputQueue: queue, inputScratch: new Uint8Array(16 * 1024),
      // The input pump's state (#913): `Object.create` skips the constructor that sets it.
      inputSendScratch: new Uint8Array(16 * 1024), sentInSeq: 0n, sendInSeq: 0n, inputFramesInFlight: [], tracedInput: [],
    inputModifiers: { ctrl: "off", alt: "off" }, cursorEpoch: 0,
    nextInSeq: 0n, ackedInSeq: 0n, sessionId: new Uint8Array(16),
    outputQueue: { clear() {} }, terminal: { reset() {}, focus() {} },
    config: { hooks: {} }, sampleRoundTrip() {}, conn: {
      retryForInput() {}, closeStream() {}, openStream() { return 3; },
    }, keyAck: new KeyAckRtt(),
    cancelStreamRetry() {}, setStatus() {}, tryAttach() {},
    inputResendNotice: {
      show(value: ToastMessage) { notice = value; },
      dismiss() { dismissals += 1; },
    },
    sendFrame(_stream: number, frame: WireFrame) {
      sent.push(frame.type === "Input" ? { ...frame, bytes: frame.bytes.slice() } : frame);
    },
  });
  return { client, queue, sent, notice: () => notice!, dismissals: () => dismissals };
}

/** A terminal whose fresh writer holds `text` typed before the drop, attached again and showing the "Send again" notice. */
function waiting(text = "synthetic-old\n") {
  const f = fixture();
  f.client.handleInput(text);
  f.client.restartWriter(true);
  f.client.attachmentConfirmed = true;
  f.client.showInputResendNotice();
  return f;
}

test("review: saved typing can be declined without closing the live shell", () => {
  const f = waiting();
  const held = f.client.retainedInput!;
  expect(f.client.retainedInput?.byteLength).toBe(14);
  expect(f.queue.length).toBe(0);
  expect(f.sent).toHaveLength(0);
  // Declining must release only the retained bytes, then allow fresh typing at offset zero.
  expect(f.notice().secondaryAction?.label).toBe("Discard");
  f.notice().secondaryAction?.onSelect();
  expect(held.every((byte) => byte === 0)).toBe(true);
  expect(f.client.retainedInput).toBeUndefined();
  expect(f.client.inputNeedsResend).toBe(false);
  f.client.handleInput("fresh\n");
  expect(f.sent).toHaveLength(1);
  expect(f.sent[0]?.type === "Input" ? f.sent[0].inSeq : undefined).toBe(0n);
});

/** Uses the terminal's ordinary retarget path for a retry or a different shell. */
function retarget(client: Probe, session: string | null = "00000000-0000-0000-0000-000000000000"): void {
  const original = Object.getOwnPropertyDescriptor(globalThis, "matchMedia");
  try {
    Object.defineProperty(globalThis, "matchMedia", { configurable: true, value: () => ({ matches: false }) });
    const terminal = client as unknown as TerminalClient;
    if (session === null) terminal.openNewSession(); else terminal.retarget(session);
  } finally {
    if (original) Object.defineProperty(globalThis, "matchMedia", original);
    else Reflect.deleteProperty(globalThis, "matchMedia");
  }
}

test("Try again before the first Welcome leaves typing queued for the first open", () => {
  const f = fixture();
  f.client.sessionId = undefined;
  f.client.handleInput("first");
  retarget(f.client, null);
  expect(f.queue.length).toBe(5);
  expect(f.client.retainedInput).toBeUndefined();
  f.client.attachmentConfirmed = true;
  f.client.resendUnacknowledgedInput();
  expect(f.sent).toEqual([{ type: "Input", inSeq: 0n, bytes: new TextEncoder().encode("first") }]);
});

test("a permanently gone session clears both batches and retires the consent action", () => {
  const f = waiting();
  const held = f.client.retainedInput!;
  const staleAction = f.notice().action!;
  f.client.attachmentConfirmed = false;
  f.client.handleInput("unsent");
  (f.client as unknown as TerminalClient).markSessionGone(3);
  expect(held.every((byte) => byte === 0)).toBe(true);
  expect(f.client.retainedInput).toBeUndefined();
  expect(f.queue.length).toBe(0);
  expect((f.client as unknown as TerminalClient).hasPendingInputResend()).toBe(false);
  expect(f.dismissals()).toBe(1);
  staleAction.onSelect();
  expect(f.sent).toEqual([]);
});

test("New shell from a known ended session drops both old input batches", () => {
  const f = waiting();
  const held = f.client.retainedInput!;
  const staleAction = f.notice().action!;
  f.client.attachmentConfirmed = false;
  f.client.handleInput("unsent");
  Object.assign(f.client, { pendingExit: { status: 0, finalSeq: 0n } });
  retarget(f.client, null);
  expect(f.client.sessionId).toBeUndefined();
  expect(f.queue.length).toBe(0);
  expect(held.every((byte) => byte === 0)).toBe(true);
  staleAction.onSelect();
  expect(f.sent).toEqual([]);
});

test("mixed delivery holds the whole line and consent sends it in order", () => {
  const f = fixture();
  f.client.attachmentConfirmed = true;
  f.client.handleInput("echo ");
  f.client.attachmentConfirmed = false;
  f.client.handleInput("whole\n");
  retarget(f.client);
  f.client.attachmentConfirmed = true;
  f.sent.length = 0;
  f.client.resendUnacknowledgedInput();
  expect(f.sent).toEqual([]);
  f.client.showInputResendNotice();
  expect(f.notice().message).toBe("Send saved typing to this shell? Some keys may already have arrived.");
  f.notice().action!.onSelect();
  expect(f.sent).toEqual([{ type: "Input", inSeq: 0n, bytes: new TextEncoder().encode("echo whole\n") }]);
});

test("same-session Retry sends the whole unsent batch once the old prefix is acknowledged", () => {
  const f = fixture();
  f.client.attachmentConfirmed = true;
  f.client.handleInput("abc");
  f.client.ackedInSeq = 3n;
  f.queue.consume(3);
  f.client.attachmentConfirmed = false;
  f.client.handleInput("whole\n");
  retarget(f.client);
  f.sent.length = 0;
  f.client.attachmentConfirmed = true;
  f.client.resendUnacknowledgedInput();
  expect(f.sent).toEqual([{ type: "Input", inSeq: 0n, bytes: new TextEncoder().encode("whole\n") }]);
  expect(f.client.inputNeedsResend).toBe(false);
});

test("another same-session Retry keeps the earlier batch before the new buffered line", () => {
  const f = waiting("first\n");
  f.client.attachmentConfirmed = false;
  f.client.handleInput("second\n");
  retarget(f.client);
  expect(f.queue.length).toBe(0);
  expect(new TextDecoder().decode(f.client.retainedInput)).toBe("first\nsecond\n");
});

for (const resumed of [true, false]) {
  for (const prior of ["", "saved\n"]) {
    test(`welcome with ${resumed ? "the original" : "a replacement"} writer ${prior ? "with" : "without"} earlier saved typing`, () => {
      const f = prior ? waiting(prior) : fixture();
      Object.assign(f.client, { hasAttached: true });
      f.client.attachmentConfirmed = true;
      f.client.handleInput("abc");
      f.client.ackedInSeq = 1n;
      f.queue.consume(1);
      f.client.attachmentConfirmed = false;
      f.client.handleInput("de");
      f.client.streamHandler().onWelcome(resumed);
      f.sent.length = 0;
      f.client.attachmentConfirmed = true;
      f.client.resendUnacknowledgedInput();
      if (resumed) {
        expect(f.sent).toEqual([{ type: "Input", inSeq: 1n, bytes: new TextEncoder().encode("bcde") }]);
        expect(new TextDecoder().decode(f.client.retainedInput)).toBe(prior);
      } else {
        expect(f.sent).toEqual([]);
        expect(new TextDecoder().decode(f.client.retainedInput)).toBe(prior + "bcde");
      }
    });
  }
}

for (const refusal of [undefined, "resource_unavailable"]) {
  test(`automatic replacement holds input after ${refusal ?? "a pending open disconnects"}`, async () => {
    const f = fixture();
    let calls = 0;
    Object.assign(f.client, {
      sessionId: undefined,
      config: { hostId: "6f1d0a52-7c3e-4b8a-9d21-0a5e4c7b1f30", hooks: {}, status: { textContent: "" } },
      tryAttach() { Object.assign(f.client, { attached: true,receivedOutSeq: 0n, lastOutSeq: 0n, replayResponseFence: 0n }); },
      startPings() {},
      conn: { isOpen: true, retryForInput() {}, streamAttached() {}, call() {
        calls++;
        if (calls === 1 && refusal) return Promise.reject(new ActionRefused("refused", refusal));
        if (calls === 2) return Promise.resolve({ session_id: "11111111-1111-1111-1111-111111111111", account: "replacement-login" });
        return new Promise(() => {});
      } },
    });
    const stream = f.client.streamHandler();
    stream.onWelcome(false);
    f.client.handleInput("before");
    if (refusal) await Promise.resolve();
    stream.onDisconnected(false);
    expect(f.queue.length).toBe(6);
    expect(f.client.retainedInput).toBeUndefined();
    stream.onWelcome(false);
    expect(calls).toBe(2);
    expect(new TextDecoder().decode(f.client.retainedInput)).toBe("before");
    expect(f.queue.length).toBe(0);
    await Promise.resolve();
    expect((f.client as unknown as TerminalClient).sessionUuid).toBe("11111111-1111-1111-1111-111111111111");
    expect(f.sent).toEqual([]);
    f.client.releaseReplayResponsesAfterApply();
    expect(f.sent).toEqual([]);
    f.notice().action!.onSelect();
    expect(f.sent).toEqual([{ type: "Input", inSeq: 0n, bytes: new TextEncoder().encode("before") }]);
  });
}

test("review: new typing reaches the fresh shell while saved typing stays pending", () => {
  const f = waiting();
  const saved = f.client.retainedInput?.slice();
  f.client.handleInput("fresh\n");

  expect(f.client.inputNeedsResend).toBe(true);
  expect(f.client.retainedInput).toEqual(saved);
  expect(f.sent).toHaveLength(1);
  expect(f.sent[0]?.type === "Input" ? new TextDecoder().decode(f.sent[0].bytes) : "").toBe("fresh\n");
  expect(f.notice().action?.label).toBe("Send again");

  f.notice().secondaryAction?.onSelect();
  expect(f.client.retainedInput).toBeUndefined();
  expect(f.queue.length).toBe(6);
  expect(f.sent).toHaveLength(1);
  f.client.handleInput("more\n");
  expect(f.sent).toHaveLength(2);
  expect(f.sent[1]?.type === "Input" ? f.sent[1].inSeq : undefined).toBe(6n);
});

test("review: retained input and consent are local to their terminal window", () => {
  // Distinct markers expose a swapped buffer; identical markers would conceal cross-window delivery.
  const first = waiting("window-one\n");
  const second = waiting("window-two\n");
  first.client.resendRetainedInput();
  first.client.resendRetainedInput();
  expect(first.sent).toHaveLength(1);
  expect(first.sent[0]?.type === "Input" ? new TextDecoder().decode(first.sent[0].bytes) : "").toBe("window-one\n");
  expect(second.sent).toHaveLength(0);
  expect(second.client.inputNeedsResend).toBe(true);
  expect(new TextDecoder().decode(second.client.retainedInput)).toBe("window-two\n");
  expect(second.queue.length).toBe(0);
  second.client.resendRetainedInput();
  expect(second.sent[0]?.type === "Input" ? new TextDecoder().decode(second.sent[0].bytes) : "").toBe("window-two\n");
  expect(first.sent).toHaveLength(1);
});

test("review: selecting a different session removes saved typing and its action", () => {
  const f = waiting();
  const held = f.client.retainedInput!;
  const staleAction = f.notice().action!;
  f.client.attachmentConfirmed = false;
  retarget(f.client, "11111111-1111-1111-1111-111111111111");
  expect(held.every((byte) => byte === 0)).toBe(true);
  expect(f.client.retainedInput).toBeUndefined();
  expect(f.queue.length).toBe(0);
  expect(f.dismissals()).toBe(1);
  staleAction.onSelect();
  expect(f.sent).toHaveLength(0);
  f.client.attachmentConfirmed = true;
  f.client.handleInput("fresh\n");
  expect(f.sent).toHaveLength(1);
  expect(f.sent[0]?.type === "Input" ? f.sent[0].inSeq : undefined).toBe(0n);
});

test("review: another refused writer retains pending and unacknowledged fresh typing", () => {
  const f = waiting();
  f.client.handleInput("more\n");
  expect(f.sent).toHaveLength(1);
  expect(f.client.inputNeedsResend).toBe(true);

  f.client.attachmentConfirmed = false;
  f.client.restartWriter(true);
  expect(f.client.retainedInput?.byteLength).toBe(19);
  expect(f.queue.length).toBe(0);
  f.sent.length = 0;
  f.client.resendUnacknowledgedInput();
  expect(f.sent).toHaveLength(0);
  f.client.attachmentConfirmed = true;
  f.client.showInputResendNotice();
  f.notice().action!.onSelect();
  expect(f.sent).toHaveLength(1);
  expect(f.sent[0]?.type === "Input" ? new TextDecoder().decode(f.sent[0].bytes) : "").toBe("synthetic-old\nmore\n");
  expect(f.sent[0]?.type === "Input" ? f.sent[0].inSeq : undefined).toBe(0n);
});

test("review: window disposal clears held input and rejects a stale resend action", () => {
  const globals = globalThis as unknown as Record<string, unknown>;
  const original = { window: globals.window, document: globals.document };
  const f = waiting();
  const staleAction = f.notice().action!;
  const held = f.client.retainedInput!;
  let noticeDisposed = 0;
  let streamClosed = 0;
  Object.assign(f.client, {
    cancelStreamRetry() {}, pendingLinkRows: new Map(), forcedLinkRows: new Map(), glassListeners: new Set(),
    disposeTouch() {}, pauseTerminal() {}, offRoundTrip() {},
    resizeObserver: { disconnect() {} },
    config: { host: { removeEventListener() {} } },
    terminal: { dispose() {} },
    conn: { streamAttached() {}, closeStream() { streamClosed += 1; } },
    inputResendNotice: { dispose() { noticeDisposed += 1; } },
    // This screen uses the terminal's own keyboard watcher; disposal hands the screen back (#510).
    screen: { hasAttribute: () => false, style: { height: "516px", transform: "translateY(0px)" } },
  });
  try {
    globals.window = { removeEventListener() {} };
    globals.document = { removeEventListener() {} };
    (f.client as unknown as { dispose(): void }).dispose();
    expect(f.client.closed).toBe(true);
    expect(held.every((byte) => byte === 0)).toBe(true);
    expect(f.client.retainedInput).toBeUndefined();
    expect(f.queue.length).toBe(0);
    expect(noticeDisposed).toBe(1);
    expect(streamClosed).toBe(1);
    const screen = (f.client as unknown as { screen: { style: { height: string; transform: string } } }).screen;
    expect(screen.style.height).toBe("");
    expect(screen.style.transform).toBe("");
    staleAction.onSelect();
    expect(f.sent).toHaveLength(0);
  } finally {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete globals[key]; else globals[key] = value;
    }
  }
});
