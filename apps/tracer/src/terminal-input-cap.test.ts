/**
 * A large paste must not overflow the device's queues for a browser terminal (#913).
 *
 * The device keeps at most 512 datagrams per browser link (`LINK_QUEUE`) and 64 frames per terminal (`TERMINAL_QUEUE`,
 * both in `crates/infraternal-agent/src/browser_peers.rs`); a burst past either drops the link or ends the stream. These
 * tests drive the terminal's real input path (`handleInput`, `Ack` handling and the reattach resend) against a model of
 * those two queues, which drain only when the test lets the device write to the PTY and acknowledge.
 */
import { expect, test } from "bun:test";
import { KeyAckRtt } from "./key-ack-rtt";
import {
  ByteQueue,
  INPUT_IN_FLIGHT_BYTES,
  INPUT_IN_FLIGHT_FRAMES,
  INPUT_QUEUE_INITIAL,
  INPUT_QUEUE_LIMIT,
  PASTE_TOO_LARGE_STATUS,
  TerminalClient,
} from "./terminal";
import { terminalClientProbe } from "../test/helpers/terminal-client-probe";
import type { WireFrame } from "../../../packages/protocol/src/codec";

/** The device's per-link datagram queue (`LINK_QUEUE`). */
const LINK_QUEUE = 512;
/** The device's per-terminal frame queue (`TERMINAL_QUEUE`). */
const TERMINAL_QUEUE = 64;
/** Payload bytes per tunnel datagram (`MAX_SEGMENT_PAYLOAD` in `crates/infraternal-browser-peer/src/lib.rs`). */
const SEGMENT_PAYLOAD = 1024;
/** Mux and Input header bytes in front of an Input's payload: generous, so the model errs toward overflowing. */
const INPUT_HEADER = 32;

/** The private parts of {@link TerminalClient} these tests drive. */
interface InputProbe {
  handleInput(data: string): void;
  handleTerminalFrame(frame: WireFrame, message: Uint8Array, at: number): void;
  resendUnacknowledgedInput(): void;
  resendRetainedInput(): void;
  attachmentConfirmed: boolean;
  retainedInput: Uint8Array | undefined;
  inputNeedsResend: boolean;
  sentInSeq: bigint;
  nextInSeq: bigint;
  keyAck: Pick<KeyAckRtt, "sent" | "acked" | "reset">;
  inputPaused: boolean;
  inputQueue: ByteQueue;
  config: { status: { textContent: string; hidden: boolean; }; hooks: { onInput?: (data: string, at: number, sequence: bigint) => boolean } };
  inputSendScratch: Uint8Array;
}

/**
 * The device side of one browser terminal: the frames the browser sent and the device has not written yet. It counts
 * each queued Input as the datagrams it takes, and records an overflow of either queue instead of throwing, so a test
 * can report what the device would have done.
 */
class DeviceModel {
  /** Input frames received and not yet written to the PTY, oldest first. */
  readonly queued: { inSeq: bigint; bytes: Uint8Array }[] = [];
  /** Every byte written to the PTY, in order. */
  readonly written: number[] = [];
  /** Set when a burst would have overflowed a device queue. */
  overflow: string | undefined;
  /** The largest number of datagrams queued at once. */
  peakDatagrams = 0;
  /** The largest number of Input frames queued at once. */
  peakFrames = 0;
  /** How many Input frames the browser sent in all. */
  framesSent = 0;
  /** The trace ranges the terminal reported with its frames, for the latency probe. */
  readonly traced: { start: bigint; length: number }[] = [];

  /** The terminal's `sendFrame`: one Input reaches the device's queues. */
  receive(frame: WireFrame): void {
    if (frame.type !== "Input") return;
    this.framesSent += 1;
    this.queued.push({ inSeq: frame.inSeq, bytes: frame.bytes.slice() });
    const datagrams = this.queued.reduce((sum, entry) => sum + Math.ceil((entry.bytes.byteLength + INPUT_HEADER) / SEGMENT_PAYLOAD), 0);
    this.peakDatagrams = Math.max(this.peakDatagrams, datagrams);
    this.peakFrames = Math.max(this.peakFrames, this.queued.length);
    if (datagrams > LINK_QUEUE) this.overflow ??= `link queue: ${datagrams} datagrams`;
    if (this.queued.length > TERMINAL_QUEUE) this.overflow ??= `terminal queue: ${this.queued.length} frames`;
  }

  /** Writes up to `frames` queued Inputs to the PTY and returns the Ack the device then sends. */
  write(frames = Number.POSITIVE_INFINITY): bigint {
    for (let index = 0; index < frames && this.queued.length > 0; index += 1) {
      const entry = this.queued.shift()!;
      const end = entry.inSeq + BigInt(entry.bytes.byteLength);
      const fresh = Number(end - BigInt(this.written.length));
      if (fresh > 0) this.written.push(...entry.bytes.subarray(entry.bytes.byteLength - fresh));
    }
    return BigInt(this.written.length);
  }
}

/**
 * A terminal with a confirmed attachment and nothing else: no renderer, no connection. Fields the constructor sets
 * and the input path reads are given here, because `Object.create` skips the constructor.
 */
function terminalOn(device: DeviceModel): InputProbe {
  return terminalClientProbe<InputProbe>({
    closed: false, pendingExit: false, sessionGone: false, attached: true, attachmentConfirmed: true,
    inputModifiers: { ctrl: "off", alt: "off" }, inputPaused: false, heldKeys: 0,
    inputQueue: new ByteQueue(INPUT_QUEUE_LIMIT, INPUT_QUEUE_INITIAL),
    inputScratch: new Uint8Array(16 * 1024), inputSendScratch: new Uint8Array(16 * 1024),
    nextInSeq: 0n, ackedInSeq: 0n, sentInSeq: 0n, sendInSeq: 0n, inputFramesInFlight: [], tracedInput: [],
    keyAck: new KeyAckRtt(), streamId: 1, retainedInput: undefined,
    terminal: { options: { disableStdin: false } },
    config: { hooks: {}, status: { textContent: "", hidden: true } },
    conn: { retryForInput() {} },
    sampleRoundTrip() {},
    sendFrame: (_stream: number, frame: WireFrame, traceStart?: bigint, traceLength = 0) => {
      device.receive(frame);
      if (traceStart !== undefined) device.traced.push({ start: traceStart, length: traceLength });
    },
  });
}

/** Hands the device's Ack for everything it has written to the terminal. */
function ack(terminal: InputProbe, device: DeviceModel, frames?: number): void {
  terminal.handleTerminalFrame({ type: "Ack", inSeqAcked: device.write(frames) }, new Uint8Array(0), 0);
}

/** `length` bytes of printable text whose content shows any reordering. */
function pasteText(length: number): string {
  let text = "";
  for (let index = 0; text.length < length; index += 1) text += `${index.toString(36)}\n`;
  return text.slice(0, length);
}

test("a 2 MiB paste reaches the device intact and in order without overflowing its queues", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  const paste = pasteText(2 * 1024 * 1024);
  terminal.handleInput(paste);
  expect(device.overflow).toBeUndefined();
  // The device writes a few frames at a time, as a shell reading the paste would.
  for (let rounds = 0; device.queued.length > 0; rounds += 1) {
    expect(rounds).toBeLessThan(10_000);
    ack(terminal, device, 3);
    expect(device.overflow).toBeUndefined();
  }
  expect(device.written.length).toBe(paste.length);
  expect(new TextDecoder().decode(Uint8Array.from(device.written))).toBe(paste);
  expect(device.peakFrames).toBeLessThanOrEqual(INPUT_IN_FLIGHT_FRAMES);
  expect(device.peakDatagrams).toBeLessThan(LINK_QUEUE / 2);
  expect(terminal.inputPaused).toBe(false);
});

test("a key typed with nothing in flight leaves at once; one typed behind a paste follows the paste's bytes", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  terminal.handleInput("a");
  // Sent in the same task, before any Ack: the cap adds no delay to ordinary typing.
  expect(device.framesSent).toBe(1);
  ack(terminal, device);
  terminal.handleInput(pasteText(1024 * 1024));
  terminal.handleInput("z");
  let unacknowledged = Number(device.queued.reduce((sum, entry) => sum + entry.bytes.byteLength, 0));
  expect(unacknowledged).toBeLessThanOrEqual(INPUT_IN_FLIGHT_BYTES);
  while (device.queued.length > 0) {
    ack(terminal, device, 1);
    unacknowledged = Number(device.queued.reduce((sum, entry) => sum + entry.bytes.byteLength, 0));
    expect(unacknowledged).toBeLessThanOrEqual(INPUT_IN_FLIGHT_BYTES);
  }
  expect(device.written.length).toBe(1 + 1024 * 1024 + 1);
  expect(device.written.at(0)).toBe("a".charCodeAt(0));
  expect(device.written.at(-1)).toBe("z".charCodeAt(0));
});

test("single keys with no Ack stop at the frame cap, and the held ones leave together on the next Ack", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  for (let key = 0; key < INPUT_IN_FLIGHT_FRAMES + 20; key += 1) terminal.handleInput("k");
  expect(device.framesSent).toBe(INPUT_IN_FLIGHT_FRAMES);
  expect(device.overflow).toBeUndefined();
  ack(terminal, device, 1);
  // One frame left the device, so one frame may go: it carries all twenty held keys.
  expect(device.framesSent).toBe(INPUT_IN_FLIGHT_FRAMES + 1);
  expect(device.queued.at(-1)!.bytes.byteLength).toBe(20);
  while (device.queued.length > 0) ack(terminal, device);
  expect(device.written.length).toBe(INPUT_IN_FLIGHT_FRAMES + 20);
});

test("a reattach resends the unacknowledged queue under the same cap", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  terminal.attachmentConfirmed = false;
  // Typed while the stream was down: held until replay confirms the attachment.
  terminal.handleInput(pasteText(1024 * 1024));
  expect(device.framesSent).toBe(0);
  terminal.attachmentConfirmed = true;
  terminal.resendUnacknowledgedInput();
  expect(device.overflow).toBeUndefined();
  expect(device.queued.reduce((sum, entry) => sum + entry.bytes.byteLength, 0)).toBeLessThanOrEqual(INPUT_IN_FLIGHT_BYTES);
  while (device.queued.length > 0) ack(terminal, device, 2);
  expect(device.overflow).toBeUndefined();
  expect(device.written.length).toBe(1024 * 1024);
});

test("a paste larger than the input bound is refused without turning typing off", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  terminal.handleInput(pasteText(INPUT_QUEUE_LIMIT + 1));
  expect(device.framesSent).toBe(0);
  expect(terminal.inputPaused).toBe(false);
  expect(terminal.config.status.textContent).toBe(PASTE_TOO_LARGE_STATUS);
  terminal.handleInput("x");
  expect(device.framesSent).toBe(1);
  expect(terminal.config.status.textContent).toBe("");
});

test("the input ring grows for a paste, keeps byte order across its wrap, and shrinks back once drained", () => {
  const queue = new ByteQueue(INPUT_QUEUE_LIMIT, INPUT_QUEUE_INITIAL);
  expect(queue.allocated).toBe(INPUT_QUEUE_INITIAL);
  // Leave queued bytes that wrap past the end of the first buffer, so the growth has to copy both parts in order.
  expect(queue.push(new Uint8Array(60 * 1024).fill(7))).toBe(true);
  queue.consume(50 * 1024);
  expect(queue.push(new Uint8Array(30 * 1024).fill(9))).toBe(true);
  expect(queue.allocated).toBe(INPUT_QUEUE_INITIAL);
  const paste = Uint8Array.from({ length: 2 * 1024 * 1024 }, (_, index) => index % 251);
  expect(queue.push(paste)).toBe(true);
  expect(queue.allocated).toBe(4 * 1024 * 1024);
  const out = new Uint8Array(queue.length);
  for (let offset = 0; offset < out.length;) offset += queue.copyOut(offset, out.subarray(offset));
  expect(out.subarray(0, 10 * 1024).every((byte) => byte === 7)).toBe(true);
  expect(out.subarray(10 * 1024, 40 * 1024).every((byte) => byte === 9)).toBe(true);
  expect(out.subarray(40 * 1024)).toEqual(paste);
  queue.consume(queue.length);
  expect(queue.allocated).toBe(INPUT_QUEUE_INITIAL);
  expect(queue.push(new Uint8Array(INPUT_QUEUE_LIMIT + 1))).toBe(false);
});

test("a paste times only its first frame for the key round trip, so prediction keeps deciding on keys", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  const timed: bigint[] = [];
  terminal.keyAck = { sent: (sequence) => { timed.push(sequence); }, acked: () => undefined, reset: () => {} };
  terminal.handleInput("a");
  ack(terminal, device);
  terminal.handleInput(pasteText(2 * 1024 * 1024));
  while (device.queued.length > 0) ack(terminal, device, 2);
  terminal.handleInput("b");
  // The key before, the paste's first frame (sent with nothing in flight) and the key after; none of the frames that
  // waited behind others, whose samples would measure the device's queue instead of the path.
  expect(timed).toEqual([0n, 1n, BigInt(1 + 2 * 1024 * 1024)]);
});

test("only bytes actually sent count as possibly delivered", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  terminal.handleInput(pasteText(1024 * 1024));
  const sent = device.queued.reduce((sum, entry) => sum + entry.bytes.byteLength, 0);
  // A restart decides between resending and asking for consent on this: unsent bytes cannot have reached the shell.
  expect(terminal.sentInSeq).toBe(BigInt(sent));
  expect(terminal.sentInSeq < terminal.nextInSeq).toBe(true);
});

test("an Ack that ends inside a frame keeps that frame counted until its last byte is written", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  for (let key = 0; key < INPUT_IN_FLIGHT_FRAMES; key += 1) terminal.handleInput("ab");
  terminal.handleInput("x");
  expect(device.framesSent).toBe(INPUT_IN_FLIGHT_FRAMES);
  terminal.handleTerminalFrame({ type: "Ack", inSeqAcked: 1n }, new Uint8Array(0), 0);
  expect(device.framesSent).toBe(INPUT_IN_FLIGHT_FRAMES);
  terminal.handleTerminalFrame({ type: "Ack", inSeqAcked: 2n }, new Uint8Array(0), 0);
  expect(device.framesSent).toBe(INPUT_IN_FLIGHT_FRAMES + 1);
  expect(new TextDecoder().decode(device.queued.at(-1)!.bytes)).toBe("x");
});

test("an Ack before the attachment is confirmed sends nothing, and the resend starts from it without duplicates", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  const paste = pasteText(1024 * 1024);
  terminal.handleInput(paste);
  const before = device.framesSent;
  // The stream drops; the reattach's authoritative Ack covers two frames the device wrote before the drop.
  terminal.attachmentConfirmed = false;
  ack(terminal, device, 2);
  expect(device.framesSent).toBe(before);
  // Frames sent on the old attachment are gone with it.
  device.queued.length = 0;
  terminal.attachmentConfirmed = true;
  terminal.resendUnacknowledgedInput();
  expect(device.queued.reduce((sum, entry) => sum + entry.bytes.byteLength, 0)).toBeLessThanOrEqual(INPUT_IN_FLIGHT_BYTES);
  while (device.queued.length > 0) ack(terminal, device, 2);
  expect(device.overflow).toBeUndefined();
  expect(new TextDecoder().decode(Uint8Array.from(device.written))).toBe(paste);
});

test("saved input resent by consent follows the frames already in flight, under the same cap", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  terminal.handleInput(pasteText(512 * 1024));
  const inFlight = () => device.queued.reduce((sum, entry) => sum + entry.bytes.byteLength, 0);
  expect(inFlight()).toBeGreaterThan(INPUT_IN_FLIGHT_BYTES - 16 * 1024);
  terminal.retainedInput = new TextEncoder().encode(pasteText(1024 * 1024));
  terminal.inputNeedsResend = true;
  terminal.resendRetainedInput();
  expect(inFlight()).toBeLessThanOrEqual(INPUT_IN_FLIGHT_BYTES);
  expect(device.overflow).toBeUndefined();
  while (device.queued.length > 0) ack(terminal, device, 2);
  expect(device.written.length).toBe(512 * 1024 + 1024 * 1024);
});

test("keys typed faster than the round trip are each timed; a key behind a paste is not", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  const timed: bigint[] = [];
  terminal.keyAck = { sent: (sequence) => { timed.push(sequence); }, acked: () => undefined, reset: () => {} };
  // Ten keys, each sent before the previous one's Ack: the case predictive echo exists for.
  for (let key = 0; key < 10; key += 1) terminal.handleInput("k");
  expect(timed).toEqual([0n, 1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n]);
  while (device.queued.length > 0) ack(terminal, device);
  timed.length = 0;
  terminal.handleInput(pasteText(512 * 1024));
  terminal.handleInput("z");
  while (device.queued.length > 0) ack(terminal, device, 1);
  // Only the paste's first frame: the key behind it waited for the paste.
  expect(timed).toEqual([10n]);
});

test("the probe's trace range covers only its own key, not the paste bytes in the same frame", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  // Not a whole number of frames, so the key leaves joined with the paste's last bytes.
  const paste = pasteText(256 * 1024 - 100);
  terminal.handleInput(paste);
  terminal.config.hooks.onInput = (data) => data === "Q";
  terminal.handleInput("Q");
  while (device.queued.length > 0) ack(terminal, device, 1);
  expect(device.traced).toEqual([{ start: BigInt(paste.length), length: 1 }]);
});

test("the send buffer holds no typed bytes once a frame is sent", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device);
  terminal.handleInput("hunter2");
  expect(device.framesSent).toBe(1);
  expect(terminal.inputSendScratch.every((byte) => byte === 0)).toBe(true);
});

test("an Ack for input the server replayed itself, past the capped resend, keeps the stream going", () => {
  const device = new DeviceModel();
  const terminal = terminalOn(device) as InputProbe & { sendInSeq: bigint; protocolFailure(message: string): void };
  const failures: string[] = [];
  terminal.protocolFailure = (message) => { failures.push(message); };
  const kib = 1024;
  const acknowledge = (bytes: number) => terminal.handleTerminalFrame({ type: "Ack", inSeqAcked: BigInt(bytes) }, new Uint8Array(0), 0);
  // Move the ring's head so the later paste wraps inside it, and acknowledge partway through frames: the resend after
  // the link change then splits its frames differently and stops short of what the old attachment had sent.
  terminal.handleInput(pasteText(200 * kib));
  acknowledge(128 * kib);
  acknowledge(199 * kib);
  terminal.handleInput(pasteText(48 * kib));
  acknowledge(247 * kib);
  terminal.handleInput(pasteText(127 * kib));
  const sentBeforeTheChange = terminal.sentInSeq;
  terminal.handleInput(pasteText(100 * kib));
  // The host link is replaced; the replay fence confirms the new attachment, and the browser resends under the cap.
  terminal.resendUnacknowledgedInput();
  expect(terminal.sendInSeq < sentBeforeTheChange).toBe(true);
  // The server replayed its retained copy of those bytes to the new host, which acknowledges them all.
  acknowledge(Number(sentBeforeTheChange));
  expect(failures).toEqual([]);
  expect(terminal.sendInSeq >= sentBeforeTheChange).toBe(true);
});
