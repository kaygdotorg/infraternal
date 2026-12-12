// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal that has not heard from its device shows no cursor (#893): a window waiting for a private path ("not yet",
 * "still trying") must not show a blinking caret at its top-left, which reads as a live shell. The first screen bytes
 * turn the cursor on; a new session in the same window turns it off again. A session that has ended, or whose shell
 * exited, shows no cursor either (#907): typing goes nowhere, so a caret under the ended notice would promise a shell
 * that is gone. The client is built from its prototype with
 * stand-ins for the renderer, the cursor layer and the screen, as the other terminal unit tests do.
 */
import { expect, test } from "bun:test";
import { terminalClientProbe } from "../test/helpers/terminal-client-probe";
import type { WireFrame } from "../../../packages/protocol/src/codec";

/** What the stand-in cursor layer and renderer saw. */
interface Seen { placed: number; hidden: number; rendererCursor: number }

/** The private members the cursor tests call, over the plain fields they read and set. */
type CursorProbe = Record<string, unknown> & { syncCursorLayer(): void; handleTerminalFrame(frame: WireFrame, message: Uint8Array, at: number): void };

/** A client with everything the cursor decision reads, ready to type into, and a device that has sent nothing. */
function client(): { c: CursorProbe; seen: Seen } {
  const seen: Seen = { placed: 0, hidden: 0, rendererCursor: 0 };
  const cursor = { x: 0, y: 0, visible: true };
  const c = terminalClientProbe<CursorProbe>({
    attached: true,
    closed: false, suspended: false, surfaceReleased: false, cursorLayerOffForTest: false, typingReady: true,
    predictionCursorHidden: false, hiddenSnapshot: false, rendererCursorHidden: false, cursorLayerShown: false, deviceSpoke: false,
    synchronizedOutput: { holdsPaint: false },
    cursorSyncedFor: {}, parsedOutputVersion: 0,
    cursorLayer: { place() { seen.placed += 1; }, hide() { seen.hidden += 1; }, startBlink() {}, stopBlink() {} },
    ghostty: { renderer: { theme: { cursor: "#fff" }, renderLine() {}, renderCursor() { seen.rendererCursor += 1; } } },
    terminal: {
      viewportY: 0, cols: 80, rows: 24, options: { cursorStyle: "bar" },
      wasmTerm: { getCursor: () => cursor },
      renderer: { getCanvas: () => ({ width: 800, height: 480 }) },
    },
    cellMetrics: () => ({ width: 10, height: 20, naturalWidth: 10, baseline: 15 }),
    cursorLine: () => ({}),
    restartCursorBlink() {},
    traceRange() {},
    acceptOutput() {},
    acceptSnapshot() {},
  });
  return { c, seen };
}

test("no cursor at all before the device sends its first bytes, neither the layer nor the renderer's own", () => {
  const { c, seen } = client();
  c.syncCursorLayer();
  expect(seen.placed).toBe(0);
  expect(seen.hidden).toBe(1);
  expect(c.rendererCursorHidden).toBe(true);
  expect(seen.rendererCursor).toBe(0);
});

test("an empty frame is not the device speaking; the first byte shows the cursor as normal", () => {
  const { c, seen } = client();
  c.handleTerminalFrame({ type: "Snapshot", outSeq: 0n, bytes: new Uint8Array() }, new Uint8Array(), 0);
  c.syncCursorLayer();
  expect(seen.placed).toBe(0);
  const prompt = new TextEncoder().encode("$ ");
  c.handleTerminalFrame({ type: "Output", outSeq: 0n, bytes: prompt }, prompt, 0);
  c.syncCursorLayer();
  expect(seen.placed).toBe(1);
  // The layer owns the cursor now, so the renderer's own stays hidden (D249), as before this change.
  expect(c.cursorLayerShown).toBe(true);
});

test("a session that ends takes both cursors away at once, and keeps them away", () => {
  const { c, seen } = client();
  const prompt = new TextEncoder().encode("$ ");
  c.handleTerminalFrame({ type: "Output", outSeq: 0n, bytes: prompt }, prompt, 0);
  c.syncCursorLayer();
  expect(c.cursorLayerShown).toBe(true);
  const hiddenBefore = seen.hidden;
  // The final answer from the server: the device no longer has this session. Ending it syncs the cursor itself, with no
  // render pass needed, because nothing else may draw the window again.
  Object.assign(c, {
    sessionGone: false, sessionGoneStatus: undefined, pendingExit: undefined, attachmentConfirmed: false, heldKeys: 0, streamId: 1,
    conn: { streamAttached() {}, closeStream() {} },
    config: { hooks: { onSessionGone() {} } },
    cancelStreamRetry() {}, restartWriter() {}, setStatus() {},
  });
  (c as unknown as { endSession(status?: number): void }).endSession();
  expect(seen.hidden).toBe(hiddenBefore + 1);
  expect(c.cursorLayerShown).toBe(false);
  expect(c.rendererCursorHidden).toBe(true);
  // Later passes (a resize, a theme change) keep it away.
  const placed = seen.placed;
  c.syncCursorLayer();
  expect(seen.placed).toBe(placed);
  expect(c.rendererCursorHidden).toBe(true);
});

test("a session that ends during a hidden snapshot hides the renderer's cursor at the first pass after it", () => {
  const { c } = client();
  const prompt = new TextEncoder().encode("$ ");
  c.handleTerminalFrame({ type: "Output", outSeq: 0n, bytes: prompt }, prompt, 0);
  c.syncCursorLayer();
  // The layer owned the cursor; take it away as a prediction would, so the renderer's own cursor is the one showing.
  Object.assign(c, { cursorLayerOffForTest: true });
  c.syncCursorLayer();
  expect(c.rendererCursorHidden).toBe(false);
  Object.assign(c, {
    hiddenSnapshot: true,
    sessionGone: false, sessionGoneStatus: undefined, pendingExit: undefined, attachmentConfirmed: false, heldKeys: 0, streamId: 1,
    conn: { streamAttached() {}, closeStream() {} },
    config: { hooks: { onSessionGone() {} } },
    cancelStreamRetry() {}, restartWriter() {}, setStatus() {},
  });
  (c as unknown as { endSession(status?: number): void }).endSession();
  // The snapshot holds the renderer's flag back, so the cursor is still drawn for now.
  expect(c.rendererCursorHidden).toBe(false);
  Object.assign(c, { hiddenSnapshot: false });
  // The first unforced pass after the snapshot must not skip the sync as unchanged.
  expect((c as unknown as { cursorLayerInputsChanged(): boolean }).cursorLayerInputsChanged()).toBe(true);
  c.syncCursorLayer();
  expect(c.rendererCursorHidden).toBe(true);
});

test("a reported exit takes both cursors away too, without the session's final close", () => {
  const { c, seen } = client();
  const prompt = new TextEncoder().encode("$ ");
  c.handleTerminalFrame({ type: "Output", outSeq: 0n, bytes: prompt }, prompt, 0);
  c.syncCursorLayer();
  expect(c.cursorLayerShown).toBe(true);
  // The shell exited with a failure status and every byte before the exit is on screen: the window says it stopped.
  Object.assign(c, {
    exitReported: false, pendingExit: { status: -1, finalSeq: 0n, retired: false }, lastOutSeq: 0n,
    outputWriteInFlight: false, snapshotWriteInFlight: false, pendingSnapshot: false, outputQueue: [],
    config: { hooks: { onExited() {} } },
    cancelStreamRetry() {}, setStatus() {},
  });
  (c as unknown as { finishExit(): void }).finishExit();
  expect(c.cursorLayerShown).toBe(false);
  expect(c.rendererCursorHidden).toBe(true);
  expect(seen.placed).toBe(1);
});
