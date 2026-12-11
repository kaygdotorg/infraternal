// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal that has not heard from its device shows no cursor (#893): a window waiting for a private path ("not yet",
 * "still trying") must not show a blinking caret at its top-left, which reads as a live shell. The first screen bytes
 * turn the cursor on; a new session in the same window turns it off again. The client is built from its prototype with
 * stand-ins for the renderer, the cursor layer and the screen, as the other terminal unit tests do.
 */
import { expect, test } from "bun:test";
import { TerminalClient } from "./terminal";
import type { WireFrame } from "../../../packages/protocol/src/codec";

/** What the stand-in cursor layer and renderer saw. */
interface Seen { placed: number; hidden: number; rendererCursor: number }

/** A client with everything the cursor decision reads, ready to type into, and a device that has sent nothing. */
function client(): { c: Record<string, unknown> & { syncCursorLayer(): void; handleTerminalFrame(frame: WireFrame, message: Uint8Array, at: number): void }; seen: Seen } {
  const seen: Seen = { placed: 0, hidden: 0, rendererCursor: 0 };
  const cursor = { x: 0, y: 0, visible: true };
  const c = Object.assign(Object.create(TerminalClient.prototype), {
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
