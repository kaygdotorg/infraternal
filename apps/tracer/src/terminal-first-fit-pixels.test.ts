/**
 * A window whose first fit is exactly the constructor's default grid (80x24) gets no resize event, because the grid
 * does not change. When that fit comes before the attach, the attach sends the cached size, so the fit must have
 * measured the pixels by then: the constructor's default has none (0x0), and the program would be told a blank
 * viewer (#580).
 */
import { expect, test } from "bun:test";
import { terminalClientProbe } from "../test/helpers/terminal-client-probe";

/** Recorded outbound terminal protocol frame inspected by the first-fit test. */
type Frame = { type: string; cols?: number; rows?: number; pxW?: number; pxH?: number };
/** Minimal `TerminalClient` test harness exposing `scheduleFit` and `tryAttach`. */
type Harness = {
  scheduleFit(): void; tryAttach(): void;
  [field: string]: unknown;
};

/** A client with only what the fit and the attach read: an 80x24 grid, 8x16 cells, a 640.5x384.5 px host, and a recorder for sent frames. */
function client(sent: Frame[]): Harness {
  const harness = terminalClientProbe<Harness>({});
  Object.assign(harness, {
    fitQueued: false, closed: false, suspended: false, frozen: false, attached: false, sizeFitted: false,
    attachRequested: true, sessionId: "00000000-0000-4000-8000-000000000001", streamId: 7,
    exitReported: false, sessionGone: false, outputWriteInFlight: false, snapshotWriteInFlight: false, pendingSnapshot: false, outputQueue: [],
    lastSize: { cols: 80, rows: 24, pxW: 0, pxH: 0 }, lastOutSeq: 0, ackedInSeq: 0,
    conn: { isOpen: true }, terminal: { cols: 80, rows: 24, resize() { throw Error("the grid already fits"); } },
    config: { host: { clientWidth: 640, clientHeight: 384 } },
    ghostty: { renderer: { getMetrics: () => ({ width: 8, height: 16, baseline: 12 }) } },
    sendFrame: (_stream: number, frame: Frame) => { sent.push(frame); },
    setStatus() {}, wakeTerminal() {},
  });
  return harness;
}

test("a first fit of 80x24 before the attach leaves measured pixels for the attach to send", () => {
  const originalFrame = globalThis.requestAnimationFrame, originalStyle = globalThis.getComputedStyle;
  let frame: FrameRequestCallback | undefined;
  globalThis.requestAnimationFrame = (callback) => { frame = callback; return 1; };
  globalThis.getComputedStyle = (() => ({ paddingLeft: "0", paddingRight: "0", paddingTop: "0", paddingBottom: "0" })) as unknown as typeof getComputedStyle;
  try {
    const sent: Frame[] = [];
    const terminal = client(sent);
    terminal.scheduleFit();
    frame?.(0); // the fit comes first: 640 / 8 = 80 columns and 384 / 16 = 24 rows, the grid it already has
    expect(sent, "not attached yet, so nothing is sent by the fit").toEqual([]);
    terminal.tryAttach();
    const resizes = sent.filter((entry) => entry.type === "Resize");
    expect(resizes, "the attach reports the fitted size once").toEqual([{ type: "Resize", cols: 80, rows: 24, pxW: 640, pxH: 384 }]);
  } finally {
    if (originalFrame) globalThis.requestAnimationFrame = originalFrame; else Reflect.deleteProperty(globalThis, "requestAnimationFrame");
    if (originalStyle) globalThis.getComputedStyle = originalStyle; else Reflect.deleteProperty(globalThis, "getComputedStyle");
  }
});
