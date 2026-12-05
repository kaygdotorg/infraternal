/** Tests terminal render deadlines using the same callbacks as the app, with no wall-clock waits. */
import { expect, test } from "bun:test";
import { TerminalClient } from "./terminal";

/** The terminal methods driven by the fake browser clock. */
interface RenderIdleProbe {
  wakeTerminal(): void;
  onRenderIdle(): void;
  renderIdleCallback: () => void;
  dispose(): void;
}

/** Drive the actual wake and dispose paths while stubbing unrelated renderer resources. */
function checkWithRenderClock(run: (clock: {
  client: RenderIdleProbe;
  advance: (ms: number) => void;
  pending: () => number;
  arms: () => number;
  parks: () => number;
  running: () => boolean;
}) => void): void {
  const globals = globalThis as unknown as Record<string, unknown>;
  const original = { window: globals.window, document: globals.document, now: performance.now };
  const timers = new Map<number, { at: number; run: () => void }>();
  let now = 0;
  let next = 0;
  let armed = false;
  let parks = 0;
  const ignore = (): void => {};
  const client = Object.assign(Object.create(TerminalClient.prototype), {
    closed: false, suspended: false, frozen: false, renderIdleTimer: 0, cursorEpoch: 0,
    synchronizedOutput: { dispose: ignore },
    ghostty: {
      startRenderLoop() { armed = true; },
      cancelRenderLoop() { armed = false; parks++; },
    },
    syncCursorLayer: ignore, cancelStreamRetry: ignore, disposeTouch: ignore, offRoundTrip: ignore,
    config: { host: { removeEventListener: ignore } },
    screen: { hasAttribute: () => true },
    resizeObserver: { disconnect: ignore },
    pendingLinkRows: new Map(), forcedLinkRows: new Map(), glassListeners: new Set(),
    clipboardWrites: { reset: ignore }, inputQueue: { clear: ignore }, outputQueue: { clear: ignore },
    conn: { closeStream: ignore }, terminal: { dispose: ignore },
  }) as RenderIdleProbe;
  client.renderIdleCallback = client.onRenderIdle.bind(client);
  const advance = (ms: number): void => {
    const end = now + ms;
    for (;;) {
      const due = [...timers].sort((left, right) => left[1].at - right[1].at)[0];
      if (!due || due[1].at > end) break;
      const [id, timer] = due;
      timers.delete(id);
      now = timer.at;
      timer.run();
    }
    now = end;
  };
  try {
    globals.document = { removeEventListener: ignore };
    globals.window = {
      setTimeout(callback: () => void, ms: number) {
        const id = ++next;
        timers.set(id, { at: now + ms, run: callback });
        return id;
      },
      clearTimeout(id: number) { timers.delete(id); },
      removeEventListener: ignore,
    };
    performance.now = () => now;
    run({ client, advance, pending: () => timers.size, arms: () => next, parks: () => parks, running: () => armed });
  } finally {
    globals.document = original.document;
    globals.window = original.window;
    performance.now = original.now;
  }
}

test("activity just before the first deadline extends the render loop through the new deadline", () => {
  checkWithRenderClock(({ client, advance, pending, arms, parks, running }) => {
    client.wakeTerminal();
    advance(699);
    expect(running()).toBe(true);
    client.wakeTerminal();
    expect(pending()).toBe(1);
    expect(arms()).toBe(1);
    advance(1);
    expect(arms()).toBe(2);
    expect(parks()).toBe(0);
    expect(pending()).toBe(1);
    advance(698);
    expect(running()).toBe(true);
    advance(1);
    expect(parks()).toBe(1);
    expect(running()).toBe(false);
    expect(pending()).toBe(0);
  });
});

test("disposal cancels a pending render deadline even after activity extended it", () => {
  checkWithRenderClock(({ client, advance, pending, parks, running }) => {
    client.wakeTerminal();
    advance(699);
    client.wakeTerminal();
    client.dispose();
    expect(pending()).toBe(0);
    expect(running()).toBe(false);
    advance(4000);
    client.wakeTerminal();
    expect(parks()).toBe(1);
    expect(pending()).toBe(0);
  });
});

test("the first wake after parking starts a fresh full deadline", () => {
  checkWithRenderClock(({ client, advance, pending, parks, running }) => {
    client.wakeTerminal();
    advance(4000);
    expect(parks()).toBe(1);
    expect(pending()).toBe(0);
    client.wakeTerminal();
    expect(running()).toBe(true);
    expect(pending()).toBe(1);
    advance(699);
    expect(parks()).toBe(1);
    advance(1);
    expect(parks()).toBe(2);
    expect(pending()).toBe(0);
  });
});
