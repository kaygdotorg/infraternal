// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Screen sharing stays off in the browser until it has a private path (#893, D422, D491): the adapter answers "not
 * available" and offers no switch even when the server's Hello says it can carry screens, and the desktop connection
 * to the server's `/v1/ws` is never made. Plain stand-ins; nothing here opens a socket.
 */
import { afterEach, beforeEach, expect, test } from "bun:test";
import { DESKTOP_VIDEO_CAP, type MuxConnection } from "../../connection";
import { createAppWindowsAdapter } from "./adapter";

/** The globals the test replaces. */
const globals = globalThis as unknown as Record<string, unknown>;
/** The real `window`, put back after each test. */
let original: unknown;

beforeEach(() => {
  original = globals.window;
  globals.window = { addEventListener() {}, removeEventListener() {} };
});

afterEach(() => {
  if (original === undefined) delete globals.window; else globals.window = original;
});

/** A terminal connection whose server said, in its Hello, that it can carry screens. */
function primaryWithDesktop(): MuxConnection {
  return {
    serverCaps: DESKTOP_VIDEO_CAP,
    onServerCaps(listener: (caps: bigint) => void) { listener(DESKTOP_VIDEO_CAP); return () => {}; },
  } as unknown as MuxConnection;
}

test("a Hello with the desktop bit still leaves screen sharing off, with no switch and no desktop connection", () => {
  let desktops = 0;
  const adapter = createAppWindowsAdapter(primaryWithDesktop(), () => { desktops += 1; return {} as MuxConnection; });
  let changes = 0;
  const off = adapter.onChange(() => { changes += 1; });
  expect(changes).toBe(1);
  expect(adapter.available()).toBe(false);
  expect(adapter.serverCan()).toBe(false);
  // The remembered switch does not turn it on either.
  void adapter.pref;
  expect(adapter.available()).toBe(false);
  off();
  adapter.dispose();
  // Only reading `connection` makes the desktop connection; nothing above did.
  expect(desktops).toBe(0);
});
