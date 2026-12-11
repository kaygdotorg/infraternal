// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The "Can't reach" watchdog (#893 Neon r1 P2): it never runs while the tab is hidden, never fires over a refusal or an
 * ended session, and keeps its deadline. Hand-driven timers; nothing here waits.
 */
import { expect, test } from "bun:test";
import { ConnectWatchdog } from "./connect-watchdog";

/** A watchdog with hand-run timers, a hidden flag and a refusal flag the test sets. */
function rig() {
  const timers = new Map<number, () => void>();
  let next = 1;
  const state = { hidden: false, refused: false, shows: 0, clears: 0 };
  const dog = new ConnectWatchdog({
    delayMs: 10_000,
    hidden: () => state.hidden,
    shouldFire: () => !state.refused,
    show: () => { state.shows += 1; },
    clear: () => { state.clears += 1; },
    timers: {
      setTimeout: (run) => { const id = next++; timers.set(id, run); return id; },
      clearTimeout: (id) => { timers.delete(id); },
    },
  });
  /** Run every pending timer, as if the time were up. */
  const elapse = (): void => { const due = [...timers.values()]; timers.clear(); for (const run of due) run(); };
  return { dog, state, timers, elapse };
}

test("a hidden parked window never wakes to say it can't reach its device; shown, it starts afresh", () => {
  const { dog, state, timers, elapse } = rig();
  state.hidden = true;
  dog.arm();
  expect(timers.size).toBe(0);
  elapse();
  expect(state.shows).toBe(0);
  state.hidden = false;
  dog.visibilityChanged();
  expect(timers.size).toBe(1);
  elapse();
  expect(state.shows).toBe(1);
});

test("hiding the tab while the watchdog runs parks it, and showing the tab starts it again", () => {
  const { dog, state, timers, elapse } = rig();
  dog.arm();
  state.hidden = true;
  dog.visibilityChanged();
  expect(timers.size).toBe(0);
  state.hidden = false;
  dog.visibilityChanged();
  elapse();
  expect(state.shows).toBe(1);
});

test("a refused window never shows the notice, whether the refusal ends the watchdog or comes before the time is up", () => {
  const { dog, state, timers, elapse } = rig();
  dog.arm();
  // The refusal ends the watchdog outright.
  dog.end();
  expect(timers.size).toBe(0);
  // A later link change arms it again, but the window is still refused when the time is up.
  state.refused = true;
  dog.arm();
  elapse();
  expect(state.shows).toBe(0);
});

test("arming again keeps the deadline; end takes a showing notice down once; showNow is at once", () => {
  const { dog, state, timers, elapse } = rig();
  dog.arm();
  dog.arm();
  expect(timers.size).toBe(1);
  elapse();
  expect(dog.showing).toBe(true);
  dog.end();
  dog.end();
  expect(state.clears).toBe(1);
  dog.showNow();
  expect(state.shows).toBe(2);
  dog.dispose();
  dog.arm();
  expect(timers.size).toBe(0);
});
