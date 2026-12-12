// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Clock A in a web tab (#830, docs/design/secrets-unlock-presets.md, "The clocks" rules 1, 4 and 6, and "Sleep and screen
 * lock"). Every test drives injected clocks and an injected timer, so nothing waits on real time.
 */
import { expect, test } from "bun:test";
import {
  createIdleLock, idleWindowMs, LOCK_RETRY_FIRST_MS, LOCK_RETRY_MAX_MS, skewAllowanceMs, TEXT_USE_BOUND_MS, unwiredPreset, watchIdleLock,
  webIdleLockLines,
  type IdleLockReason, type LockableSource, type UnlockPreset,
} from "./secrets-idle-lock";

/** One minute in milliseconds, the unit the presets are written in. */
const MINUTE = 60_000;

/** Two clocks a test moves by hand, starting at unrelated origins as real tabs do, plus a timer queue it fires by hand. */
function fakeTab(preset: UnlockPreset = "balanced") {
  const now = { wall: 1_765_400_000_000, mono: 12_345.5 };
  const timers: { at: number; run: () => void; live: boolean }[] = [];
  /** `failLocks` makes that many coming `target.lock()` calls throw, as a source whose lock fails would. */
  const state = { preset, locks: 0, failLocks: 0, reasons: [] as IdleLockReason[] };
  const clock = createIdleLock({
    target: {
      lock: () => {
        if (state.failLocks > 0) { state.failLocks -= 1; throw new Error("the source could not lock"); }
        state.locks += 1;
      },
    },
    preset: () => state.preset,
    clocks: { wall: () => now.wall, mono: () => now.mono },
    schedule: (ms, run) => {
      const timer = { at: now.mono + ms, run, live: true };
      timers.push(timer);
      return () => { timer.live = false; };
    },
    onLock: (reason) => state.reasons.push(reason),
  });
  /** Both clocks move together, as on an awake device. */
  const pass = (ms: number): void => { now.wall += ms; now.mono += ms; };
  /** Fires every live timer that is due on the monotonic clock, as an awake, visible tab would. */
  const fireDue = (): void => {
    for (const timer of timers.splice(0)) {
      if (timer.live && timer.at <= now.mono) timer.run();
      else if (timer.live) timers.push(timer);
    }
  };
  return { clock, now, state, pass, fireDue, timers };
}

test("the web windows follow the paper: Relaxed 60, Balanced 15 and Careful 2 minutes", () => {
  expect(idleWindowMs("relaxed")).toBe(60 * MINUTE);
  expect(idleWindowMs("balanced")).toBe(15 * MINUTE);
  expect(idleWindowMs("careful")).toBe(2 * MINUTE);
});

test("an unwired tab reads Careful's two minutes", () => {
  expect(unwiredPreset()).toBe("careful");
  const now = { wall: 0, mono: 0 };
  let locks = 0;
  const clock = createIdleLock({ target: { lock: () => { locks += 1; } }, clocks: { wall: () => now.wall, mono: () => now.mono }, schedule: () => () => {} });
  clock.opened();
  now.wall = now.mono = 2 * MINUTE - 1;
  expect(clock.check()).toBe(true);
  now.wall = now.mono = 2 * MINUTE;
  expect(clock.check()).toBe(false);
  expect(locks).toBe(1);
});

test("idle expiry: the deadline is exclusive, so one millisecond before it is open and at it is locked", () => {
  const tab = fakeTab("balanced");
  tab.clock.opened();
  tab.pass(15 * MINUTE - 1);
  expect(tab.clock.check()).toBe(true);
  expect(tab.state.locks).toBe(0);
  tab.pass(1);
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.locks).toBe(1);
  expect(tab.state.reasons).toEqual(["idle"]);
  expect(tab.clock.isOpen()).toBe(false);
  // A use after the deadline does not bring it back: it stays locked until a fresh unlock.
  expect(tab.clock.use()).toBe(false);
  expect(tab.state.locks).toBe(1);
});

test("activity resets the clock: a use at 10 minutes moves Balanced's end to 25", () => {
  const tab = fakeTab("balanced");
  tab.clock.opened();
  tab.pass(10 * MINUTE);
  expect(tab.clock.use()).toBe(true);
  tab.pass(15 * MINUTE - 1);
  expect(tab.clock.check()).toBe(true);
  tab.pass(1);
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.reasons).toEqual(["idle"]);
});

test("a check is not a use: reading the clocks never slides the deadline", () => {
  const tab = fakeTab("balanced");
  tab.clock.opened();
  tab.pass(14 * MINUTE);
  expect(tab.clock.check()).toBe(true);
  tab.pass(1 * MINUTE);
  expect(tab.clock.check()).toBe(false);
});

test("Date.now going backwards locks at once, even by one millisecond and well inside the window", () => {
  const tab = fakeTab("relaxed");
  tab.clock.opened();
  tab.pass(1_000);
  expect(tab.clock.check()).toBe(true);
  tab.now.wall -= 1;
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.reasons).toEqual(["wall-back"]);
});

test("Date.now set back below the last check locks, though it is still after the unlock", () => {
  const tab = fakeTab("relaxed");
  tab.clock.opened();
  tab.pass(20 * MINUTE);
  expect(tab.clock.check()).toBe(true);
  tab.now.wall -= 5 * MINUTE;
  tab.now.mono += 1;
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.reasons).toEqual(["wall-back"]);
});

test("performance.now going backwards locks", () => {
  const tab = fakeTab("relaxed");
  tab.clock.opened();
  tab.pass(1_000);
  expect(tab.clock.check()).toBe(true);
  tab.now.mono -= 1;
  expect(tab.clock.use()).toBe(false);
  expect(tab.state.reasons).toEqual(["mono-back"]);
});

test("a jump in performance.now out of step with Date.now locks: a wall clock set back while awake", () => {
  const tab = fakeTab("relaxed");
  tab.clock.opened();
  tab.pass(10 * MINUTE);
  expect(tab.clock.use()).toBe(true);
  // Ten minutes pass on the monotonic clock, but the wall clock was set back by nine of them: it moved one minute.
  tab.now.mono += 10 * MINUTE;
  tab.now.wall += 1 * MINUTE;
  expect(tab.clock.use()).toBe(false);
  expect(tab.state.reasons).toEqual(["clocks-disagree"]);
});

test("ordinary drift between the two clocks stays inside the allowance, and one millisecond past it locks", () => {
  const elapsed = 30 * MINUTE;
  const drift = fakeTab("relaxed");
  drift.clock.opened();
  drift.now.mono += elapsed;
  drift.now.wall += elapsed - skewAllowanceMs(elapsed);
  expect(drift.clock.check()).toBe(true);

  const past = fakeTab("relaxed");
  past.clock.opened();
  past.now.mono += elapsed;
  past.now.wall += elapsed - skewAllowanceMs(elapsed) - 1;
  expect(past.clock.check()).toBe(false);
  expect(past.state.reasons).toEqual(["clocks-disagree"]);
});

test("frequent reads earn no drift credit: a frozen Date.now checked every second locks once 1002 ms have passed", () => {
  const tab = fakeTab("balanced");
  tab.clock.opened();
  tab.now.mono += 1_000;
  expect(tab.clock.check()).toBe(true);
  tab.now.mono += 1_000;
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.reasons).toEqual(["clocks-disagree"]);

  // Read in one step from the opening: 1001 ms of frozen wall time is inside the floor, 1002 ms is past it.
  const edge = fakeTab("balanced");
  edge.clock.opened();
  edge.now.mono += 1_001;
  expect(edge.clock.check()).toBe(true);
  const past = fakeTab("balanced");
  past.clock.opened();
  past.now.mono += 1_002;
  expect(past.clock.check()).toBe(false);
  expect(past.state.reasons).toEqual(["clocks-disagree"]);
});

test("a wall clock drifting up to 1000 ppm either way, used every minute for six hours, never trips the check", () => {
  for (const rate of [1 - 999e-6, 1 + 999e-6]) {
    const tab = fakeTab("relaxed");
    tab.clock.opened();
    for (let minute = 0; minute < 6 * 60; minute += 1) {
      tab.now.mono += MINUTE;
      tab.now.wall += MINUTE * rate;
      expect(tab.clock.use()).toBe(true);
    }
    expect(tab.state.locks).toBe(0);
  }
});

test("a sleep moves the drift baseline, and a wall clock set back after it still locks", () => {
  const tab = fakeTab("relaxed");
  tab.clock.opened();
  tab.now.wall += 30 * MINUTE;
  expect(tab.clock.use()).toBe(true);
  // Awake again: the monotonic clock runs 1002 ms while the wall clock is held still. The 30 minutes the wall clock ran
  // ahead during the sleep give no credit against this.
  tab.now.mono += 1_002;
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.reasons).toEqual(["clocks-disagree"]);
});

test("a sleep (Date.now runs on, performance.now pauses) locks on wake once the wall deadline has passed", () => {
  const tab = fakeTab("balanced");
  tab.clock.opened();
  tab.pass(1 * MINUTE);
  tab.now.wall += 3 * MINUTE;
  expect(tab.clock.check()).toBe(true);
  tab.now.wall += 11 * MINUTE;
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.reasons).toEqual(["idle"]);
});

test("a tightened preset shortens an open hold on the next read; a loosened one never lengthens it (rule 1)", () => {
  const tight = fakeTab("relaxed");
  tight.clock.opened();
  tight.pass(30 * MINUTE);
  expect(tight.clock.use()).toBe(true);
  tight.state.preset = "balanced";
  tight.pass(15 * MINUTE - 1);
  expect(tight.clock.check()).toBe(true);
  tight.pass(1);
  expect(tight.clock.check()).toBe(false);

  // The paper's worked example: Balanced, used at 10, loosened to Relaxed at 12, used at 20.
  const loose = fakeTab("balanced");
  loose.clock.opened();
  loose.pass(10 * MINUTE);
  expect(loose.clock.use()).toBe(true);
  loose.pass(2 * MINUTE);
  loose.state.preset = "relaxed";
  loose.pass(8 * MINUTE);
  expect(loose.clock.use()).toBe(true);
  // The hold was opened with 15 minutes, so the use at 20 ends it at 35, never at 80.
  loose.pass(15 * MINUTE - 1);
  expect(loose.clock.check()).toBe(true);
  loose.pass(1);
  expect(loose.clock.check()).toBe(false);
});

test("a tightened preset narrows the window kept by later uses, so loosening again does not widen it", () => {
  const tab = fakeTab("relaxed");
  tab.clock.opened();
  tab.state.preset = "careful";
  tab.pass(1 * MINUTE);
  expect(tab.clock.use()).toBe(true);
  tab.state.preset = "relaxed";
  tab.pass(2 * MINUTE);
  expect(tab.clock.check()).toBe(false);
});

test("a lock whose target throws stays pending, is not reported, and the next check retries it until it goes through", () => {
  const tab = fakeTab("careful");
  tab.clock.opened();
  tab.pass(2 * MINUTE);
  tab.state.failLocks = 1;
  expect(() => tab.clock.check()).toThrow("the source could not lock");
  expect(tab.state.locks).toBe(0);
  expect(tab.state.reasons).toEqual([]);
  expect(tab.clock.isOpen()).toBe(false);
  // Neither a use nor a check can treat the failed lock as done: both retry it.
  expect(tab.clock.check()).toBe(false);
  expect(tab.state.locks).toBe(1);
  expect(tab.state.reasons).toEqual(["idle"]);
  expect(tab.clock.use()).toBe(false);
  expect(tab.state.locks).toBe(1);
});

test("an onLock that throws cannot hide a failed lock, and a lock from elsewhere does not settle a pending one", () => {
  let fail = true;
  let locks = 0;
  const now = { wall: 0, mono: 0 };
  const clock = createIdleLock({
    target: { lock: () => { if (fail) throw new Error("the source could not lock"); locks += 1; } },
    clocks: { wall: () => now.wall, mono: () => now.mono },
    schedule: () => () => {},
    onLock: () => { throw new Error("listener"); },
  });
  clock.opened();
  now.wall = now.mono = 2 * MINUTE;
  expect(() => clock.check()).toThrow("the source could not lock");
  fail = false;
  expect(() => clock.check()).toThrow("listener");
  expect(locks).toBe(1);
  // The lock went through before the listener threw, so nothing is pending now.
  expect(clock.check()).toBe(false);
  expect(locks).toBe(1);

  // A lock from elsewhere does not settle a failed one: the source's status cannot prove its keys are gone.
  fail = true;
  clock.opened();
  now.wall = now.mono = 10 * MINUTE;
  expect(() => clock.check()).toThrow("the source could not lock");
  clock.closed();
  expect(() => clock.check()).toThrow("the source could not lock");
  // A fresh unlock starts a new session and ends the retries.
  clock.opened();
  expect(clock.check()).toBe(true);
});

test("a check made from inside the target's lock returns at once instead of locking again", () => {
  let locks = 0;
  let inner: boolean | undefined;
  const now = { wall: 0, mono: 0 };
  const clock: ReturnType<typeof createIdleLock> = createIdleLock({
    target: { lock: () => { locks += 1; if (locks < 5) inner = clock.check(); } },
    clocks: { wall: () => now.wall, mono: () => now.mono },
    schedule: () => () => {},
  });
  clock.opened();
  now.wall = now.mono = 2 * MINUTE;
  expect(clock.check()).toBe(false);
  expect(inner).toBe(false);
  expect(locks).toBe(1);
});

test("a timer-made lock that fails is retried by its own timer, with no use, and stops once it goes through", () => {
  const tab = fakeTab("careful");
  tab.clock.opened();
  tab.state.failLocks = 2;
  tab.pass(2 * MINUTE);
  tab.fireDue();
  expect(tab.state.failLocks).toBe(1);
  expect(tab.state.locks).toBe(0);
  expect(tab.state.reasons).toEqual([]);
  // The first retry comes after one second and fails too; the next waits two.
  tab.pass(LOCK_RETRY_FIRST_MS - 1);
  tab.fireDue();
  expect(tab.state.failLocks).toBe(1);
  tab.pass(1);
  tab.fireDue();
  expect(tab.state.failLocks).toBe(0);
  expect(tab.state.locks).toBe(0);
  tab.pass(2 * LOCK_RETRY_FIRST_MS - 1);
  tab.fireDue();
  expect(tab.state.locks).toBe(0);
  tab.pass(1);
  tab.fireDue();
  expect(tab.state.locks).toBe(1);
  expect(tab.state.reasons).toEqual(["idle"]);
  // Nothing is armed any more.
  expect(tab.timers.filter((timer) => timer.live).length).toBe(0);
});

test("the retry backoff doubles up to its ceiling", () => {
  const tab = fakeTab("careful");
  tab.clock.opened();
  tab.state.failLocks = 100;
  tab.pass(2 * MINUTE);
  tab.fireDue();
  const waits: number[] = [];
  for (let n = 0; n < 7; n += 1) {
    const next = tab.timers.filter((timer) => timer.live).map((timer) => timer.at)[0]!;
    waits.push(next - tab.now.mono);
    tab.pass(next - tab.now.mono);
    tab.fireDue();
  }
  expect(waits).toEqual([1_000, 2_000, 4_000, 8_000, 16_000, LOCK_RETRY_MAX_MS, LOCK_RETRY_MAX_MS]);
});

test("the cleanup timer locks a visible tab at its deadline, and only then", () => {
  const tab = fakeTab("careful");
  tab.clock.opened();
  tab.pass(30_000);
  expect(tab.clock.use()).toBe(true);
  tab.pass(90_000);
  tab.fireDue();
  // The timer set at the unlock fired at two minutes; the use moved the end to two and a half, so it armed again.
  expect(tab.state.locks).toBe(0);
  tab.pass(30_000);
  tab.fireDue();
  expect(tab.state.locks).toBe(1);
  expect(tab.state.reasons).toEqual(["idle"]);
});

test("a tightened preset re-arms the cleanup timer for the earlier deadline", () => {
  const tab = fakeTab("relaxed");
  tab.clock.opened();
  tab.state.preset = "careful";
  expect(tab.clock.check()).toBe(true);
  tab.pass(2 * MINUTE);
  tab.fireDue();
  expect(tab.state.locks).toBe(1);
});

/** A stand-in for the live source: it holds key bytes while ready and its lock wipes them, as `LiveVaultSource.lock` does. */
function fakeSource() {
  let status = "locked";
  let key: Uint8Array | undefined;
  const listeners = new Set<() => void>();
  const tell = (): void => { for (const listener of listeners) listener(); };
  const source: LockableSource & { unlock(): void; key(): Uint8Array | undefined; wiped: Uint8Array[] } = {
    status: () => status,
    onChange: (listener) => { listeners.add(listener); return () => listeners.delete(listener); },
    lock() {
      if (key) { key.fill(0); source.wiped.push(key); }
      key = undefined;
      status = "locked";
      tell();
    },
    unlock() { key = new Uint8Array([7, 7, 7, 7]); status = "ready"; tell(); },
    key: () => key,
    wiped: [],
  };
  return source;
}

/** A page whose activity root, document and window are plain event targets, with a visibility the test sets. */
function fakePage() {
  const document = Object.assign(new EventTarget(), { visibilityState: "visible" as DocumentVisibilityState });
  return { activity: new EventTarget(), document, window: new EventTarget() };
}

/** Clocks moved by hand, and a timer that never fires: a hidden tab whose timers the browser holds back. */
function heldClocks() {
  const now = { wall: 1_765_400_000_000, mono: 500 };
  return { now, clocks: { wall: () => now.wall, mono: () => now.mono }, schedule: () => () => {} };
}

test("a hidden tab keeps counting without a use, and coming back to it after the deadline locks at once", () => {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "balanced", clocks, schedule });
  source.unlock();
  page.document.visibilityState = "hidden";
  page.document.dispatchEvent(new Event("visibilitychange"));
  expect(source.status()).toBe("ready");
  now.wall += 15 * MINUTE;
  now.mono += 15 * MINUTE;
  expect(source.status()).toBe("ready");
  page.document.visibilityState = "visible";
  page.document.dispatchEvent(new Event("visibilitychange"));
  expect(source.status()).toBe("locked");
  stop();
});

test("coming back to the tab inside the window keeps it open and does not count as a use", () => {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "balanced", clocks, schedule });
  source.unlock();
  now.wall += 10 * MINUTE;
  now.mono += 10 * MINUTE;
  page.window.dispatchEvent(new Event("focus"));
  expect(source.status()).toBe("ready");
  now.wall += 5 * MINUTE;
  now.mono += 5 * MINUTE;
  page.window.dispatchEvent(new Event("focus"));
  expect(source.status()).toBe("locked");
  stop();
});

test("a page restored from the back-forward cache checks the clocks, and a stopped watch no longer listens for it", () => {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "careful", clocks, schedule });
  source.unlock();
  now.wall += 2 * MINUTE;
  now.mono += 2 * MINUTE;
  page.window.dispatchEvent(new Event("pageshow"));
  expect(source.status()).toBe("locked");

  source.unlock();
  stop();
  now.wall += 2 * MINUTE;
  now.mono += 2 * MINUTE;
  page.window.dispatchEvent(new Event("pageshow"));
  expect(source.status()).toBe("ready");
});

test("a press or a key in Secrets is a use, and moving the pointer is not", () => {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "careful", clocks, schedule });
  source.unlock();
  now.wall += 90_000;
  now.mono += 90_000;
  page.activity.dispatchEvent(new Event("pointerdown"));
  now.wall += 90_000;
  now.mono += 90_000;
  page.activity.dispatchEvent(new Event("keydown"));
  now.wall += 90_000;
  now.mono += 90_000;
  page.activity.dispatchEvent(new Event("pointermove"));
  page.window.dispatchEvent(new Event("focus"));
  expect(source.status()).toBe("ready");
  now.wall += 30_000;
  now.mono += 30_000;
  page.window.dispatchEvent(new Event("focus"));
  expect(source.status()).toBe("locked");
  stop();
});

/** Moves both of `now`'s clocks forward by `ms`, as on an awake device. */
const advance = (now: { wall: number; mono: number }, ms: number): void => { now.wall += ms; now.mono += ms; };

/** A Careful hold over a fresh source and page with clocks moved by hand, for the text-event tests below. */
function carefulHold() {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "careful", clocks, schedule });
  source.unlock();
  /** True while Secrets are open, read through a return to the tab, which checks without counting as a use. */
  const open = (): boolean => { page.window.dispatchEvent(new Event("focus")); return source.status() === "ready"; };
  return { source, page, now, stop, open };
}

test("text that arrives soon after a tap, as iOS dictation and a long-press paste send it, is a use", () => {
  for (const type of ["beforeinput", "input", "paste"]) {
    const { page, now, stop, open } = carefulHold();
    page.activity.dispatchEvent(new Event("pointerdown"));
    // One phrase 90 seconds after the tap slides the hold, so it stays open well past the tap's own two minutes.
    advance(now, 90_000);
    page.activity.dispatchEvent(new Event(type));
    advance(now, 110_000);
    expect({ type, open: open() }).toEqual({ type, open: true });
    stop();
  }
});

test("text more than Careful's window after the last tap or key is not a use", () => {
  for (const type of ["beforeinput", "input", "paste"]) {
    const { page, now, stop, open } = carefulHold();
    page.activity.dispatchEvent(new Event("keydown"));
    advance(now, 100_000);
    page.activity.dispatchEvent(new Event(type));
    // 120 seconds after the key: past the text allowance, so this one does not slide.
    advance(now, 20_000);
    page.activity.dispatchEvent(new Event(type));
    advance(now, 99_999);
    expect({ type, open: open() }).toEqual({ type, open: true });
    advance(now, 1);
    expect({ type, open: open() }).toEqual({ type, open: false });
    stop();
  }
});

test("a stream of text with no tap or key, as a script making trusted input would send, never keeps Secrets open", () => {
  const { page, now, stop, open } = carefulHold();
  page.activity.dispatchEvent(new Event("pointerdown"));
  const tap = now.mono;
  // An input every 30 seconds for ten minutes; none of them may move the allowance, which ends two minutes after the tap.
  let lockedAt: number | undefined;
  for (let step = 0; step < 20 && lockedAt === undefined; step += 1) {
    advance(now, 30_000);
    page.activity.dispatchEvent(new Event("input"));
    if (!open()) lockedAt = now.mono - tap;
  }
  // Text at 30, 60 and 90 s slides; the last slide at 90 s holds to 210 s, so the check at 210 s finds it locked.
  expect(lockedAt).toBe(210_000);
  // The bound is Careful's window: no forged stream outlives the last real tap by more than twice it.
  expect(lockedAt! <= 2 * TEXT_USE_BOUND_MS).toBe(true);
  stop();
});

test("a new tap opens the text allowance again", () => {
  const { page, now, stop, open } = carefulHold();
  page.activity.dispatchEvent(new Event("pointerdown"));
  advance(now, 100_000);
  page.activity.dispatchEvent(new Event("pointerdown"));
  advance(now, 110_000);
  // 210 s after the first tap, 110 s after the second: text counts again.
  page.activity.dispatchEvent(new Event("input"));
  advance(now, 115_000);
  expect(open()).toBe(true);
  stop();
});

/**
 * Taps while Secrets are locked, moves the two clocks apart by `wallMs` and `monoMs`, then unlocks and sends one text
 * event 60 s into the fresh hold. The fresh hold has nothing to refuse, so only the text allowance decides whether the
 * event slid it.
 * @returns whether Secrets are still open 160 s into the hold: true only when the text event counted
 */
function textCountedAfter(wallMs: number, monoMs: number): boolean {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "careful", clocks, schedule });
  page.activity.dispatchEvent(new Event("pointerdown"));
  now.wall += wallMs;
  now.mono += monoMs;
  source.unlock();
  advance(now, 60_000);
  page.activity.dispatchEvent(new Event("input"));
  advance(now, 100_000);
  page.window.dispatchEvent(new Event("focus"));
  const open = source.status() === "ready";
  stop();
  return open;
}

test("text 90 s after a tap counts when both clocks agree (the control for the tests below)", () => {
  expect(textCountedAfter(30_000, 30_000)).toBe(true);
});

test("text gives no allowance after the wall clock was set back ten minutes and the monotonic one passed the bound", () => {
  expect(textCountedAfter(-10 * 60_000, TEXT_USE_BOUND_MS)).toBe(false);
});

test("text gives no allowance when the wall clock went back since the tap, even with the monotonic one close", () => {
  // Set back 90 s right after the tap; with the 60 s into the hold, the wall time since the tap reads -30 s.
  expect(textCountedAfter(-90_000, 0)).toBe(false);
});

test("text gives no allowance once the monotonic clock passed the bound, even with the wall clock close", () => {
  expect(textCountedAfter(0, TEXT_USE_BOUND_MS)).toBe(false);
});

test("lock clears the held state: the source's own lock wipes the key bytes and the hold is gone", () => {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "balanced", clocks, schedule });
  source.unlock();
  const held = source.key()!;
  now.wall -= 1;
  page.activity.dispatchEvent(new Event("pointerdown"));
  expect(source.status()).toBe("locked");
  expect(source.key()).toBeUndefined();
  expect(source.wiped).toEqual([held]);
  expect([...held]).toEqual([0, 0, 0, 0]);
  // With the hold gone, later uses lock nothing more, and a fresh unlock opens a new hold from the clocks as they are now.
  page.activity.dispatchEvent(new Event("pointerdown"));
  expect(source.wiped.length).toBe(1);
  source.unlock();
  now.wall += 15 * MINUTE - 1;
  now.mono += 15 * MINUTE - 1;
  page.window.dispatchEvent(new Event("focus"));
  expect(source.status()).toBe("ready");
  stop();
});

test("an unlock whose clocks fail closed locks at once, and the next unlock still starts clock A", () => {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  let broken = true;
  const stop = watchIdleLock(source, page, { preset: () => "careful", clocks: { wall: () => (broken ? Number.NaN : clocks.wall()), mono: clocks.mono }, schedule });
  source.unlock();
  expect(source.status()).toBe("locked");
  expect(source.wiped.length).toBe(1);
  broken = false;
  source.unlock();
  now.wall += 2 * MINUTE;
  now.mono += 2 * MINUTE;
  page.window.dispatchEvent(new Event("focus"));
  expect(source.status()).toBe("locked");
  expect(source.wiped.length).toBe(2);
  stop();
});

test("a source that reports locked and then throws is retried by the timer until its lock goes through", () => {
  const source = fakeSource();
  let failing = 2;
  const realLock = source.lock;
  source.lock = () => {
    realLock();
    if (failing > 0) { failing -= 1; throw new Error("the source could not finish locking"); }
  };
  const page = fakePage();
  const now = { wall: 1_765_400_000_000, mono: 500 };
  const timers: { at: number; run: () => void; live: boolean }[] = [];
  const schedule = (ms: number, run: () => void): (() => void) => {
    const timer = { at: now.mono + ms, run, live: true };
    timers.push(timer);
    return () => { timer.live = false; };
  };
  const fire = (): void => { for (const timer of timers.splice(0)) if (timer.live && timer.at <= now.mono) timer.run(); else if (timer.live) timers.push(timer); };
  const stop = watchIdleLock(source, page, { preset: () => "careful", clocks: { wall: () => now.wall, mono: () => now.mono }, schedule });
  let calls = 0;
  const counted = source.lock;
  source.lock = () => { calls += 1; counted(); };
  source.unlock();
  now.wall += 2 * MINUTE;
  now.mono += 2 * MINUTE;
  fire();
  expect(source.status()).toBe("locked");
  expect(calls).toBe(1);
  // The source already says locked, so no use or return reaches the clock: only the retry timer does.
  now.wall += 1_000;
  now.mono += 1_000;
  fire();
  expect(calls).toBe(2);
  now.wall += 2_000;
  now.mono += 2_000;
  fire();
  expect(calls).toBe(3);
  expect(failing).toBe(0);
  expect(timers.filter((timer) => timer.live).length).toBe(0);
  stop();
});

test("a watch whose first follow throws leaves no subscription and no timer behind", () => {
  const listeners = new Set<() => void>();
  const live: { live: boolean }[] = [];
  const source: LockableSource = {
    status: () => "ready",
    onChange: (listener) => { listeners.add(listener); return () => listeners.delete(listener); },
    lock: () => { throw new Error("the source could not lock"); },
  };
  const schedule = (): (() => void) => {
    const timer = { live: true };
    live.push(timer);
    return () => { timer.live = false; };
  };
  expect(() => watchIdleLock(source, fakePage(), { clocks: { wall: () => Number.NaN, mono: () => 0 }, schedule })).toThrow("the source could not lock");
  expect(listeners.size).toBe(0);
  expect(live.length).toBeGreaterThan(0);
  expect(live.filter((timer) => timer.live).length).toBe(0);
});

test("a lock from elsewhere drops the hold, and stopping the watch neither locks nor listens", () => {
  const source = fakeSource();
  const page = fakePage();
  const { now, clocks, schedule } = heldClocks();
  const stop = watchIdleLock(source, page, { preset: () => "careful", clocks, schedule });
  source.unlock();
  source.lock();
  expect(source.wiped.length).toBe(1);
  source.unlock();
  stop();
  now.wall += 10 * MINUTE;
  now.mono += 10 * MINUTE;
  page.window.dispatchEvent(new Event("focus"));
  page.activity.dispatchEvent(new Event("pointerdown"));
  expect(source.status()).toBe("ready");
  expect(source.wiped.length).toBe(1);
});

test("the Settings lines show clock A's time and that fills and second passwords ask every time, and no clock B or C", () => {
  expect(webIdleLockLines("relaxed")[0]).toBe("Secrets lock after 60 minutes without use.");
  expect(webIdleLockLines("balanced")[0]).toBe("Secrets lock after 15 minutes without use.");
  expect(webIdleLockLines("careful")[0]).toBe("Secrets lock after 2 minutes without use.");
  for (const preset of ["relaxed", "balanced", "careful"] as const) {
    const lines = webIdleLockLines(preset);
    expect(lines).toContain("Every fill asks again.");
    expect(lines).toContain("A vault with a second password asks for it every time.");
    expect(lines.join(" ")).not.toMatch(/after you type it|keeps the unlock|\u00b7/);
  }
});

test("lockNow locks at once, and a lock that throws is retried on the clock's own timer until it goes through", () => {
  const { clock, state } = fakeTab("relaxed");
  clock.opened();
  clock.lockNow();
  expect(state.locks).toBe(1);
  expect(state.reasons).toEqual(["tightened"]);
  expect(clock.isOpen()).toBe(false);

  const failing = fakeTab("relaxed");
  failing.clock.opened();
  failing.state.failLocks = 1;
  expect(() => failing.clock.lockNow()).toThrow("the source could not lock");
  expect(failing.state.locks).toBe(0);
  failing.pass(LOCK_RETRY_FIRST_MS);
  failing.fireDue();
  expect(failing.state.locks).toBe(1);
  expect(failing.state.reasons).toEqual(["tightened"]);
});
