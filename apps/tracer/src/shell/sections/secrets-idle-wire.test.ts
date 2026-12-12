// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Clock A plugged into the product (#830, D503): the unlocked Secrets app locks after this device's preset's time without
 * use, stays open while it is used, follows a changed preset at once, and fails closed to Careful. Every test drives
 * injected clocks, an injected timer and an injected preset reader, so nothing waits on real time or storage.
 */
import { expect, test } from "bun:test";
import { withIdleLock } from "./secrets-live.on-demand";
import { wireIdleLock } from "./secrets-idle-wire";
import type { PresetReading, UnlockPreset } from "./secrets-preset";
import type { LiveVaultSource } from "./secrets-vault-source";

/** One minute in milliseconds, the unit the presets are written in. */
const MINUTE = 60_000;

/** Lets every promise that is already settled run its callbacks. */
async function flush(): Promise<void> {
  for (let turn = 0; turn < 10; turn += 1) await Promise.resolve();
}

/** A source that is `locked` until `unlock`, counts its locks, and can be told to throw from its next lock. */
function fakeSource() {
  const listeners = new Set<() => void>();
  const state = { status: "locked" as string, locks: 0, failNext: false, disposed: 0 };
  const tell = (): void => { for (const listener of [...listeners]) listener(); };
  return {
    state,
    status: () => state.status,
    onChange: (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; },
    lock() {
      if (state.failNext) { state.failNext = false; throw new Error("the source could not lock"); }
      state.locks += 1;
      state.status = "locked";
      tell();
    },
    unlock() { state.status = "ready"; tell(); },
    /** The passkey tap went through and the vaults are being read: `loading`, before `ready`. */
    begin() { state.status = "loading"; tell(); },
    listeners: () => listeners.size,
  };
}

/** Two clocks moved by hand, a timer queue fired by hand, and a page whose parts are plain event targets. */
function fakeTab() {
  const now = { wall: 1_765_400_000_000, mono: 4_321.25 };
  const timers: { at: number; run: () => void; live: boolean }[] = [];
  const document = Object.assign(new EventTarget(), { visibilityState: "visible" as DocumentVisibilityState });
  const page = { activity: new EventTarget(), document, window: new EventTarget() };
  /** Moves both clocks by `ms`, as on an awake device, firing every timer that falls due on the way in order. */
  const pass = (ms: number): void => {
    const end = now.mono + ms;
    for (;;) {
      const due = timers.filter((timer) => timer.live && timer.at <= end).sort((a, b) => a.at - b.at)[0];
      if (!due) break;
      now.wall += due.at - now.mono;
      now.mono = due.at;
      due.live = false;
      due.run();
    }
    now.wall += end - now.mono;
    now.mono = end;
  };
  const clocks = { wall: () => now.wall, mono: () => now.mono };
  const schedule = (ms: number, run: () => void): (() => void) => {
    const timer = { at: now.mono + ms, run, live: true };
    timers.push(timer);
    return () => { timer.live = false; };
  };
  /** A press inside a Secrets window, as the section reports it. */
  const press = (): void => { page.activity.dispatchEvent(new Event("pointerdown")); };
  return { now, page, clocks, schedule, pass, press, timers };
}

/** A preset store reader the test answers by hand, and the change subscription the store would announce on. */
function fakeStore(preset: UnlockPreset | "unreadable") {
  /** `hang` makes every later read wait for ever, as a store whose IndexedDB open is blocked would. */
  const store = { preset, reads: 0, reject: false, hang: false };
  const listeners = new Set<() => void>();
  const read = async (): Promise<PresetReading> => {
    store.reads += 1;
    if (store.hang) await new Promise<never>(() => undefined);
    if (store.reject) throw new Error("storage failed");
    return store.preset === "unreadable" ? { preset: "careful", fallback: "unreadable" } : { preset: store.preset };
  };
  const onChange = (listener: () => void): (() => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
  /** Stores `next` and announces the change, as a write that changed the record does. */
  const change = (next: UnlockPreset): void => { store.preset = next; for (const listener of [...listeners]) listener(); };
  return { store, read, onChange, change, listeners: () => listeners.size };
}

/** Wires a fresh source to a fresh tab and store, and waits for the first reading. */
async function wired(preset: UnlockPreset | "unreadable") {
  const tab = fakeTab();
  const source = fakeSource();
  const store = fakeStore(preset);
  const stop = wireIdleLock(source, { page: tab.page, read: store.read, onChange: store.onChange, clocks: tab.clocks, schedule: tab.schedule });
  await flush();
  return { tab, source, store, stop };
}

test("an unlocked Secrets app locks after Balanced's 15 minutes with no use, on the timer alone", async () => {
  const { tab, source, stop } = await wired("balanced");
  source.unlock();
  tab.pass(15 * MINUTE - 1);
  expect(source.status()).toBe("ready");
  tab.pass(1);
  expect(source.status()).toBe("locked");
  expect(source.state.locks).toBe(1);
  stop();
});

test("a person who keeps using Secrets keeps them open well past the window", async () => {
  const { tab, source, stop } = await wired("balanced");
  source.unlock();
  for (let minute = 0; minute < 120; minute += 10) {
    tab.pass(10 * MINUTE);
    tab.press();
  }
  expect(source.status()).toBe("ready");
  expect(source.state.locks).toBe(0);
  // Then they stop: 15 minutes after the last press it locks.
  tab.pass(15 * MINUTE);
  expect(source.status()).toBe("locked");
  stop();
});

test("each preset's own window applies: Relaxed 60 minutes and Careful 2", async () => {
  for (const [preset, minutes] of [["relaxed", 60], ["careful", 2]] as const) {
    const { tab, source, stop } = await wired(preset);
    source.unlock();
    tab.pass(minutes * MINUTE - 1);
    expect(source.status()).toBe("ready");
    tab.pass(1);
    expect(source.status()).toBe("locked");
    stop();
  }
});

test("every unlock of the source's life is covered, not only the first", async () => {
  const { tab, source, stop } = await wired("careful");
  source.unlock();
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  source.unlock();
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  expect(source.state.locks).toBe(2);
  stop();
});

test("a preset that cannot be read fails closed to Careful's two minutes", async () => {
  const unreadable = await wired("unreadable");
  unreadable.source.unlock();
  unreadable.tab.pass(2 * MINUTE);
  expect(unreadable.source.status()).toBe("locked");
  unreadable.stop();

  const tab = fakeTab();
  const source = fakeSource();
  const store = fakeStore("relaxed");
  store.store.reject = true;
  const stop = wireIdleLock(source, { page: tab.page, read: store.read, onChange: store.onChange, clocks: tab.clocks, schedule: tab.schedule });
  await flush();
  source.unlock();
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  stop();
});

test("before the first reading arrives the clock reads Careful, and a hold opened then keeps Careful's window", async () => {
  const tab = fakeTab();
  const source = fakeSource();
  const store = fakeStore("relaxed");
  const stop = wireIdleLock(source, { page: tab.page, read: store.read, onChange: store.onChange, clocks: tab.clocks, schedule: tab.schedule });
  source.unlock();
  await flush();
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  // The lock asked for a fresh reading; let it answer. The next unlock has Relaxed's hour.
  await flush();
  source.unlock();
  tab.pass(59 * MINUTE);
  expect(source.status()).toBe("ready");
  stop();
});

test("tightening the preset while unlocked locks at once, never after the old, longer timer", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  source.unlock();
  tab.pass(5 * MINUTE);
  store.change("balanced");
  await flush();
  expect(source.status()).toBe("locked");
  expect(source.state.locks).toBe(1);
  // The next unlock runs on the tighter window.
  source.unlock();
  tab.pass(15 * MINUTE);
  expect(source.status()).toBe("locked");
  stop();
});

test("a tightening whose lock throws is retried by the clock until Secrets lock", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  source.unlock();
  tab.pass(1 * MINUTE);
  source.state.failNext = true;
  store.change("careful");
  await flush();
  // The lock threw, so Secrets are still open, but the clock holds it as pending and retries after one second.
  expect(source.status()).toBe("ready");
  tab.pass(1_000);
  expect(source.status()).toBe("locked");
  expect(source.state.locks).toBe(1);
  stop();
});

test("loosening the preset never lengthens the open hold; the next unlock gets the looser window", async () => {
  const { tab, source, store, stop } = await wired("careful");
  source.unlock();
  store.change("relaxed");
  await flush();
  expect(source.status()).toBe("ready");
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  await flush();
  source.unlock();
  tab.pass(59 * MINUTE);
  expect(source.status()).toBe("ready");
  stop();
});

test("a change announced while locked only sets the window for the next unlock", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  store.change("careful");
  await flush();
  expect(source.state.locks).toBe(0);
  source.unlock();
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  stop();
});

test("stopping lets go of the source, the store and the page, and locks nothing later", async () => {
  const { tab, source, store, stop } = await wired("careful");
  source.unlock();
  stop();
  expect(source.listeners()).toBe(0);
  expect(store.listeners()).toBe(0);
  tab.pass(10 * MINUTE);
  store.change("careful");
  await flush();
  expect(source.state.locks).toBe(0);
});

test("the live source's dispose stops the clock before the source's own dispose", () => {
  const order: string[] = [];
  const source = { dispose: () => { order.push("source"); } } as unknown as LiveVaultSource;
  const live = withIdleLock(source, () => () => { order.push("clock"); });
  live.dispose();
  expect(order).toEqual(["clock", "source"]);
});

test("a change no announcement reached is read when Secrets lock, so the next unlock gets the new window", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  source.unlock();
  // Another tab tightened, or site data was cleared, and no message reached this tab.
  store.store.preset = "careful";
  tab.pass(60 * MINUTE);
  expect(source.status()).toBe("locked");
  await flush();
  source.unlock();
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  stop();
});

test("an unlock reads the preset again, and a stricter reading that lands after ready locks at once", async () => {
  const { source, store, stop } = await wired("relaxed");
  store.store.preset = "balanced";
  source.begin();
  source.unlock();
  expect(source.status()).toBe("ready");
  await flush();
  expect(source.status()).toBe("locked");
  expect(source.state.locks).toBe(1);
  stop();
});

test("a preset reading that never answers counts as Careful once Careful's window has passed", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  source.unlock();
  store.store.hang = true;
  store.change("careful");
  await flush();
  tab.pass(2 * MINUTE - 1);
  expect(source.status()).toBe("ready");
  tab.pass(1);
  expect(source.status()).toBe("locked");
  stop();
});

test("stopping cancels the bound on a pending reading", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  source.unlock();
  store.store.hang = true;
  store.change("careful");
  await flush();
  stop();
  tab.pass(10 * MINUTE);
  expect(source.state.locks).toBe(0);
  expect(tab.timers.filter((timer) => timer.live)).toEqual([]);
});
