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

/**
 * Wraps `target` so the test can count the listeners added to it and not yet removed, per event type; a listener left
 * behind after stopping would keep reading the store for a page that has let go of Secrets.
 */
function countListeners<T extends EventTarget>(target: T): T & { live(): number } {
  const live = new Map<string, Set<EventListenerOrEventListenerObject>>();
  const add = target.addEventListener.bind(target);
  const remove = target.removeEventListener.bind(target);
  return Object.assign(target, {
    addEventListener(type: string, listener: EventListenerOrEventListenerObject | null, options?: AddEventListenerOptions | boolean) {
      if (listener) live.set(type, (live.get(type) ?? new Set()).add(listener));
      add(type, listener, options);
    },
    removeEventListener(type: string, listener: EventListenerOrEventListenerObject | null, options?: EventListenerOptions | boolean) {
      if (listener) live.get(type)?.delete(listener);
      remove(type, listener, options);
    },
    live: () => [...live.values()].reduce((sum, set) => sum + set.size, 0),
  });
}

/** The three ways a person comes back to a tab, each as the page would fire it. */
const RETURNS: readonly (readonly [string, (tab: ReturnType<typeof fakeTab>) => void])[] = [
  ["focus", (tab) => { tab.page.window.dispatchEvent(new Event("focus")); }],
  ["pageshow", (tab) => { tab.page.window.dispatchEvent(new Event("pageshow")); }],
  ["visible", (tab) => {
    tab.page.document.visibilityState = "hidden";
    tab.page.document.dispatchEvent(new Event("visibilitychange"));
    tab.page.document.visibilityState = "visible";
    tab.page.document.dispatchEvent(new Event("visibilitychange"));
  }],
];

test("a tightening no announcement reached is read on coming back to the tab, and locks an open hold at once", async () => {
  for (const [name, comeBack] of RETURNS) {
    const { tab, source, store, stop } = await wired("relaxed");
    source.unlock();
    tab.pass(5 * MINUTE);
    // Another tab moved to Careful and its message never reached this one.
    store.store.preset = "careful";
    const before = store.store.reads;
    comeBack(tab);
    await flush();
    // Two readings: the return's, which locked, then the one every lock asks for.
    expect({ name, status: source.status(), locks: source.state.locks, reads: store.store.reads - before })
      .toEqual({ name, status: "locked", locks: 1, reads: 2 });
    stop();
  }
});

test("a hidden page's visibilitychange and focus do not read the preset; only a visible return does", async () => {
  const { tab, store, stop } = await wired("relaxed");
  const before = store.store.reads;
  tab.page.document.visibilityState = "hidden";
  tab.page.document.dispatchEvent(new Event("visibilitychange"));
  tab.page.window.dispatchEvent(new Event("focus"));
  await flush();
  expect(store.store.reads).toBe(before);
  stop();
});

test("a looser answer on coming back keeps the open hold to the window it was opened with", async () => {
  for (const [name, comeBack] of RETURNS) {
    const { tab, source, store, stop } = await wired("careful");
    source.unlock();
    store.store.preset = "relaxed";
    comeBack(tab);
    await flush();
    expect({ name, status: source.status() }).toEqual({ name, status: "ready" });
    tab.pass(2 * MINUTE);
    expect({ name, status: source.status() }).toEqual({ name, status: "locked" });
    stop();
  }
});

test("a burst of returns merges into one more reading, and the answer in flight before it is dropped", async () => {
  const tab = fakeTab();
  const source = fakeSource();
  /** Each read waits here until the test answers it, so the test decides when each answer comes. */
  const answers: ((preset: UnlockPreset) => void)[] = [];
  const read = (): Promise<PresetReading> => new Promise((resolve) => { answers.push((preset) => resolve({ preset })); });
  const stop = wireIdleLock(source, { page: tab.page, read, onChange: () => () => undefined, clocks: tab.clocks, schedule: tab.schedule });
  answers[0]!("relaxed");
  await flush();
  source.unlock();
  for (const [, comeBack] of RETURNS) comeBack(tab);
  // focus started a reading; pageshow and the visible return found it in flight and only asked for one more after it.
  expect(answers.length).toBe(2);
  // The reading in flight answers Relaxed. It was asked before the later returns, so it is dropped and one more starts.
  answers[1]!("relaxed");
  await flush();
  expect(answers.length).toBe(3);
  expect(source.status()).toBe("ready");
  // That last one answers Careful, the store as it stands after the newest ask, and it locks.
  answers[2]!("careful");
  await flush();
  expect(source.status()).toBe("locked");
  stop();
});

test("a dropped answer is never applied, so it cannot make the next one look like a tightening", async () => {
  const tab = fakeTab();
  const source = fakeSource();
  const answers: ((preset: UnlockPreset) => void)[] = [];
  const read = (): Promise<PresetReading> => new Promise((resolve) => { answers.push((preset) => resolve({ preset })); });
  const stop = wireIdleLock(source, { page: tab.page, read, onChange: () => () => undefined, clocks: tab.clocks, schedule: tab.schedule });
  answers[0]!("careful");
  await flush();
  source.unlock();
  tab.page.window.dispatchEvent(new Event("focus"));
  tab.page.window.dispatchEvent(new Event("pageshow"));
  // A stale Relaxed in flight, then Careful again: Careful never left, so nothing tightened and Secrets stay open.
  answers[1]!("relaxed");
  await flush();
  answers[2]!("careful");
  await flush();
  expect(source.status()).toBe("ready");
  expect(source.state.locks).toBe(0);
  stop();
});

/** A wire whose every read waits until the test answers it by index, so a read can be left hanging for ever. */
function heldReads() {
  const tab = fakeTab();
  const source = fakeSource();
  const answers: ((preset: UnlockPreset) => void)[] = [];
  const read = (): Promise<PresetReading> => new Promise((resolve) => { answers.push((preset) => resolve({ preset })); });
  const stop = wireIdleLock(source, { page: tab.page, read, onChange: () => () => undefined, clocks: tab.clocks, schedule: tab.schedule });
  return { tab, source, answers, stop };
}

test("a read that never answers is given up on at the bound, so a store that recovers is read again", async () => {
  const { tab, source, answers, stop } = heldReads();
  answers[0]!("relaxed");
  await flush();
  tab.page.window.dispatchEvent(new Event("focus"));
  expect(answers.length).toBe(2);
  // That read never answers. Careful's window later the bound applies Careful and lets go of it.
  tab.pass(2 * MINUTE);
  // The store has recovered: the next return starts a fresh read instead of waiting behind the hung one.
  tab.page.window.dispatchEvent(new Event("focus"));
  expect(answers.length).toBe(3);
  answers[2]!("relaxed");
  await flush();
  // The hung read finally answers, stale; it must not be applied.
  answers[1]!("careful");
  await flush();
  source.unlock();
  tab.pass(59 * MINUTE);
  expect(source.status()).toBe("ready");
  stop();
});

test("a read given up on at the bound is ignored when it answers late, even with no read after it", async () => {
  const { tab, source, answers, stop } = heldReads();
  answers[0]!("relaxed");
  await flush();
  tab.page.window.dispatchEvent(new Event("focus"));
  tab.pass(2 * MINUTE);
  // No ask since the bound; the old read now says Relaxed, from a store read more than Careful's window ago.
  answers[1]!("relaxed");
  await flush();
  source.unlock();
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  stop();
});

test("an ask waiting behind a hung read starts a fresh read as soon as the bound gives up on it", async () => {
  const { tab, answers, stop } = heldReads();
  answers[0]!("relaxed");
  await flush();
  tab.page.window.dispatchEvent(new Event("focus"));
  tab.page.window.dispatchEvent(new Event("pageshow"));
  expect(answers.length).toBe(2);
  tab.pass(2 * MINUTE);
  expect(answers.length).toBe(3);
  stop();
});

test("a hold open when the bound gives up locks, and the lock's own read applies the recovered store", async () => {
  const { tab, source, answers, stop } = heldReads();
  answers[0]!("relaxed");
  await flush();
  source.unlock();
  tab.page.window.dispatchEvent(new Event("focus"));
  tab.pass(2 * MINUTE);
  expect(source.status()).toBe("locked");
  // The lock asked for a fresh read; the store answers Relaxed, and the late Careful of the hung read is ignored.
  expect(answers.length).toBe(3);
  answers[2]!("relaxed");
  await flush();
  answers[1]!("careful");
  await flush();
  source.unlock();
  tab.pass(59 * MINUTE);
  expect(source.status()).toBe("ready");
  stop();
});

test("a hung store holds one reading, however often the person comes back, and the bound still applies", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  source.unlock();
  store.store.hang = true;
  const before = store.store.reads;
  for (let visit = 0; visit < 10; visit += 1) {
    tab.page.window.dispatchEvent(new Event("focus"));
    await flush();
    tab.pass(10_000);
  }
  expect(store.store.reads - before).toBe(1);
  // Ten returns took 100 s; Careful's window runs from the first, so the hold is gone 120 s after it.
  expect(source.status()).toBe("ready");
  tab.pass(20_000);
  expect(source.status()).toBe("locked");
  stop();
});

test("returns to the tab every minute do not restart the bound on a hung preset reading", async () => {
  const { tab, source, store, stop } = await wired("relaxed");
  source.unlock();
  store.store.hang = true;
  for (let minute = 0; minute < 3 && source.status() === "ready"; minute += 1) {
    tab.page.window.dispatchEvent(new Event("focus"));
    await flush();
    tab.pass(MINUTE);
  }
  // Careful's window counts from the first unanswered reading, so the hold is gone by two minutes, not three.
  expect(source.status()).toBe("locked");
  expect(tab.now.mono - 4_321.25).toBe(2 * MINUTE);
  stop();
});

test("stopping removes every listener on the page and reads nothing on a later return", async () => {
  const tab = fakeTab();
  const page = { activity: countListeners(tab.page.activity), document: countListeners(tab.page.document), window: countListeners(tab.page.window) };
  const source = fakeSource();
  const store = fakeStore("relaxed");
  const stop = wireIdleLock(source, { page, read: store.read, onChange: store.onChange, clocks: tab.clocks, schedule: tab.schedule });
  await flush();
  expect(page.window.live()).toBeGreaterThan(0);
  stop();
  expect({ activity: page.activity.live(), document: page.document.live(), window: page.window.live() })
    .toEqual({ activity: 0, document: 0, window: 0 });
  const before = store.store.reads;
  for (const [, comeBack] of RETURNS) comeBack(tab);
  await flush();
  expect(store.store.reads).toBe(before);
});
