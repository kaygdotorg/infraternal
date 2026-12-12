// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Clock A in a web tab: the Secrets app locks after the preset's time without use (#830, D503,
 * docs/design/secrets-unlock-presets.md, "The clocks", rules 1, 4 and 6, and "Sleep and screen lock").
 *
 * A tab has no boot id and no sleep-inclusive monotonic clock, so it reads the two clocks it has on every use and every
 * check: the wall clock (`Date.now()`) and the page's monotonic clock (`performance.now()`). The hold keeps a deadline on
 * each, and the tab **fails closed**: it locks at once when either clock has passed its deadline, when either has gone
 * back (below the hold's start, its last use or the last value this page saw), or when the two disagree, which is
 * `performance.now()` moving further than `Date.now()` by more than ordinary clock drift. That last case is a wall clock
 * set back while the tab was awake, or a monotonic clock that jumped. The reverse (the wall clock moving further) is a
 * sleep, during which `performance.now()` pauses, and the wall deadline already covers it. A wall clock set back during
 * a sleep is not caught by either clock; the paper's threat table says so.
 *
 * The deadline is exclusive: at the instant of expiry the hold is already gone (the same rule as `contracts/keywrap.md`).
 *
 * Clock A slides: each use restarts it, but never to more than the window the hold was opened with and never to more than
 * the preset allows now (rule 1). So a loosened preset never lengthens an open hold, and a tightened one shortens it on
 * the next read. There is no total ceiling (rule 6): a Secrets app that someone keeps using stays open.
 *
 * A hidden tab is not a use, and hiding does not lock: the clock keeps counting, a cleanup timer locks it at its deadline
 * when the browser lets the timer run, and coming back to the tab checks it at once ("A tab left open across a sleep
 * stays unlocked until the idle clock is checked on wake"). Timers are only cleanup: browsers delay them in hidden tabs
 * and across a sleep, so every read checks the clocks itself.
 *
 * Locking calls the source's own lock (`LiveVaultSource.lock` in `secrets-vault-source.ts`), which makes the vault module
 * forget the account key and every vault key. This module holds no secret itself, only times.
 */

/** The three presets of "How often to unlock" (D503). Each device keeps its own. */
export type UnlockPreset = "relaxed" | "balanced" | "careful";

/** Clock A in a web tab, in minutes without use, per preset (the paper's "The Secrets app" table, web row). */
export const WEB_IDLE_MINUTES: Readonly<Record<UnlockPreset, number>> = { relaxed: 60, balanced: 15, careful: 2 };

/** Clock A's window in milliseconds for `preset`. */
export const idleWindowMs = (preset: UnlockPreset): number => WEB_IDLE_MINUTES[preset] * 60_000;

/**
 * The preset this module reads when nobody passes one: Careful, the shortest window, so a page that was never wired to
 * the device's preset store fails toward locking sooner.
 *
 * The product passes the device's stored preset (`secrets-idle-wire.ts`); this default is for a caller that passes none.
 */
export const unwiredPreset = (): UnlockPreset => "careful";

/**
 * How far `performance.now()` may run ahead of `Date.now()` before the tab treats it as a clock set back: a floor of one
 * second for the two clocks' resolution and rounding, plus one part in a thousand of the monotonic time since the drift
 * baseline, twice the largest rate correction a time daemon applies to a clock (500 parts per million). The baseline is
 * the hold's opening and moves only when the wall clock runs ahead (a sleep), never on an ordinary read, so the one
 * second floor is spent once and cannot be earned again by reading often. Over Relaxed's 60 minutes the allowance is
 * 4.6 seconds; a wall clock set back by less than that is not seen as a disagreement, and the monotonic deadline still
 * holds the hold to its window.
 */
export const skewAllowanceMs = (elapsedMonoMs: number): number => 1_000 + elapsedMonoMs / 1_000;

/**
 * How long clock A waits before it retries a lock whose `target.lock()` threw: one second, doubled after each failure up
 * to thirty. The retry runs on its own timer, so a tab nobody touches still wipes its keys once the source can lock.
 */
export const LOCK_RETRY_FIRST_MS = 1_000;
/** The longest wait between two retries of a failed lock; see {@link LOCK_RETRY_FIRST_MS}. */
export const LOCK_RETRY_MAX_MS = 30_000;

/** The two clocks a tab can read, in milliseconds. Tests pass their own; the page passes {@link pageClocks}. */
export interface TabClocks {
  /** The wall clock, `Date.now()`. It can be set back or forward by the person or the system. */
  wall(): number;
  /** The page's monotonic clock, `performance.now()`. It never goes back, and it pauses while the device sleeps. */
  mono(): number;
}

/** The page's own clocks. */
export const pageClocks: TabClocks = { wall: () => Date.now(), mono: () => performance.now() };

/**
 * Why a hold was refused; a test asserts on it, and the page does not show it (every reason reads "Secrets are locked").
 * `tightened` is a lock made because the preset became stricter ({@link IdleLock.lockNow}).
 */
export type IdleLockReason = "idle" | "wall-back" | "mono-back" | "clocks-disagree" | "tightened";

/** One open hold of clock A, on both clocks (rule 1's `created_window`, `last_used` and `stored`, rule 4's pairs). */
interface Hold {
  /** The window the hold was opened with, only ever narrowed by later uses. */
  window: number;
  createdWall: number;
  createdMono: number;
  lastWall: number;
  lastMono: number;
  /** The highest value of each clock this page has read while the hold was open; a read below it is a clock set back. */
  seenWall: number;
  seenMono: number;
  /** The stored exclusive deadlines. */
  storedWall: number;
  storedMono: number;
  /**
   * The drift baseline: the two clocks at the hold's opening, moved forward only to a read where the wall clock had run
   * ahead of the monotonic one. The disagreement check measures from here, so no number of reads widens it.
   */
  driftWall: number;
  driftMono: number;
}

/** What {@link createIdleLock} needs. Only `target` is required. */
export interface IdleLockOptions {
  /** What a lock clears: the source's own lock, which forgets every key the tab holds. */
  readonly target: { lock(): void };
  /** This device's preset, read on every check so a change applies at once. Defaults to {@link unwiredPreset}. */
  readonly preset?: () => UnlockPreset;
  /** The two clocks every read checks; {@link pageClocks} unless a test passes its own. */
  readonly clocks?: TabClocks;
  /** Runs `run` after `ms` and returns the way to cancel it; `setTimeout` unless a test passes its own. Cleanup only. */
  readonly schedule?: (ms: number, run: () => void) => () => void;
  /** Told after every lock this module makes, with the reason. */
  readonly onLock?: (reason: IdleLockReason) => void;
}

/** Clock A for one tab. Call {@link IdleLock.opened} after a fresh unlock and {@link IdleLock.use} on each use. */
export interface IdleLock {
  /** A fresh unlock just succeeded: opens a hold with the preset's current window. */
  opened(): void;
  /**
   * The person used Secrets now. Checks first, and only a hold that passes is slid: a use after the deadline locks.
   * @returns true when Secrets stay open
   * @throws when the lock it makes, or retries, throws in `target.lock()`
   */
  use(): boolean;
  /**
   * Reads both clocks without counting as a use, and locks when the hold is refused. Coming back to the tab, a focus and
   * the cleanup timer call it.
   * @returns true when Secrets stay open
   * @throws when the lock it makes, or retries, throws in `target.lock()`
   */
  check(): boolean;
  /**
   * Secrets were locked by something else (sign-out, the page being left, the source's own lock): drop the hold. A lock
   * of this module's that failed is still retried, because the source's status cannot prove its keys are gone.
   */
  closed(): void;
  /**
   * Locks now, whatever the clocks say: the preset became stricter, and the paper clears every hold on a tightening,
   * unconditionally (clock rule 1). It goes through the same lock as an expiry, so a `target.lock()` that throws stays
   * pending and is retried on its own timer and on every later read, until it returns.
   * @throws whatever `target.lock()` throws; the retry is armed before the error leaves
   */
  lockNow(): void;
  /** True while a hold is open. Reads nothing; call {@link IdleLock.check} to enforce. */
  isOpen(): boolean;
  /** Drops the hold and the timer without locking. Used when the owner disposes the source, which locks on its own. */
  dispose(): void;
}

/** Sets a real timer; browsers clamp it and may delay it, which is why it is cleanup only. */
export const pageSchedule = (ms: number, run: () => void): (() => void) => {
  const id = setTimeout(run, ms);
  return () => clearTimeout(id);
};

/** Makes clock A for one tab, closed until {@link IdleLock.opened}. */
export function createIdleLock(options: IdleLockOptions): IdleLock {
  const clocks = options.clocks ?? pageClocks;
  const preset = options.preset ?? unwiredPreset;
  const schedule = options.schedule ?? pageSchedule;
  let hold: Hold | undefined;
  let cancelTimer: (() => void) | undefined;
  /** The monotonic time the pending timer fires at, so a read re-arms it only when the deadline moved earlier. */
  let timerAt = Infinity;
  /**
   * A lock this module decided on whose `target.lock()` threw, so the keys may still be in memory. Every later read
   * retries it before anything else, and so does its own retry timer, until `target.lock()` returns without throwing.
   *
   * `closed` does not clear it, on purpose: a source can report `locked` to its listeners and then throw from the rest of
   * its lock, so its status says nothing about whether the keys are gone. Only a `target.lock()` that returned proves
   * that, so the retries go on until one does (fail closed). A fresh unlock (`opened`) and `dispose` end them, because
   * the first starts a new session and the second belongs to an owner that locks the source itself.
   */
  let pendingLock: IdleLockReason | undefined;
  /** Cancels the retry timer of {@link pendingLock}, when one is set. */
  let cancelRetry: (() => void) | undefined;
  /** The wait before the next retry; doubled after each failure, back to the first after a lock that went through. */
  let retryDelay = LOCK_RETRY_FIRST_MS;

  const stopTimer = (): void => { cancelTimer?.(); cancelTimer = undefined; timerAt = Infinity; };
  const stopRetry = (): void => { cancelRetry?.(); cancelRetry = undefined; retryDelay = LOCK_RETRY_FIRST_MS; };

  /**
   * Retries the pending lock after the current backoff. A failure inside the timer has no caller to reach: the lock it
   * retries arms the next retry before it throws, so the error is dropped here rather than thrown into the event loop.
   */
  const armRetry = (): void => {
    cancelRetry?.();
    const delay = retryDelay;
    retryDelay = Math.min(retryDelay * 2, LOCK_RETRY_MAX_MS);
    cancelRetry = schedule(delay, () => {
      cancelRetry = undefined;
      if (pendingLock) {
        try { lock(pendingLock); } catch { /* the failed retry armed the next one */ }
      }
    });
  };

  /**
   * Forgets the hold, then clears what the tab holds. The hold goes first, so nothing reads as open while the lock runs.
   * When `target.lock()` throws, the lock stays pending and its error goes to the caller; `onLock` is told only after a
   * lock that went through, so a throwing `onLock` can never hide a failed one.
   * @throws whatever `target.lock()` throws; the retry timer, and the next use or check, retry it
   */
  const lock = (reason: IdleLockReason): false => {
    hold = undefined;
    stopTimer();
    // Nothing is pending while the target runs: a check or use it makes synchronously finds no hold and no pending
    // lock, so it returns at once instead of calling the target again from inside itself.
    pendingLock = undefined;
    try {
      options.target.lock();
    } catch (error) {
      pendingLock = reason;
      armRetry();
      throw error;
    }
    pendingLock = undefined;
    stopRetry();
    options.onLock?.(reason);
    return false;
  };

  /**
   * Rule 1's read side over both clocks: the reason the hold must close at `wall`/`mono`, or undefined when it stays open.
   * A window of 0 or less refuses, so a preset that keeps nothing can never hold the app open.
   */
  const refusal = (open: Hold, wall: number, mono: number, window: number): IdleLockReason | undefined => {
    if (!(Number.isFinite(wall) && wall >= open.createdWall && wall >= open.lastWall && wall >= open.seenWall)) return "wall-back";
    if (!(Number.isFinite(mono) && mono >= open.createdMono && mono >= open.lastMono && mono >= open.seenMono)) return "mono-back";
    const elapsedMono = mono - open.driftMono;
    if (elapsedMono - (wall - open.driftWall) > skewAllowanceMs(elapsedMono)) return "clocks-disagree";
    if (!(window > 0)) return "idle";
    const span = Math.min(open.window, window);
    const endWall = Math.min(open.storedWall, open.lastWall + span);
    const endMono = Math.min(open.storedMono, open.lastMono + span);
    return wall >= endWall || mono >= endMono ? "idle" : undefined;
  };

  /**
   * Keeps the cleanup timer at or before the nearer of the two remaining deadlines. A pending timer that already fires
   * by then is kept, so a slide (which moves the deadline later) costs no timer churn: the early timer checks, finds the
   * hold open and arms again for the time left. Only a deadline that moved earlier (a tightened preset) re-arms now.
   */
  const arm = (open: Hold, wall: number, mono: number, window: number): void => {
    const span = Math.min(open.window, window);
    const left = Math.max(0, Math.min(Math.min(open.storedWall, open.lastWall + span) - wall, Math.min(open.storedMono, open.lastMono + span) - mono));
    if (cancelTimer && timerAt <= mono + left) return;
    stopTimer();
    timerAt = mono + left;
    // A lock that fails here has armed its own retry, and a timer has no caller to tell, so the error stops here.
    cancelTimer = schedule(left, () => {
      cancelTimer = undefined;
      timerAt = Infinity;
      try { check(); } catch { /* the failed lock armed its retry */ }
    });
  };

  /** Reads both clocks once, refuses or records them as seen. A lock that failed earlier is retried first. */
  const read = (slide: boolean): boolean => {
    if (pendingLock) return lock(pendingLock);
    const open = hold;
    if (!open) return false;
    const wall = clocks.wall();
    const mono = clocks.mono();
    const window = idleWindowMs(preset());
    const reason = refusal(open, wall, mono, window);
    if (reason) return lock(reason);
    open.seenWall = wall;
    open.seenMono = mono;
    // Only a wall clock that ran ahead (a sleep, during which the monotonic clock pauses) moves the baseline: from there
    // the monotonic clock is the one that lags, so restarting the measure loses nothing and gives no credit.
    if (mono - open.driftMono < wall - open.driftWall) { open.driftWall = wall; open.driftMono = mono; }
    if (slide) {
      // Rule 1's write side: narrow the window first, so a missed tighten followed by a loosen never widens it again.
      open.window = Math.min(open.window, window);
      open.lastWall = wall;
      open.lastMono = mono;
      open.storedWall = wall + open.window;
      open.storedMono = mono + open.window;
    }
    arm(open, wall, mono, window);
    return true;
  };

  /** Reads without sliding: the timer, a return to the tab and a focus call it. */
  const check = (): boolean => read(false);

  return {
    opened() {
      // A fresh unlock means the source went through a lock of its own, so any lock still pending here is settled.
      pendingLock = undefined;
      stopRetry();
      stopTimer();
      const wall = clocks.wall();
      const mono = clocks.mono();
      const window = idleWindowMs(preset());
      if (!(window > 0 && Number.isFinite(wall) && Number.isFinite(mono))) { lock("idle"); return; }
      hold = {
        window, createdWall: wall, createdMono: mono, lastWall: wall, lastMono: mono,
        seenWall: wall, seenMono: mono, storedWall: wall + window, storedMono: mono + window,
        driftWall: wall, driftMono: mono,
      };
      arm(hold, wall, mono, window);
    },
    use: () => read(true),
    check,
    // A failed lock stays pending through `closed`: see {@link pendingLock}.
    closed() { hold = undefined; stopTimer(); },
    lockNow() { lock("tightened"); },
    isOpen: () => hold !== undefined,
    dispose() { hold = undefined; pendingLock = undefined; stopRetry(); stopTimer(); },
  };
}

/**
 * The Settings list's sentences for clock A on the web, for the preset `preset`: the idle time, that a reload or a closed
 * tab locks too, and that fills and second passwords ask every time, because the first build keeps no holds (the paper's
 * "What is built first"). Clocks B and C are not shown until the second build adds them.
 *
 * The Settings row itself belongs to slice P1 (the per-device preset store and its choice card, #830); it draws these
 * lines as plain rows of the shared key and value list under the card. Nothing here draws.
 */
export function webIdleLockLines(preset: UnlockPreset): readonly string[] {
  const minutes = WEB_IDLE_MINUTES[preset];
  return [
    `Secrets lock after ${minutes} ${minutes === 1 ? "minute" : "minutes"} without use.`,
    "Reloading or closing the tab locks them too.",
    "Every fill asks again.",
    "A vault with a second password asks for it every time.",
  ];
}

/** A source that clock A can follow: its status, its changes and its own lock (`LiveVaultSource` has all three). */
export interface LockableSource {
  status(): string;
  onChange(listener: () => void): () => void;
  lock(): void;
}

/** Where the page tells clock A about uses and returns: the Secrets app's root for uses, the document for returns. */
export interface IdleLockPage {
  /** Where a press, a key or entered text counts as a use of Secrets (see {@link USE_EVENTS}). */
  readonly activity: Pick<EventTarget, "addEventListener" | "removeEventListener">;
  /** The document: its `visibilitychange` back to visible checks the clocks at once. */
  readonly document: Pick<Document, "addEventListener" | "removeEventListener" | "visibilityState">;
  /**
   * The window: its `focus` checks the clocks too, for a tab that was never hidden but sat behind another window, and its
   * `pageshow` checks them when the page comes back from the back-forward cache.
   */
  readonly window: Pick<EventTarget, "addEventListener" | "removeEventListener">;
}

/** A press or a key: the uses only a person's real input can make (`reportUses` passes on only trusted ones). */
export const PRESS_EVENTS = ["pointerdown", "keydown"] as const;

/**
 * Text arriving without a key: what iOS dictation and a paste from the long-press menu fire (`beforeinput`, `input`,
 * `paste`, and no `keydown` or `pointerdown`), so without them Secrets could lock while someone dictates a long note.
 *
 * These are weaker than a press or a key. A page script can make a trusted `input` in Chromium: `execCommand` with
 * `insertText` and then `delete` on a focused field fires two `input` events marked trusted and leaves the field as it
 * was. So a text event counts only within {@link TEXT_USE_BOUND_MS} of the last press or key; see {@link watchIdleLock}.
 */
export const TEXT_EVENTS = ["beforeinput", "input", "paste"] as const;

/**
 * Every event that can count as a use of Secrets. Moving the pointer is not one. `reportUses` in `secrets.on-demand.ts`
 * listens for this list inside each Secrets window and passes on only the ones the browser marked as real input; this
 * module hears them on the page's activity target.
 */
export const USE_EVENTS = [...PRESS_EVENTS, ...TEXT_EVENTS] as const;

/**
 * How long after the last press or key a text event still counts as a use: Careful's own window, the same bound the
 * preset wire puts on a hung reading. Starting dictation or a long-press paste takes a tap in the field, so a person's
 * text is covered; a script that makes trusted `input` with no real tap or key gains at most this much past the last one.
 * Someone who dictates with no tap or key for longer than this can still be locked out mid-sentence; that is accepted,
 * because it fails closed.
 */
export const TEXT_USE_BOUND_MS = idleWindowMs("careful");

/**
 * The window events that mean the person may be back: a focus, and a page restored from the back-forward cache. The
 * live source locks on `pagehide` already; this check is the second guard for a page that comes back with a hold.
 * `secrets-idle-wire.ts` reads the preset again on the same events, together with `visibilitychange` to visible.
 */
export const RETURN_EVENTS = ["focus", "pageshow"] as const;

/**
 * Runs clock A over `source` for as long as the page lives: a source that turns `ready` opens a hold, one that turns
 * `locked` (or anything else) drops it, a press or key in `page.activity` is a use, and a return to the tab checks it.
 * A text event in `page.activity` is a use only within {@link TEXT_USE_BOUND_MS} of the last press or key there.
 *
 * The product passes the device's preset through `secrets-idle-wire.ts`; without a `preset` the tab uses Careful's two
 * minutes. `presetChanged`, when given, subscribes to the preset changing. A change told as a tightening while Secrets are
 * open locks them at once through {@link IdleLock.lockNow}, so a lock that throws is retried by the clock; any other change
 * checks the clocks at once, so the cleanup timer follows the preset now rather than after an old, longer timer fires.
 * @returns the way to stop listening; it does not lock, because the source's owner locks it when disposing
 * @throws when a source that is already ready fails closed at once and its lock throws; nothing is left subscribed
 */
export function watchIdleLock(
  source: LockableSource, page: IdleLockPage,
  options: Omit<IdleLockOptions, "target"> & { readonly presetChanged?: (listener: (tightened: boolean) => void) => () => void } = {},
): () => void {
  const clock = createIdleLock({ ...options, target: source });
  let ready = false;
  /**
   * Follows the source's status. `ready` is written before the clock is told, because the clock can lock the source
   * synchronously (an unlock that fails closed in `opened`), and that lock calls back in here: the inner call must see
   * the new value, and the outer one must not overwrite what the inner call recorded.
   */
  const follow = (): void => {
    const now = source.status() === "ready";
    if (now === ready) return;
    ready = now;
    if (now) clock.opened();
    else clock.closed();
  };
  const clocks = options.clocks ?? pageClocks;
  /**
   * Both clocks at the last press or key, whether or not Secrets were open. Only a press or key sets it, never a text
   * event, so a stream of script-made `input` cannot keep its own allowance alive.
   */
  let lastPress: { wall: number; mono: number } | undefined;
  /**
   * True when a text event now is within {@link TEXT_USE_BOUND_MS} of the last press or key on both clocks. A clock that
   * went back since then fails it, so a wall clock set back cannot stretch the allowance.
   */
  const pressRecent = (): boolean => {
    if (!lastPress) return false;
    const wall = clocks.wall() - lastPress.wall;
    const mono = clocks.mono() - lastPress.mono;
    return wall >= 0 && mono >= 0 && wall < TEXT_USE_BOUND_MS && mono < TEXT_USE_BOUND_MS;
  };
  const onPress = (): void => {
    lastPress = { wall: clocks.wall(), mono: clocks.mono() };
    if (ready) clock.use();
  };
  const onText = (): void => { if (ready && pressRecent()) clock.use(); };
  const onReturn = (): void => { if (ready && page.document.visibilityState !== "hidden") clock.check(); };
  const stopSource = source.onChange(follow);
  // The first follow can open a hold that fails closed at once, and that lock can throw. The watch is then never handed
  // back to its owner, so it undoes itself: the source subscription and the clock's timers (its lock retry included)
  // go before the error does.
  try {
    follow();
  } catch (error) {
    stopSource();
    clock.dispose();
    throw error;
  }
  // A failed lock here has armed its own retry, and the preset's announcer has no use for the error, so it stops here.
  const onPreset = (tightened: boolean): void => {
    if (!ready) return;
    try {
      if (tightened) clock.lockNow();
      else clock.check();
    } catch { /* the failed lock armed its retry */ }
  };
  const stopPreset = options.presetChanged?.(onPreset);
  for (const type of PRESS_EVENTS) page.activity.addEventListener(type, onPress, { capture: true, passive: true });
  for (const type of TEXT_EVENTS) page.activity.addEventListener(type, onText, { capture: true, passive: true });
  page.document.addEventListener("visibilitychange", onReturn);
  for (const type of RETURN_EVENTS) page.window.addEventListener(type, onReturn);
  return () => {
    stopSource();
    stopPreset?.();
    for (const type of PRESS_EVENTS) page.activity.removeEventListener(type, onPress, { capture: true });
    for (const type of TEXT_EVENTS) page.activity.removeEventListener(type, onText, { capture: true });
    page.document.removeEventListener("visibilitychange", onReturn);
    for (const type of RETURN_EVENTS) page.window.removeEventListener(type, onReturn);
    clock.dispose();
  };
}
