// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Clock A, plugged into the product (#830, D503): the unlocked Secrets app in a web tab locks after this device's preset's
 * time without use, read from the per-device preset store (`secrets-preset.ts`).
 *
 * `secrets-idle-lock.ts` is the clock itself; this module feeds it the preset and keeps that preset current:
 *
 * - It reads the store once at the start, again after every announced change ({@link onPresetChange}) from this tab or
 *   another, and again each time the source turns `locked` or `loading` (an unlock in progress). That last read is what
 *   catches a change no announcement reached: a tab without `BroadcastChannel`, a missed message, or site data cleared,
 *   so the store now answers what a new device gets (Balanced) and the next unlock uses that rather than a window from
 *   before. Each unlock therefore starts on a fresh reading, and one that arrives after `ready` and is stricter locks
 *   under the rule below. Until the first reading arrives the clock reads Careful, so a hold opened
 *   that early fails toward the shortest window (and keeps it, because the clock never lengthens an open hold). The live
 *   source only turns `ready` after a passkey tap, so in practice the reading is in long before.
 * - It also reads the store each time the person comes back to the tab: a window `focus`, a `pageshow` and a
 *   `visibilitychange` to visible, the same returns the clock itself checks on. An open hold would otherwise only learn
 *   of a tightening that no announcement reached when it locked, so a tab that missed another tab's move to Careful kept
 *   its looser window for up to an hour. A stricter answer locks at once (below); a looser one cannot lengthen the open
 *   hold, because the clock never does. While a reading is in flight, further asks merge into one more reading after it,
 *   whose answer is the one applied, so only one reading counts at a time. Against a store that stays hung, at most one
 *   more read is given up and left pending per Careful window (below).
 * - A reading that has not answered within Careful's own window counts as Careful, so a store that hangs (a blocked
 *   IndexedDB open) cannot keep an older, longer window in force for longer than the strictest preset would allow. The
 *   window runs from the oldest reading still unanswered, so asking again (each return to the tab does) never restarts
 *   it. This locks an open hold at once when it fires, even in the middle of use: that is deliberate, because a store
 *   that cannot answer for two minutes cannot show that the preset was not tightened, and the lock fails closed. The
 *   unanswered reading is then given up on, so a store that recovers is read again at the next ask, and that reading's
 *   own answer is ignored if it ever comes.
 * - A reading that is stricter than the one in force while Secrets are unlocked locks them at once: the paper's rule
 *   "tightening clears every active hold on the surface, unconditionally" (docs/design/secrets-unlock-presets.md, clock
 *   rule 1), and clock A's hold is one of them. The lock goes through the clock (`IdleLock.lockNow`), so one that throws
 *   is retried by the clock's own timer until it goes through. Any other change makes the clock check at once.
 * - The store fails closed by itself (`readPreset` answers Careful when it cannot read), and a reader that rejects anyway
 *   counts as Careful here.
 *
 * Uses are presses, keys and entered text (dictation, a long-press paste) inside a Secrets window, which the section
 * reports on `page.activity`.
 */
import { idleWindowMs, pageSchedule, RETURN_EVENTS, watchIdleLock, type IdleLockPage, type LockableSource, type TabClocks } from "./secrets-idle-lock";
import { onPresetChange, readPreset, strictness, type PresetReading, type UnlockPreset } from "./secrets-preset";

/** What {@link wireIdleLock} needs besides the source. Only `page` is required; tests replace the rest. */
export interface IdleWireDeps {
  /** Where uses and returns to the tab are heard (see `IdleLockPage`). */
  readonly page: IdleLockPage;
  /** Reads this device's preset; {@link readPreset} on the page's store unless a test passes its own. */
  read?(): Promise<PresetReading>;
  /** Subscribes to the stored preset changing; {@link onPresetChange} unless a test passes its own. */
  onChange?(listener: () => void): () => void;
  /** The two clocks the idle clock reads; the page's own unless a test passes its own. */
  readonly clocks?: TabClocks;
  /**
   * Runs `run` after `ms` and returns the way to cancel it: the idle clock's cleanup timer and the bound on a slow preset
   * reading both use it. `setTimeout` unless a test passes its own.
   */
  readonly schedule?: (ms: number, run: () => void) => () => void;
}

/** The preset the clock reads before the first reading, and after a reader that failed: the strictest one. */
const UNREAD: UnlockPreset = "careful";

/**
 * Runs clock A over `source` with this device's preset, until the returned function is called. Call it once per source,
 * right after making it; the clock opens a hold whenever the source turns `ready` and drops it when it turns anything else,
 * so one call covers every unlock of the source's life.
 * @returns the way to stop; it does not lock, because the source's owner locks it when disposing
 */
export function wireIdleLock(source: LockableSource, deps: IdleWireDeps): () => void {
  const read = deps.read ?? (() => readPreset());
  const subscribe = deps.onChange ?? onPresetChange;
  const schedule = deps.schedule ?? pageSchedule;
  let applied: UnlockPreset | undefined;
  let gone = false;
  /**
   * True while the reading that counts is unanswered. Only one counts at a time; a reading given up by the bound
   * ({@link giveUp}) may still be pending in the store, but its answer is ignored.
   */
  let reading = false;
  /**
   * Set when a reading is asked for while another is in flight. The answer in flight is then dropped when it comes and
   * one more reading starts, so the answer applied is always one asked for after the newest ask, and a store that hangs
   * holds one transaction rather than one per return to the tab.
   */
  let again = false;
  /** The clock's listener for a changed preset, handed over through `presetChanged`. */
  const changed = new Set<(tightened: boolean) => void>();

  /** Puts `preset` in force and tells the clock whether it is stricter than before: it locks on a tightening, else checks. */
  const apply = (preset: UnlockPreset): void => {
    const tightened = strictness(preset) > strictness(applied ?? UNREAD);
    applied = preset;
    for (const listener of [...changed]) listener(tightened);
  };

  /**
   * Cancels the bound while a reading is unanswered. It is set when the first unanswered reading is asked for and cleared
   * when an answer is applied, when the bound fires and gives the reading up ({@link giveUp}), or on stop, so it
   * measures from the oldest ask still waiting.
   */
  let cancelBound: (() => void) | undefined;

  /**
   * Numbers the readings started; a reading's answer is used only while its number is still the newest. The bound bumps
   * it when it gives up on a reading that never answered, so that reading's late answer is ignored if it ever comes.
   */
  let started = 0;

  /** Starts one reading of the store, and on its answer either applies it or, when asked again meanwhile, reads again. */
  const start = (): void => {
    reading = true;
    const mine = ++started;
    const settle = (preset: UnlockPreset): void => {
      if (mine !== started) return;
      reading = false;
      if (gone) return;
      if (again) { again = false; start(); return; }
      cancelBound?.();
      cancelBound = undefined;
      apply(preset);
    };
    read().then((answer) => settle(answer.preset), () => settle(UNREAD));
  };

  /**
   * The bound on a reading: Careful's window has passed since the oldest unanswered ask. Careful goes in force, and the
   * reading in flight is given up on, so a store that hung and then recovers is read again at the next ask (at once when
   * an ask is already waiting) rather than never again. Without that, one read that never settles would hold every
   * later ask behind it for the life of the page.
   */
  const giveUp = (): void => {
    cancelBound = undefined;
    if (gone) return;
    started += 1;
    reading = false;
    const waiting = again;
    again = false;
    // Applying Careful can lock, and the lock asks for a reading itself; that one then covers the waiting ask.
    apply(UNREAD);
    if (waiting && !reading) refresh();
  };

  /**
   * Asks for a fresh reading of the store and applies its answer, unless the wire stopped meanwhile. A reading already in
   * flight absorbs the ask (see {@link again}). If no answer has been applied within Careful's window of the oldest ask
   * still waiting, Careful is applied meanwhile and that reading is given up on ({@link giveUp}).
   */
  const refresh = (): void => {
    // A newer ask keeps the running bound rather than restarting it: returns to the tab can come every few seconds, and
    // restarting on each would let a hung store keep an older, longer window in force for as long as they kept coming.
    cancelBound ??= schedule(idleWindowMs(UNREAD), giveUp);
    if (reading) { again = true; return; }
    start();
  };

  /** The source's status as last seen, so only a move into `locked` or `loading` asks for a reading, not every change. */
  let status = source.status();
  /** Reads the preset again when the source locks or starts an unlock, which catches a change no announcement reached. */
  const onStatus = (): void => {
    const next = source.status();
    if (next === status) return;
    status = next;
    if (next === "locked" || next === "loading") refresh();
  };

  const stopWatch = watchIdleLock(source, deps.page, {
    preset: () => applied ?? UNREAD,
    presetChanged: (listener) => { changed.add(listener); return () => { changed.delete(listener); }; },
    ...(deps.clocks ? { clocks: deps.clocks } : {}),
    ...(deps.schedule ? { schedule: deps.schedule } : {}),
  });
  /**
   * Reads the preset again when the person comes back to the tab, unless the page is still hidden (a `focus` can reach a
   * hidden page). The clock checks itself on the same events, so this only adds the fresh reading.
   */
  const onReturn = (): void => { if (deps.page.document.visibilityState !== "hidden") refresh(); };
  const stopChange = subscribe(refresh);
  const stopStatus = source.onChange(onStatus);
  deps.page.document.addEventListener("visibilitychange", onReturn);
  for (const type of RETURN_EVENTS) deps.page.window.addEventListener(type, onReturn);
  refresh();
  return () => {
    gone = true;
    cancelBound?.();
    cancelBound = undefined;
    deps.page.document.removeEventListener("visibilitychange", onReturn);
    for (const type of RETURN_EVENTS) deps.page.window.removeEventListener(type, onReturn);
    stopStatus();
    stopChange();
    stopWatch();
  };
}
