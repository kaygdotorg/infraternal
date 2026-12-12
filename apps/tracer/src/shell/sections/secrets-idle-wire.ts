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
 * - A reading that has not answered within Careful's own window counts as Careful, so a store that hangs (a blocked
 *   IndexedDB open) cannot keep an older, longer window in force for longer than the strictest preset would allow.
 * - A reading that is stricter than the one in force while Secrets are unlocked locks them at once: the paper's rule
 *   "tightening clears every active hold on the surface, unconditionally" (docs/design/secrets-unlock-presets.md, clock
 *   rule 1), and clock A's hold is one of them. The lock goes through the clock (`IdleLock.lockNow`), so one that throws
 *   is retried by the clock's own timer until it goes through. Any other change makes the clock check at once.
 * - The store fails closed by itself (`readPreset` answers Careful when it cannot read), and a reader that rejects anyway
 *   counts as Careful here.
 *
 * Uses are presses and keys inside a Secrets window, which the section reports on `page.activity`.
 */
import { idleWindowMs, pageSchedule, watchIdleLock, type IdleLockPage, type LockableSource, type TabClocks } from "./secrets-idle-lock";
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
  /** Counts readings asked for; only the newest one's answer is applied, so a slow old read cannot undo a newer one. */
  let asked = 0;
  /** The clock's listener for a changed preset, handed over through `presetChanged`. */
  const changed = new Set<(tightened: boolean) => void>();

  /** Puts `preset` in force and tells the clock whether it is stricter than before: it locks on a tightening, else checks. */
  const apply = (preset: UnlockPreset): void => {
    const tightened = strictness(preset) > strictness(applied ?? UNREAD);
    applied = preset;
    for (const listener of [...changed]) listener(tightened);
  };

  /** Cancels the bound on the newest reading while it is pending. */
  let cancelBound: (() => void) | undefined;

  /**
   * Reads the store again and applies the answer, unless a newer read was asked for or the wire stopped meanwhile. If the
   * answer takes longer than Careful's window, Careful is applied meanwhile; a late answer is still applied when it comes.
   */
  const refresh = (): void => {
    const mine = ++asked;
    const current = (): boolean => !gone && mine === asked;
    cancelBound?.();
    cancelBound = schedule(idleWindowMs(UNREAD), () => { if (current()) { cancelBound = undefined; apply(UNREAD); } });
    const settle = (preset: UnlockPreset): void => {
      if (!current()) return;
      cancelBound?.();
      cancelBound = undefined;
      apply(preset);
    };
    read().then((reading) => settle(reading.preset), () => settle(UNREAD));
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
  const stopChange = subscribe(refresh);
  const stopStatus = source.onChange(onStatus);
  refresh();
  return () => {
    gone = true;
    cancelBound?.();
    cancelBound = undefined;
    stopStatus();
    stopChange();
    stopWatch();
  };
}
