// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the "How often to unlock" row does when the person picks a preset, with no DOM, so specs can drive it (#830, D503).
 *
 * The row module (`secrets-preset-row.on-demand.ts`) draws the shared setting row and hands this controller a
 * {@link PresetView}: put a preset on the control, show or clear the one quiet line under it, and, on a screen that can
 * prove a tap, ask the loosening question. Everything about order lives here:
 *
 * - Asking more often goes straight to the changer.
 * - Asking less often asks the question first; only its confirm, called inside the person's tap, starts the passkey prompt.
 *   A screen that cannot ask (no {@link PresetView.ask}) answers every loosening at once with the one line saying where
 *   a person can ask less often, keeps the stored preset, and asks the changer nothing.
 * - A new pick drops an open question as if the person said Keep.
 * - Every pick counts as a change; an older change's answer never repaints over a newer one.
 * - The control only ever shows what the store holds, never a value nobody confirmed: a looser pick is put back at once
 *   and shown only after its proof. A failure (the store, or the
 *   passkey lookup) puts the stored value back with one line, and `save` itself never rejects, so the shared row never
 *   falls back to its own idea of the previous value.
 */
import type { SettingValue } from "../../../../../packages/ui/src/setting-value";
import { isLoosening, isPreset, readPreset, type PresetFallback, type PresetReading, type UnlockPreset } from "./secrets-preset";
import type { PresetChange, PresetChanger } from "./secrets-preset-loosen";

/** The line shown when Careful is a fail-closed answer, by reason. */
export const FALLBACK_LINES: Readonly<Record<PresetFallback, string>> = {
  missing: "This device lost its setting, so it uses Careful until you choose.",
  unreadable: "This device's setting couldn't be read, so it uses Careful until you choose.",
  unavailable: "This browser's storage isn't available, so this device uses Careful and can't save a change.",
};

/** The line shown when a change did not happen, by outcome. Outcomes the person chose (a dismissed prompt) have none. */
export const OUTCOME_LINES: Partial<Readonly<Record<PresetChange, string>>> = {
  locked: "Unlock Secrets first to ask less often.",
  // No passkey public key reaches a tab yet, so it cannot check the tap's signature (see secrets-preset-loosen.ts). The
  // line names where a loosening is meant to happen and promises nothing about when.
  unsupported: "A browser tab can only ask more often. Asking less often needs the infraternal app on your phone or computer, or the browser extension.",
  stale: "This changed in another tab. Showing what this device uses now.",
  expired: "That took too long. Nothing changed. Try again.",
  refused: "That passkey couldn't confirm this. Nothing changed.",
};

/** The line shown when the store or the server failed during a change. */
export const FAILED_LINE = "Couldn't save this setting. Keeping the previous value.";

/** The person's two answers to the loosening question. */
export interface LooseningAnswer {
  /** "Use passkey": must be called inside the tap, so the browser lets the passkey prompt open. */
  confirm(): void;
  /** "Keep", Escape, a press elsewhere, or another question taking its place. */
  keep(): void;
}

/** What the controller needs from the screen. */
export interface PresetView {
  /** Puts `preset` on the control and its line under it, without saving. */
  set(preset: UnlockPreset): void;
  /** Shows one quiet line under the row, or clears it with `undefined`. */
  say(line: string | undefined): void;
  /**
   * Opens the loosening question from `from` to `to`; returns the way to close it without an answer. Left out by a screen
   * that has no way to prove a tap: the web row today, because no passkey public key reaches a tab (secrets-preset-loosen.ts).
   * Without it a loosening is refused at once with the `unsupported` line, before the locked check, so a locked tab is never
   * told that unlocking would help.
   */
  ask?(from: UnlockPreset, to: UnlockPreset, answer: LooseningAnswer): () => void;
}

/** The controller of one row on screen. */
export interface PresetControl {
  /** Reads the store once, for the first paint; the row is drawn after this answers. */
  load(): Promise<PresetReading>;
  /** The row's save: called with each value the person picks. */
  save(value: SettingValue): Promise<void>;
  /** Stops everything: closes an open question, cancels a pending loosening and ignores late answers. */
  dispose(): void;
}

/** Makes the controller for one row. `read` is the store's reader, replaceable in specs. */
export function createPresetControl(view: PresetView, presets: PresetChanger, read: () => Promise<PresetReading> = readPreset): PresetControl {
  let gone = false;
  /** What the store holds, as far as this row knows: the `from` of the next change. */
  let stored: UnlockPreset = "careful";
  /** Closes an open loosening question as if the person said Keep. Set while one is open. */
  let dropAsk: (() => void) | undefined;
  /** Closes an open question with no answer, for dispose. */
  let closeAsk: (() => void) | undefined;
  /** Counts changes the person started; an older change's answer never repaints over a newer one. */
  let changes = 0;

  /** True while `change` is the newest pick and the row is on screen: only then may its answers touch the screen. */
  const current = (change: number): boolean => !gone && change === changes;

  /** Puts the stored preset back on the control with the failure line, for a store or server that failed. */
  const failed = (change: number): void => {
    if (!current(change)) return;
    view.set(stored);
    view.say(FAILED_LINE);
  };

  /** Reads the store again for `change` and puts its value on screen, with the fail-closed line when there is one. */
  const refresh = async (change: number): Promise<void> => {
    const reading = await read();
    if (!current(change)) return;
    stored = reading.preset;
    view.set(stored);
    if (reading.fallback) view.say(FALLBACK_LINES[reading.fallback]);
  };

  /** Asks the question before a loosening. Resolves once the person has answered and it has run. */
  const loosen = async (from: UnlockPreset, to: UnlockPreset, change: number): Promise<void> => {
    const ask = view.ask?.bind(view);
    if (!ask) { view.say(OUTCOME_LINES.unsupported); return; }
    let pending: Awaited<ReturnType<PresetChanger["beginLoosening"]>>;
    // A failed passkey lookup (`/auth/wraps`) puts the stored preset back, never the unconfirmed pick.
    try { pending = await presets.beginLoosening(from, to); } catch { failed(change); return; }
    if (!current(change)) return;
    if (pending === "locked" || pending === "unsupported") { view.set(from); view.say(OUTCOME_LINES[pending]); return; }
    // Overtaken while it read the passkeys: whatever overtook it owns the row now.
    if (pending === "cancelled") return;
    await new Promise<void>((resolve) => {
      const keep = (): void => {
        dropAsk = undefined;
        closeAsk = undefined;
        presets.cancelLoosening();
        if (current(change)) view.set(stored);
        resolve();
      };
      const close = ask(from, to, {
        confirm: () => {
          dropAsk = undefined;
          closeAsk = undefined;
          void presets.confirmLoosening(pending).then(async (outcome) => {
            if (outcome === "changed") stored = to;
            if (!current(change)) return;
            if (outcome === "changed") { view.set(to); view.say(undefined); return; }
            view.say(OUTCOME_LINES[outcome]);
            if (outcome === "stale") await refresh(change);
            else view.set(stored);
          }, () => failed(change)).finally(resolve);
        },
        keep,
      });
      closeAsk = close;
      dropAsk = () => { close(); keep(); };
    });
  };

  return {
    async load() {
      const reading = await read();
      stored = reading.preset;
      return reading;
    },
    async save(value) {
      // A new pick answers any open question: the old one is dropped as if the person said Keep.
      const change = ++changes;
      dropAsk?.();
      // Going back to the stored preset (or Reset) is also an answer: a loosening still starting, or whose passkey prompt
      // is open after "Use passkey", is cancelled so it can never write behind a control that shows the stored preset.
      if (!isPreset(value) || value === stored) { presets.cancelLoosening(); view.set(stored); return; }
      const from = stored;
      view.say(undefined);
      if (isLoosening(from, value)) {
        // The shared row has already painted the pick. Put the stored preset back at once, in the same task so the pick is
        // never drawn, and show the looser one only after the passkey proof (owner screenshots, #830).
        view.set(from);
        await loosen(from, value, change);
        return;
      }
      let outcome: PresetChange;
      try { outcome = await presets.tighten(value); } catch { failed(change); return; }
      // The store holds it whether or not a newer pick came meanwhile, so the next change starts from it.
      if (outcome === "changed") stored = value;
      if (!current(change) || outcome === "changed") return;
      view.say(OUTCOME_LINES[outcome]);
      await refresh(change);
    },
    dispose() {
      gone = true;
      closeAsk?.();
      presets.cancelLoosening();
    },
  };
}
