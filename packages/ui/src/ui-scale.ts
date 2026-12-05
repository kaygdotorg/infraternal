/**
 * UI size (#283, TASTE "The size of the whole UI is the person's to set"): one number, 50 % to 150 %, that scales the whole
 * interface. It is the root font size, and every length in the stylesheets is in rem, so type, rows, pills, icons, popovers and
 * hit areas scale together and stay on the pixel grid of their own size. Never CSS `zoom`: it blurs hairlines, scales hit areas
 * unevenly and breaks measuring code.
 *
 *   root font size = 16 px x `--ui-base` x `--ui-scale`         (styles.css)
 *
 * - `--ui-base` is the interface's base size: 1 on a desktop (owner, 2026-11-30: the slider's old 90% is the new 100%), and
 *   1 on a touch screen (a phone already has larger text and 44 px rows of its own).
 * - `--ui-scale` is the slider, relative to that base: 100 % is the standard and the default, and then the property is removed.
 * - On signed-in pages, the canvas look owns the account's choice; the small local cache is used only before its document arrives. Auth and isolated
 *   previews keep the guarded browser preference and apply it before their first paint (`applyStoredUiSize` in main.ts).
 * - The terminal's own font size is a separate setting (it is measured in device pixels for the cell grid) and does not follow.
 * - Code that reads a length from a CSS custom property must resolve it to pixels (`cssPx`), because the property holds rem.
 * - Code that sets a length in pixels from a constant (a popover's widest width, a window's default width) multiplies it by
 *   `currentUiScale()`: the factor the page shows now, base and slider together.
 *
 * A saved size from the old desktop base keeps its displayed size when the base changes: 90% becomes 100%, and 100% becomes
 * 110%, snapped to the slider's 5% step and range. A small base marker in the account look makes this a one-time change.
 * `tracer.ui-size.v2` is moved to `.v3` with the same conversion. The earlier `tracer.ui-size` key came before the 1.1 base and
 * remains a separate migration.
 */
import { readLocal, writeLocal } from "./local-pref";

export const UI_SIZE = { min: 50, max: 150, step: 5, standard: 100 } as const;
export const UI_SIZE_EVENT = "tracer:ui-size";
/** The base a desktop is drawn at (styles.css `--ui-base`); touch screens use the same base. */
export const UI_BASE = 1;
/** The current local key for a size saved relative to `UI_BASE`. */
const KEY = "tracer.ui-size.v3";
/** The local key used when the desktop base was 1.1. */
const PREVIOUS_BASE_KEY = "tracer.ui-size.v2";
/** The earlier local key whose sizes were percentages of the 16 px root. */
const LEGACY_KEY = "tracer.ui-size";
/** The former desktop base used to preserve displayed pixels during migration. */
const PREVIOUS_UI_BASE = 1.1;

/** The signed-in canvas supplies and records the account's size without a second local source of truth. */
export interface UiSizePreference { read(): number; write(percent: number): void }
/** Active account-backed size source; absent only before sign-in or after disposal. */
let accountPreference: UiSizePreference | undefined;

/** Uses the active account's canvas look until its owning page is disposed. */
export function bindUiSizePreference(preference: UiSizePreference): () => void {
  accountPreference = preference;
  return () => { if (accountPreference === preference) accountPreference = undefined; };
}

/** A size snapped to the slider's steps and kept in range. */
export const clampUiSize = (percent: number): number => Math.min(UI_SIZE.max, Math.max(UI_SIZE.min, Math.round(percent / UI_SIZE.step) * UI_SIZE.step));

/** A size saved against the old 1.1 base, converted to the new base while keeping its displayed pixels. */
export const migratePreviousUiBase = (percent: number): number => clampUiSize((percent * PREVIOUS_UI_BASE) / UI_BASE);

/** A pre-base size (a percentage of 16 px) as a size relative to today's base, to the slider's step. */
export const migrateLegacy = (legacy: number): number => legacy === UI_SIZE.standard ? UI_SIZE.standard : clampUiSize(legacy / UI_BASE);

/** Reads the account size when signed in and falls back to the legacy local value. */
export function readUiSize(): number {
  if (accountPreference) return accountPreference.read();
  const stored = Number(readLocal(KEY));
  if (readLocal(KEY) !== null && Number.isFinite(stored) && stored > 0) return clampUiSize(stored);
  const previousBase = Number(readLocal(PREVIOUS_BASE_KEY));
  if (readLocal(PREVIOUS_BASE_KEY) !== null && Number.isFinite(previousBase) && previousBase > 0) {
    const size = migratePreviousUiBase(previousBase);
    writeLocal(KEY, String(size));
    try { localStorage.removeItem(PREVIOUS_BASE_KEY); } catch { /* storage may be blocked */ }
    return size;
  }
  const legacy = Number(readLocal(LEGACY_KEY));
  if (readLocal(LEGACY_KEY) === null || !Number.isFinite(legacy) || legacy <= 0) return UI_SIZE.standard;
  const size = migrateLegacy(legacy);
  // Rewritten once under the new key, so the old one is never read again.
  writeLocal(KEY, String(size));
  try { localStorage.removeItem(LEGACY_KEY); } catch { /* storage may be blocked */ }
  return size;
}

function paint(percent: number): void {
  const root = document.documentElement;
  if (percent === UI_SIZE.standard) root.style.removeProperty("--ui-scale");
  else root.style.setProperty("--ui-scale", String(percent / 100));
}

let factor: number | undefined;
let watching = false;
/**
 * The factor the page shows now (the root's font size over 16 px: the base and the slider together, 1 at the new default on a
 * desktop). Cached: it only changes with the slider or when the pointer kind flips (a base of 1 on touch).
 */
export function currentUiScale(): number {
  if (!watching) {
    watching = true;
    const forget = (): void => { factor = undefined; };
    window.addEventListener(UI_SIZE_EVENT, forget);
    matchMedia("(pointer: coarse)").addEventListener("change", forget);
  }
  return factor ??= Number.parseFloat(getComputedStyle(document.documentElement).fontSize) / 16 || 1;
}

/** Applies the remembered size. Call once at startup, before the first paint. */
export function applyStoredUiSize(): void { paint(readUiSize()); }

/** Sets, remembers and applies a size; returns the size actually used. */
export function setUiSize(percent: number): number {
  const size = clampUiSize(percent);
  if (accountPreference) accountPreference.write(size);
  else writeLocal(KEY, String(size));
  paint(size);
  factor = undefined;
  window.dispatchEvent(new Event(UI_SIZE_EVENT));
  return size;
}

/**
 * A CSS length held in a custom property (`--bm-x`), in CSS pixels: a probe element takes the length as its width and the browser
 * resolves it. The resolved width, not a rect: a rect includes any transform on the way up (a sidebar that is still scaling open
 * would measure 12 px as 11.8), and a length in a custom property is a layout length.
 */
export function cssPx(el: Element, name: string, fallback: number): number {
  const probe = document.createElement("span");
  probe.style.cssText = `position:absolute;visibility:hidden;pointer-events:none;width:var(${name}, ${fallback}px);height:0`;
  el.append(probe);
  const px = Number.parseFloat(getComputedStyle(probe).width);
  probe.remove();
  return Number.isFinite(px) && px > 0 ? px : fallback;
}

/**
 * Resolves several custom-property lengths in one pass: every probe is put in the page first and read after, so the browser resolves
 * styles once for all of them. `cssPx` called once per length costs one style recalculation each (it appends, then reads).
 */
export function cssPxAll(el: Element, lengths: readonly (readonly [name: string, fallback: number])[]): number[] {
  const probes = lengths.map(([name, fallback]) => {
    const probe = document.createElement("span");
    probe.style.cssText = `position:absolute;visibility:hidden;pointer-events:none;width:var(${name}, ${fallback}px);height:0`;
    return probe;
  });
  el.append(...probes);
  const out = probes.map((probe, index) => {
    const px = Number.parseFloat(getComputedStyle(probe).width);
    return Number.isFinite(px) && px > 0 ? px : lengths[index]![1];
  });
  for (const probe of probes) probe.remove();
  return out;
}
