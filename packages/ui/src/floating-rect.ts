// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The geometry of a floating card (the Quick Terminal, D428): where it may stand, how it moves and resizes, and how a
 * device remembers it. It is pure arithmetic with no DOM, so a gesture's result can be checked without a browser and
 * the card that uses it only writes the numbers it gets back.
 *
 * - `moveRect` follows a drag and keeps the whole card inside the screen.
 * - `resizeRect` follows a drag of one of the eight edges and corners. The opposite edge stays where it is, the size
 *   stays between a minimum and a maximum, and the card never leaves the screen.
 * - `shareOf` and `rectOfShare` turn a card's box into shares of its stage and back, so a remembered card keeps its
 *   place when the window is resized or the same account opens on a bigger screen.
 * - `readRect` and `writeRect` keep one remembered box per device class and arrangement in the browser's local store.
 */
import { readLocal, writeLocal } from "./local-pref";

/** A box in the stage's own pixels. */
export interface Rect { x: number; y: number; w: number; h: number }

/** An edge or corner being dragged: compass points, "n" for north (top). */
export type Edge8 = "n" | "e" | "s" | "w" | "ne" | "nw" | "se" | "sw";

/** What a card may be: its smallest and largest size, and the room it keeps from the stage's border. */
export interface RectLimits { minW: number; minH: number; maxW: number; maxH: number; margin: number }

/** The stage's size. */
export interface Bounds { w: number; h: number }

/** `value` held between `low` and `high`; when the range is empty `low` wins, so a too-small stage still shows the card. */
const hold = (value: number, low: number, high: number): number => Math.max(low, Math.min(high, value));

/** The limits of a card in a stage: the stage minus the margin on each side caps the size. */
export function limitsFor(bounds: Bounds, minW: number, minH: number, margin: number, maxW = Infinity, maxH = Infinity): RectLimits {
  return {
    minW: Math.min(minW, Math.max(0, bounds.w - margin * 2)),
    minH: Math.min(minH, Math.max(0, bounds.h - margin * 2)),
    maxW: Math.max(0, Math.min(maxW, bounds.w - margin * 2)),
    maxH: Math.max(0, Math.min(maxH, bounds.h - margin * 2)),
    margin,
  };
}

/** The box with its size held between the limits and its place inside the stage. */
export function clampRect(rect: Rect, bounds: Bounds, limits: RectLimits): Rect {
  const w = hold(rect.w, limits.minW, limits.maxW);
  const h = hold(rect.h, limits.minH, limits.maxH);
  return { w, h, x: hold(rect.x, limits.margin, bounds.w - limits.margin - w), y: hold(rect.y, limits.margin, bounds.h - limits.margin - h) };
}

/** A drag of the whole card by (`dx`, `dy`) from where it started: it follows the pointer 1:1 until a screen edge stops it. */
export function moveRect(start: Rect, dx: number, dy: number, bounds: Bounds, limits: RectLimits): Rect {
  return clampRect({ ...start, x: start.x + dx, y: start.y + dy }, bounds, limits);
}

/**
 * A drag of one edge or corner by (`dx`, `dy`) from where the card started. The edge opposite the one dragged stays still;
 * the size stops at the limits and the card at the stage's margin, so a drag past a limit simply holds the box there.
 */
export function resizeRect(edge: Edge8, start: Rect, dx: number, dy: number, bounds: Bounds, limits: RectLimits): Rect {
  let { x, y, w, h } = start;
  const right = start.x + start.w, bottom = start.y + start.h;
  if (edge.includes("e")) w = hold(start.w + dx, limits.minW, Math.min(limits.maxW, bounds.w - limits.margin - start.x));
  if (edge.includes("s")) h = hold(start.h + dy, limits.minH, Math.min(limits.maxH, bounds.h - limits.margin - start.y));
  if (edge.includes("w")) { x = hold(start.x + dx, Math.max(limits.margin, right - limits.maxW), right - limits.minW); w = right - x; }
  if (edge.includes("n")) { y = hold(start.y + dy, Math.max(limits.margin, bottom - limits.maxH), bottom - limits.minH); h = bottom - y; }
  return { x, y, w, h };
}

/** A box as shares of its stage (each between 0 and 1), for a store that outlives one window size. */
export function shareOf(rect: Rect, bounds: Bounds): Rect {
  return { x: rect.x / bounds.w, y: rect.y / bounds.h, w: rect.w / bounds.w, h: rect.h / bounds.h };
}

/** The box a share of `bounds` stands for, held to the limits. */
export function rectOfShare(share: Rect, bounds: Bounds, limits: RectLimits): Rect {
  return clampRect({ x: share.x * bounds.w, y: share.y * bounds.h, w: share.w * bounds.w, h: share.h * bounds.h }, bounds, limits);
}

/** The key one remembered box is stored under: the device class (phone or desktop) and the arrangement of the stage. */
export const rectKey = (device: string, arrangement: string): string => `ui.quick-terminal.${device}.${arrangement}`;

/** True for a finite number; a stored box with anything else in it is ignored. */
const finite = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);

/** The remembered share for `key`, or undefined when none is stored or what is stored is not a box. */
export function readRect(key: string): Rect | undefined {
  const raw = readLocal(key);
  if (!raw) return undefined;
  try {
    const parsed = JSON.parse(raw) as Partial<Rect>;
    if (finite(parsed.x) && finite(parsed.y) && finite(parsed.w) && finite(parsed.h) && parsed.w > 0 && parsed.h > 0) return { x: parsed.x, y: parsed.y, w: parsed.w, h: parsed.h };
  } catch { /* a damaged value is the same as none */ }
  return undefined;
}

/** Remembers a share under `key`. */
export function writeRect(key: string, share: Rect): void {
  writeLocal(key, JSON.stringify({ x: +share.x.toFixed(4), y: +share.y.toFixed(4), w: +share.w.toFixed(4), h: +share.h.toFixed(4) }));
}
