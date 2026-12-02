// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The soft side of the window row: where the row's edge cuts a window, the window's content fades out instead of ending in
 * a hard cut. Only the content has the mask. The window's fill and the blur of its edges, which are siblings of the
 * content, run on to the row's edge, so no background shows through as a glow. A window that is wholly in view has no
 * mask, so nothing is paid at rest.
 */

/** How far from the row's edge the content fades out, in pixels. */
const FADE = 48;
/** What each content box has now, so that a scroll writes only what changed. */
const drawn = new WeakMap<HTMLElement, string>();

/** The mask of a box whose sides are cut by this many pixels, or nothing when it is whole. */
export function sideMask(left: number, right: number): string {
  if (left <= 0.5 && right <= 0.5) return "";
  const start = left > 0.5 ? `transparent ${left}px, #000 ${left + FADE}px` : "#000 0";
  const end = right > 0.5 ? `#000 calc(100% - ${right + FADE}px), transparent calc(100% - ${right}px)` : "#000 100%";
  return `linear-gradient(90deg, ${start}, ${end})`;
}

/** Draws the fade of a column's windows. `left` and `right` are how much of the column the row's edge cuts. */
export function paintSideFade(column: HTMLElement, left: number, right: number): void {
  const mask = sideMask(Math.max(0, left), Math.max(0, right));
  for (const content of column.querySelectorAll<HTMLElement>(".sh-body > :is(.sh-content, .sh-live-body)")) {
    if ((drawn.get(content) ?? "") === mask) continue;
    drawn.set(content, mask);
    content.style.setProperty("-webkit-mask-image", mask);
    content.style.setProperty("mask-image", mask);
  }
}
