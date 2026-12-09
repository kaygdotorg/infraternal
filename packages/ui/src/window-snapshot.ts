// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A cheap, exact picture of a window to carry while it is dragged (owner, 2026-12-05, #691: "its real pill, title and current content at the
 * exact target size and position, captured once at drag start, then one layer moved per frame").
 *
 * A deep clone of the whole window, with its scrollback, its edge layers and their blurs, stalled the start of a drag by 74 to 124 ms (J1842).
 * {@link snapshotWindow} makes a copy that costs a few hundred nodes whatever the window holds:
 * - the window's own box and classes, and its header (the pill and its actions) whole, since that is small;
 * - in each scrolling area, only the rows that are on screen, behind a spacer as tall as the rows above them, so the copy shows what the
 *   window shows now, at the same scroll position;
 * - a `<canvas>` (a terminal's picture) becomes a canvas holding one bitmap of what it shows, drawn at the size the copy is shown at;
 * - no edge layers, dividers or anything floating over the window: the copy has no backdrop of its own to paint.
 * The result carries no ids and does nothing when touched. Move and resize it with `translate` and `scale` only: it keeps the window's own
 * size and never lays out again.
 *
 * Ported from j1752 8659607986 onto the product shell; the canvas scale is the product's own (a full-size bitmap uploaded a texture many times
 * larger than the pointer can show: 11 ms of composite at the press in Safari).
 */

/** What is left out of a snapshot: layers that exist only to blur or to catch the pointer, and anything floating over the window. */
const SKIP = ".ui-edge, .ui-edge-shield, .ui-split, .ui-anchored-popover, .ui-overlay-surface, .sh-window-divider, iframe, video, object, script";

/** How many elements one snapshot may hold: past this the rest of a scrolling area is left out, so the cost never grows with the window's content. */
const BUDGET = 400;

/** The state shared by one copy: how many elements may still be made, and the scale canvases are drawn at. */
interface Budget { left: number; readonly scale: number }

/** True when `child` shows inside the scrolling `area`. */
function shows(area: HTMLElement, child: HTMLElement): boolean {
  const top = child.offsetTop - area.offsetTop;
  return top + child.offsetHeight >= area.scrollTop - 8 && top <= area.scrollTop + area.clientHeight + 8;
}

/** Copies one node and what is under it, within the budget. */
function copyNode(node: Node, budget: Budget): Node | null {
  if (budget.left <= 0) return null;
  // An icon is a small drawing: copied whole. Without this every icon of the header was left out of the copy. Every element of the
  // drawing counts against the budget, so a large diagram is left out instead of blowing it, and its ids go like everyone else's
  // (a second `<linearGradient id>` in the page would take over the live window's `url(#…)` references).
  if (node instanceof SVGElement) {
    const size = 1 + node.getElementsByTagName("*").length;
    if (size > budget.left) return null;
    budget.left -= size;
    const copy = node.cloneNode(true) as SVGElement;
    copy.removeAttribute("id");
    for (const marked of copy.querySelectorAll("[id]")) marked.removeAttribute("id");
    return copy;
  }
  if (!(node instanceof HTMLElement)) return node.nodeType === Node.TEXT_NODE ? node.cloneNode() : null;
  if (node.matches(SKIP)) return null;
  budget.left--;
  if (node instanceof HTMLCanvasElement) {
    const copy = document.createElement("canvas");
    copy.className = node.className;
    copy.style.cssText = node.style.cssText;
    copy.style.width = `${node.offsetWidth}px`;
    copy.style.height = `${node.offsetHeight}px`;
    if (node.width && node.height) {
      copy.width = Math.max(1, Math.round(node.width * budget.scale));
      copy.height = Math.max(1, Math.round(node.height * budget.scale));
      try { copy.getContext("2d")?.drawImage(node, 0, 0, copy.width, copy.height); } catch { /* A canvas that cannot be read (a lost GPU context) is carried empty. */ }
    }
    return copy;
  }
  const copy = node.cloneNode(false) as HTMLElement;
  copy.removeAttribute("id");
  const kids = [...node.childNodes];
  const scrolls = node.scrollHeight > node.clientHeight + 4 && /auto|scroll/.test(getComputedStyle(node).overflowY);
  // In a scrolling area only the rows on screen are copied, after one spacer as tall as the rows above them.
  let begin = 0;
  if (scrolls) {
    copy.dataset.snapTop = String(node.scrollTop);
    begin = Math.max(0, kids.findIndex((child) => child instanceof HTMLElement && shows(node, child)));
    const first = kids.find((child): child is HTMLElement => child instanceof HTMLElement), at = kids[begin];
    if (begin > 0 && first && at instanceof HTMLElement) {
      const spacer = document.createElement("div");
      spacer.style.height = `${Math.max(0, at.offsetTop - first.offsetTop)}px`;
      copy.append(spacer);
    }
  }
  for (let i = begin; i < kids.length && budget.left > 0; i++) {
    const child = kids[i]!;
    if (scrolls && i > begin && child instanceof HTMLElement && !shows(node, child)) break;
    const made = copyNode(child, budget);
    if (made) copy.append(made);
  }
  return copy;
}

/**
 * The picture of `source` to carry: a light copy of its box, header and visible content, at its current size, with its canvases drawn at
 * `scale` of their pixels (the size the copy is mostly shown at). It is not attached anywhere: put it in the page, then call
 * {@link settleSnapshot} so its scrolling areas show the rows the source shows.
 */
export function snapshotWindow(source: HTMLElement, scale = 1): HTMLElement {
  const copy = copyNode(source, { left: BUDGET, scale: Math.min(1, Math.max(0.05, scale)) }) as HTMLElement;
  for (const attribute of ["data-window-id", "data-maximised", "data-flying", "data-lifted", "aria-current"]) copy.removeAttribute(attribute);
  copy.setAttribute("aria-hidden", "true");
  copy.inert = true;
  copy.style.cssText = `position:relative;left:auto;top:auto;width:${source.offsetWidth}px;height:${source.offsetHeight}px`;
  return copy;
}

/** Puts each scrolling area of an attached snapshot at the scroll position its source had. Call it once, after the snapshot is in the page. */
export function settleSnapshot(copy: HTMLElement): void {
  for (const area of [copy, ...copy.querySelectorAll<HTMLElement>("[data-snap-top]")]) if (area.dataset.snapTop !== undefined) area.scrollTop = Number(area.dataset.snapTop);
}
