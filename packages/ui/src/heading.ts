// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shared heading: the one place where a heading's words and its short sticky words are written together.
 *
 * A page heading (and each group heading on a page) can end up as the title in the bar at the top of a phone while its section is
 * under the bar (owner, 2026-12-03: "make sure every Heading has a sticky Heading property where it defines the text that appears in
 * the sticky headers to avoid too long text"). The sticky words are written by hand, short, and cannot be left out: `HeadingWords.sticky`
 * is required, so a heading made without it is a type error. The bar only ever reads `stickyOf`, never the long words.
 *
 * Use `createHeading` to make a heading and `setHeading` to change one. Do not write `textContent` on a heading.
 * `STICKY_MAX` is the longest sticky text; a check in the preview suite also measures every sticky text at 375 px wide.
 */

/** The words of a heading: what the page shows, and what the sticky bar shows. */
export interface HeadingWords {
  /** The words on the page. */
  text: string;
  /** The short words in the sticky bar (required: no sticky bar ever shows a long heading). */
  sticky: string;
}

/** The longest sticky text, in characters. At the bar's size (17 px semibold) 28 characters fit in 375 px minus both insets with room to spare. */
export const STICKY_MAX = 28;

/** Makes a heading element with its words and its sticky words. */
export function createHeading(tag: "h1" | "h2" | "h3", className: string, words: HeadingWords): HTMLHeadingElement {
  const node = document.createElement(tag);
  node.className = className;
  setHeading(node, words);
  return node;
}

/** Changes a heading's words and sticky words, and writes nothing when neither changed (a selection in the page survives a repaint). */
export function setHeading(node: HTMLElement, words: HeadingWords): void {
  if (node.textContent !== words.text) node.textContent = words.text;
  if (node.dataset.sticky !== words.sticky) node.dataset.sticky = words.sticky;
}

/** The words the sticky bar shows for a heading: its sticky words. A heading without them (a data-driven one) shows nothing wrong: the bar falls back to a cut of the text. */
export function stickyOf(node: HTMLElement): string {
  return node.dataset.sticky ?? (node.textContent ?? "").slice(0, STICKY_MAX).trim();
}
