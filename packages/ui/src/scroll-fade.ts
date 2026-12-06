// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shared scroll fade: one helper that marks a scrolling box so the stylesheet can fade the end that has more to see. A page's tall bodies
 * use it down the page; a phone's strip of action buttons uses it sideways. Nothing here runs at rest.
 */

/**
 * Scroll fade (D160): a body that scrolls inside a card must never end at a hard edge in the middle of a row. This marks the
 * scrolling element with `data-fade` (`top`, `bottom` or `top bottom`) while there is more to see in that direction, and the
 * `.ui-scroll-fade` styles (styles.css) fade that edge out with a mask: the last row is cut softly, never mid-glyph, and at the
 * end of the content nothing is faded. One attribute write per change of state; the listeners are passive and the work is a
 * read of three numbers, done in an animation frame at most once per frame.
 */
export function watchScrollFade(node: HTMLElement, axis: "y" | "x" = "y"): () => void {
  node.classList.add("ui-scroll-fade");
  // Sideways (a strip of buttons): the same marks, `left` and `right`, and a short fade only on the side that has more (styles.css, `data-axis="x"`).
  if (axis === "x") node.dataset.axis = "x";
  let frame = 0;
  const update = (): void => {
    frame = 0;
    const top = axis === "x" ? node.scrollLeft > 1 : node.scrollTop > 1;
    const bottom = axis === "x" ? node.scrollLeft + node.clientWidth < node.scrollWidth - 1 : node.scrollTop + node.clientHeight < node.scrollHeight - 1;
    const next = (axis === "x" ? [top ? "left" : "", bottom ? "right" : ""] : [top ? "top" : "", bottom ? "bottom" : ""]).filter(Boolean).join(" ");
    if (next) { if (node.dataset.fade !== next) node.dataset.fade = next; } else if (node.dataset.fade !== undefined) delete node.dataset.fade;
  };
  const schedule = (): void => { if (!frame) frame = requestAnimationFrame(update); };
  node.addEventListener("scroll", schedule, { passive: true });
  // The box can change size, and so can what is in it (a pane opening under a row).
  const observer = new ResizeObserver(schedule);
  observer.observe(node);
  for (const child of node.children) observer.observe(child);
  const mutations = new MutationObserver(() => { for (const child of node.children) observer.observe(child); schedule(); });
  mutations.observe(node, { childList: true });
  schedule();
  return () => {
    node.removeEventListener("scroll", schedule);
    observer.disconnect();
    mutations.disconnect();
    if (frame) cancelAnimationFrame(frame);
    node.classList.remove("ui-scroll-fade");
    delete node.dataset.fade;
    delete node.dataset.axis;
  };
}
