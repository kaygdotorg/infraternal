// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Keeps a stepped auth card's viewport (`.auth-viewport`, auth.css) as tall as the pane inside it, for the setup
 * wizard and the recovery flow alike (#1059).
 *
 * The viewport has a fixed pixel height and hides overflow, so a pane sliding in from the side is clipped; its height
 * eases (`--t-panel`) when it changes. The card sets the height itself on a step change, then calls
 * {@link followPaneHeight} so the viewport keeps up with the pane while the step is shown: an error line appearing
 * glides it, as the motion audit expects.
 *
 * A new width is different. A resize, or a phone turning, re-wraps the pane's text (a long command most of all), and a
 * glide to the new height would hold the old one for 240 ms with the pane's last line hidden under the footer. So a
 * size report with a new width takes its height at once. Heights are the pane's layout size, never `offsetHeight`,
 * which rounds down to whole pixels and lost a 349.34 px pane's last 0.34 px.
 */

/**
 * Follows `pane`'s height into `viewport.style.height` until the returned observer is disconnected. `alive` is asked
 * before each update; when it says no (the card left the page), the observer disconnects itself. By default it asks
 * whether the viewport and the pane are both still in the document.
 *
 * A re-flow jumps with the transition off for one write, then puts back whatever inline transition the caller had
 * set: the recovery card keeps `none` on its first step, and a re-flow must not turn glides on there.
 *
 * A size report of 0 x 0 changes nothing: that is a pane under a `display: none` ancestor, not an empty one, and
 * taking it would collapse the viewport to nothing until the card shows again.
 *
 * ```ts
 * observer?.disconnect();
 * observer = followPaneHeight(viewport, pane, () => card.isConnected);
 * ```
 */
export function followPaneHeight(
  viewport: HTMLElement,
  pane: HTMLElement,
  alive: () => boolean = () => viewport.isConnected && pane.isConnected,
): ResizeObserver {
  /** The pane's width at its last size report; `undefined` until the first one, which is the size it was mounted at. */
  let width: number | undefined;
  const observer = new ResizeObserver(([entry]) => {
    if (!alive()) {
      observer.disconnect();
      return;
    }
    const box = entry?.borderBoxSize[0];
    if (!box || (box.inlineSize === 0 && box.blockSize === 0)) return;
    const reflow = width !== undefined && box.inlineSize !== width;
    width = box.inlineSize;
    const transition = viewport.style.transition;
    if (reflow) viewport.style.transition = "none";
    viewport.style.height = `${box.blockSize}px`;
    if (reflow) {
      void viewport.offsetHeight; // commit the jump before transitions resume
      viewport.style.transition = transition;
    }
  });
  observer.observe(pane);
  return observer;
}
