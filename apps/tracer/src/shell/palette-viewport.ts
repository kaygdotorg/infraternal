// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Keeps the phone's search palette clear of everything the system draws (#691, D427). iOS Safari does
 * not shrink the layout viewport for its keyboard: it shrinks the visual viewport, so a panel sized in the layout
 * viewport ends under the keyboard. While the palette is open this follows the visual viewport and writes three
 * numbers on the stage; the style sheet places and sizes the palette from them: its top below the status bar, and its
 * last result above the keyboard, or above the floating bars when there is no keyboard.
 */

/** A visual viewport shorter than this share of the screen is a keyboard that is up. */
const KEYBOARD_SHARE = 0.62;
/** The tallest visual viewport seen: the screen without a keyboard (a desktop window resized to a keyboard's height counts too). */
let tallest = 0;
/** True when the visual viewport is far shorter than it has been: a keyboard is up. */
export function keyboardUp(): boolean {
  const height = window.visualViewport?.height ?? innerHeight;
  tallest = Math.max(tallest, height, innerHeight);
  return height < tallest * KEYBOARD_SHARE;
}

/** The space left between the palette and the keyboard or the bars, in pixels. */
const BREATH = 12;

/** Follows the visual viewport for as long as the palette is open; returns the way to stop. */
export function followPaletteViewport(stage: HTMLElement, palette: HTMLElement, isPhone: () => boolean, barsHeight: () => number): () => void {
  const view = window.visualViewport;
  let following = false;
  const write = (): void => {
    if (!isPhone()) return;
    const height = view?.height ?? innerHeight;
    const keyboard = keyboardUp();
    stage.style.setProperty("--sh-vv-top", `${view?.offsetTop ?? 0}px`);
    stage.style.setProperty("--sh-vv-height", `${height}px`);
    stage.style.setProperty("--sh-palette-bottom", `${keyboard ? BREATH : barsHeight() + BREATH * 2}px`);
  };
  const start = (): void => { if (following) return; following = true; write(); view?.addEventListener("resize", write); view?.addEventListener("scroll", write); window.addEventListener("resize", write); };
  const stop = (): void => { if (!following) return; following = false; view?.removeEventListener("resize", write); view?.removeEventListener("scroll", write); window.removeEventListener("resize", write); };
  const watch = new MutationObserver(() => { if (palette.hidden) stop(); else start(); });
  watch.observe(palette, { attributes: true, attributeFilter: ["hidden"] });
  if (!palette.hidden) start();
  return () => { watch.disconnect(); stop(); for (const name of ["--sh-vv-top", "--sh-vv-height", "--sh-palette-bottom"]) stage.style.removeProperty(name); };
}
