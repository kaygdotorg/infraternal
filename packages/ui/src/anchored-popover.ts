/**
 * The anchored popover (D125, D127, D160): a floating card that opens from a window's header control and stays
 * inside that window. It is the shared placement and motion for every popover a window header opens; the
 * session manager uses it, and the details popover can adopt it.
 *
 * - Material: the caller's content sits in an `.ui-overlay-surface` (the one overlay material), so content
 *   behind it reads as soft shapes. Nothing here paints a fill of its own.
 * - Placement: under the anchor, aligned to its start or end edge, and kept one window-header inset away from
 *   the window's edges on every side, so at its maximum height the gap is the same left, right and bottom.
 *   The visible viewport and an optional bottom limit (a key tray) only ever shrink it further.
 * - Motion: a pointer open grows from the anchor (scale 0.96 → 1 with opacity, 200 ms strong ease-out); closing
 *   is quicker (130 ms). Keyboard opens and closes are instant: the popover reads the input source (input-source.ts) itself,
 *   when it opens and when it closes, so no caller passes (or can get wrong) whether a key caused it (#427). Web Animations without fill leave nothing
 *   transformed at rest, so text stays crisp (TASTE section 5).
 * - At a point: `at` places it at a pointer position (a right-click) instead of under the anchor: it opens down and
 *   right of the point, flips to the other side when it would leave the screen, and is kept one inset inside the
 *   screen. The anchor then only names the thing the menu is about (it gets `aria-expanded` and the focus back).
 * - Dismissal: a press outside (the anchor toggles it itself) or Escape closes it, and so does the anchor leaving the visible area.
 * - It moves with its anchor (TASTE: anchored popovers move with their anchor). An anchor inside a window gets its popover INSIDE that
 *   window, positioned in the window's own coordinates, so whatever moves the window moves the popover in the same frame and by the same
 *   amount: the camera's pan and zoom, a column's scroll, a layout change. Following from script is always a frame behind, and a native
 *   scroll on the compositor is behind by more; mounting it in the window cannot lag. An anchor outside any window (the sidebar's
 *   footer) floats over the screen, which does not move.
 */
import { attachGlassBed, type GlassBed } from "./glass-bed";
import { currentUiScale } from "./ui-scale";
import { EASE_OUT } from "./motion";
import { triggeredByKeyboard } from "./input-source";

/** What a caller may still want to know for its own reasons (where to put focus): which input opened a popover. Motion never takes it from here. */
export type PopoverSource = "pointer" | "keyboard";

/** What an anchored popover needs: where it floats, what it is anchored to, its name, and how it lines up. */
export interface AnchoredPopoverOptions {
  /** The positioned ancestor the popover is appended to (the screen). */
  stage: HTMLElement;
  anchor: HTMLElement;
  /** Accessible name of the dialog. */
  label: string;
  /** Extra classes on the root, next to `ui-overlay-surface`. */
  className?: string;
  /** Which anchor edge the popover lines up with. Default `start`. */
  align?: "start" | "centre" | "end";
  /**
   * Which side of the anchor it opens on. Default `below`. `above` is for an anchor at the bottom of its screen (the
   * sidebar's profile pill): the popover grows upward from the anchor and keeps the same gap. `auto` (a list such as a select's)
   * opens below and flips above the anchor when its content does not fit below and there is more room above; either way it is
   * sized to the room between the bars ({@link KEEP_CLEAR}).
   */
  side?: "below" | "above" | "auto";
  /**
   * Size to the content (a short menu) instead of the full `maxWidth`; `maxWidth` still caps it. The popover is
   * measured after the caller has filled it, so call `place()` again once the rows are in.
   */
  hug?: boolean;
  maxWidth?: number;
  /** Opens at this point (client coordinates) instead of under the anchor; see the module doc. */
  at?: { x: number; y: number };
  /**
   * With `at`: how the popover lines up with the point's x. `start` (default) puts its left edge there, as a right-click menu does;
   * `centre` centres it on the point, for a callout over a text selection. With `side: "above"` the point is where its bottom edge
   * goes, and it falls below the point only when there is no room above.
   */
  atAlign?: "start" | "centre";
  /**
   * With `at`: the client box the popover must stay inside, instead of the whole screen (a callout over a window's text stays
   * in that window's content area). Read on every placement. It is kept one inset inside this box on every side.
   */
  bounds?(): { left: number; top: number; right: number; bottom: number } | undefined;
  /**
   * With `at` and `side: "above"`: client boxes the popover must not cover (a window's title pill). When opening above the
   * point would cover one, it opens below instead, at `atBelow`.
   */
  avoid?(): { left: number; top: number; right: number; bottom: number }[];
  /**
   * With `at`: put the shared glass bed under the popover (glass-bed.ts), so nothing behind it can be read through it. For a small
   * card over dense content, such as a callout over terminal text, the card's own backdrop blur fades at its edges and shows the
   * page; the bed blurs from well outside the card. The popover is then `position: fixed` in the page, at client coordinates,
   * because the bed is.
   */
  glassBed?: boolean;
  /** With `side: "above"` and `avoid`: the y where its top edge goes when it opens below the point instead. Default `at.y`. */
  atBelow?: number;
  /** The y below which the popover must not reach (a key tray's top); read on every placement. */
  bottomLimit?(): number | undefined;
  /** Positions against the stage when a narrow window would clip the menu. */
  withinWindow?: boolean;
}

/** The handle of an open popover: its `root` to fill, `place()` to re-measure, `close()` to dismiss. */
export interface AnchoredPopover {
  readonly root: HTMLElement;
  /** Re-places it, for content whose size changed. */
  place(): void;
  /**
   * Closes it: with a short fade after a pointer or touch, at once after a key. The argument is ignored (motion reads the input
   * source itself); it is accepted only so wrappers that still carry a source for their own focus handling keep compiling.
   */
  close(source?: PopoverSource): void;
}

/** The window header's padding: the gap kept between the popover and its window's edges. */
const INSET = 8;
/**
 * The gutter a popover keeps from the screen's edges: the shell's window inset (16), the same gutter windows and bars keep on a phone. A tall menu
 * never touches the bottom edge (J1752), and a menu anchored to a screen-level control never touches a side (D468, J1957).
 */
const EDGE = 16;
const reduced = (): boolean => matchMedia("(prefers-reduced-motion: reduce)").matches;

/**
 * The mark of a bar that floats over the windows (a phone's page bar and tab bar): `data-keep-clear` on it. A popover never runs
 * under one: it ends above a bar in the lower half of the screen and starts below a bar in the upper half (owner via J1959,
 * 2026-12-08: the open Terminal font list ran under the floating window bar and the dock).
 */
export const KEEP_CLEAR = "data-keep-clear";

/**
 * How tall a popover's content wants to be. A select's rows scroll in a child box with its own height cap, so the popover's own scroll
 * height reads only what is shown: the tallest child, up to its own cap, plus the popover's padding and border, is what it wants.
 */
function contentHeight(root: HTMLElement): number {
  let height = root.scrollHeight;
  const frame = root.offsetHeight - root.clientHeight + (Number.parseFloat(getComputedStyle(root).paddingTop) || 0) + (Number.parseFloat(getComputedStyle(root).paddingBottom) || 0);
  for (const child of root.children) {
    const cap = Number.parseFloat(getComputedStyle(child).maxHeight);
    height = Math.max(height, Math.min((child as HTMLElement).scrollHeight, Number.isFinite(cap) ? cap : Infinity) + frame);
  }
  return height;
}

/**
 * Whether a bar marked {@link KEEP_CLEAR} is really shown. A bar can keep its box while it is put away: the phone's merged bar is inert
 * and faded to `opacity: 0` while the dock is open, and a bar can be `visibility: hidden`. Such a bar covers nothing, so a popover must
 * not make room for it.
 */
function showing(bar: HTMLElement): boolean {
  if (bar.closest("[inert]")) return false;
  const style = getComputedStyle(bar);
  return style.visibility !== "hidden" && style.opacity !== "0";
}

/** The client y range left between the visible bars marked {@link KEEP_CLEAR}: read when a popover is placed, never at rest. */
function clearOfBars(): { top: number; bottom: number } {
  const height = window.visualViewport?.height ?? innerHeight;
  let top = -Infinity, bottom = Infinity;
  for (const bar of document.querySelectorAll<HTMLElement>(`[${KEEP_CLEAR}]`)) {
    const box = bar.getBoundingClientRect();
    if (!box.height || !box.width || !showing(bar)) continue;
    if (box.top + box.height / 2 > height / 2) bottom = Math.min(bottom, box.top);
    else top = Math.max(top, box.bottom);
  }
  return { top, bottom };
}

/** Opens the popover; `onClosed` runs once it has gone. The caller fills `root` before or after. */
export function openAnchoredPopover(options: AnchoredPopoverOptions, onClosed: () => void): AnchoredPopover {
  const { stage, anchor } = options;
  const root = document.createElement("section");
  root.className = `ui-overlay-surface ui-anchored-popover ${options.className ?? ""}`.trim();
  root.setAttribute("role", "dialog");
  root.setAttribute("aria-label", options.label);

  const above = options.side === "above";
  // The side it actually opened on, set by every placement: an `auto` list (and an `above` one with no room) resolves its side
  // there, and the open and close motion must start from that side, never from the side asked for (#830, D471).
  let opensUp = above;
  const placeAt = (at: { x: number; y: number }): void => {
    const screen = stage.getBoundingClientRect();
    const view = window.visualViewport;
    const region = options.bounds?.();
    const right = Math.min(screen.right, view ? view.offsetLeft + view.width : innerWidth, region?.right ?? Infinity) - INSET;
    const bottom = Math.min(screen.bottom, view ? view.offsetTop + view.height : innerHeight, region?.bottom ?? Infinity) - INSET;
    const leftEdge = Math.max(screen.left, region?.left ?? screen.left), topEdge = Math.max(screen.top, region?.top ?? screen.top);
    root.style.maxWidth = `${Math.round(Math.min(options.maxWidth ?? 400, right - leftEdge - INSET))}px`;
    const width = root.offsetWidth, height = root.offsetHeight;
    const wanted = options.atAlign === "centre" ? at.x - width / 2 : at.x;
    const left = Math.round(Math.max(leftEdge + INSET, Math.min(wanted, right - width)));
    // Opens below the point and flips above it when the room below is smaller than the menu and the room above is larger;
    // an `above` popover prefers the other way round, and gives up above when that would cover a box it must avoid.
    const roomAbove = at.y - topEdge, roomBelow = bottom - at.y;
    let flip = above ? roomAbove >= height || roomAbove >= roomBelow : height > roomBelow && roomAbove > roomBelow;
    const covers = (y: number): boolean => (options.avoid?.() ?? []).some((box) => left < box.right && left + width > box.left && y < box.bottom && y + height > box.top);
    if (above && flip && covers(at.y - height)) flip = false;
    opensUp = flip;
    const top = Math.round(Math.max(topEdge + INSET, flip ? at.y - height : Math.min(above ? options.atBelow ?? at.y : at.y, bottom - height)));
    // A popover with a glass bed is fixed in the page, so its coordinates are the client's, not the stage's.
    const [originX, originY] = options.glassBed ? [0, 0] : [screen.left, screen.top];
    root.style.left = `${left - originX}px`;
    root.style.top = `${top - originY}px`;
    root.style.maxHeight = `${Math.max(0, Math.floor(bottom - top))}px`;
    root.style.transformOrigin = `${Math.round(at.x - left)}px ${flip ? "100%" : "0"}`;
  };
  // Inside the anchor's window, unless the popover opens upward from a screen-level anchor (see the header comment).
  const inside = above || options.at || options.withinWindow === false ? null : anchor.closest<HTMLElement>(".ui-window");
  const placeBox = (): void => {
    if (options.at) { placeAt(options.at); return; }
    const box = anchor.getBoundingClientRect();
    if (inside) {
      // The window's own coordinates: `zoom` is whatever scale sits above the window (the camera), so every number below is in the
      // window's layout pixels, and the popover scales and moves with it. Positions are relative to the window's padding box.
      const hr = inside.getBoundingClientRect();
      const zoom = hr.width / inside.offsetWidth || 1;
      const frame = getComputedStyle(inside);
      const bl = parseFloat(frame.borderLeftWidth) || 0, bt = parseFloat(frame.borderTopWidth) || 0;
      const aLeft = (box.left - hr.left) / zoom - bl, aRight = (box.right - hr.left) / zoom - bl, aBottom = (box.bottom - hr.top) / zoom - bt;
      const aTop = (box.top - hr.top) / zoom - bt;
      const bars = clearOfBars();
      const innerW = inside.clientWidth, innerH = inside.clientHeight;
      const room = Math.min((options.maxWidth ?? 400) * currentUiScale(), innerW - INSET * 2);
      // An absolutely placed box shrinks to the room right of its current `left`, so a hugging popover is measured from the left edge;
      // measured where it last stood, it reads narrower than it will be and the clamp below lets it run past the edge (J1957).
      if (options.hug) { root.style.width = ""; root.style.left = "0px"; root.style.maxWidth = `${Math.round(room)}px`; }
      const width = options.hug ? Math.min(room, root.offsetWidth) : room;
      const wanted = options.align === "end" ? aRight - width
        : options.align === "centre" ? (aLeft + aRight - width) / 2 : aLeft;
      const left = Math.round(Math.max(INSET, Math.min(wanted, innerW - INSET - width)));
      // The visible area only ever shrinks it (a window taller than the screen, a key tray).
      const visible = Math.min(options.bottomLimit?.() ?? Infinity, (window.visualViewport?.height ?? innerHeight) - EDGE, bars.bottom - INSET);
      const bottom = Math.min(innerH - EDGE, (visible - hr.top) / zoom - bt);
      root.style.left = `${left}px`;
      if (!options.hug) root.style.width = `${Math.round(room)}px`;
      // Opens below its anchor and is capped to the room under it (it then scrolls). It stays inside its window. No height is read here, except
      // for an `auto` list, so placing costs no layout of its own (a flip that measured the menu added a long task when the version panel opened).
      const top = Math.round(aBottom + INSET);
      if (options.side === "auto") {
        // A list that does not fit below flips above its anchor when there is more room there, from under the window's top or a top bar.
        const ceiling = Math.max(INSET, (bars.top + INSET - hr.top) / zoom - bt);
        const roomAbove = aTop - INSET - ceiling, roomBelow = bottom - top;
        if (contentHeight(root) > roomBelow && roomAbove > roomBelow) {
          root.style.top = "auto";
          root.style.bottom = `${Math.round(innerH - (aTop - INSET))}px`;
          root.style.maxHeight = `${Math.max(0, Math.floor(roomAbove))}px`;
          root.style.transformOrigin = `${Math.round(aLeft + (aRight - aLeft) / 2 - left)}px 100%`;
          opensUp = true;
          return;
        }
        root.style.bottom = "";
      }
      root.style.top = `${top}px`;
      root.style.maxHeight = `${Math.max(0, Math.floor(bottom - top))}px`;
      root.style.transformOrigin = `${Math.round(aLeft + (aRight - aLeft) / 2 - left)}px 0`;
      opensUp = false;
      return;
    }
    const screen = stage.getBoundingClientRect();
    // An anchor outside any window (the sidebar's footer, the "+" beside the top pill) is bounded by the screen it floats over.
    const win = screen;
    // The screen's gutter, not the window header's padding: nothing frames this popover but the screen itself.
    const inset = EDGE;
    const room = Math.min((options.maxWidth ?? 400) * currentUiScale(), win.width - inset * 2);
    // Measured from the left edge, for the reason given in the window path above.
    if (options.hug) { root.style.width = ""; root.style.left = "0px"; root.style.maxWidth = `${Math.round(room)}px`; }
    const width = options.hug ? Math.min(room, root.offsetWidth) : room;
    const wanted = options.align === "end" ? box.right - width
      : options.align === "centre" ? box.left + (box.width - width) / 2 : box.left;
    const left = Math.round(Math.max(win.left + inset, Math.min(wanted, win.right - inset - width)));
    root.style.left = `${left - screen.left}px`;
    if (!options.hug) root.style.width = `${Math.round(room)}px`;
    const x = Math.round(box.left + box.width / 2 - left);
    const bars = clearOfBars();
    const top = Math.round(box.bottom + INSET);
    const bottom = Math.min(win.bottom - inset, options.bottomLimit?.() ?? screen.bottom, (window.visualViewport?.height ?? innerHeight) - INSET, bars.bottom - INSET);
    const ceiling = Math.max(win.top + inset, screen.top + INSET, bars.top + INSET);
    // An `auto` list flips above when it does not fit below and there is more room above (see the window path).
    const up = above || options.side === "auto" && contentHeight(root) > bottom - top && box.top - INSET - ceiling > bottom - top;
    opensUp = up;
    if (up) {
      const bottom = Math.round(box.top - INSET);
      const limit = ceiling;
      root.style.top = "auto";
      root.style.bottom = `${Math.round(screen.bottom - bottom)}px`;
      root.style.maxHeight = `${Math.max(0, Math.floor(bottom - limit))}px`;
      root.style.transformOrigin = `${x}px 100%`;
      return;
    }
    root.style.bottom = "";
    root.style.top = `${top - screen.top}px`;
    root.style.maxHeight = `${Math.max(0, Math.floor(bottom - top))}px`;
    root.style.transformOrigin = `${x}px 0`;
  };
  // Placed before it is attached: the measurements are read while no new content is pending, so the browser
  // lays out once, after the single write below.
  let bed: GlassBed | undefined;
  /** The open motion's first frame: it starts a little toward its anchor, on whichever side it opened. */
  const openFrom = (): Keyframe => ({ opacity: 0, transform: `translateY(${opensUp ? 4 : -4}px) scale(0.96)` });
  let opening: Animation | undefined;
  /**
   * Places the popover, and the glass bed under it, in step. A list's side is only known once the caller has filled it and
   * placed it again, so a side that changes while it is still opening turns its motion round to match.
   */
  const place = (): void => {
    const was = opensUp;
    placeBox();
    bed?.sync();
    if (opensUp !== was && opening && opening.playState !== "finished") (opening.effect as KeyframeEffect).setKeyframes([openFrom(), { opacity: 1, transform: "none" }]);
  };
  place();
  if (options.at && options.glassBed) {
    root.style.position = "fixed";
    // Above the bed (z-index 1000), which sits in the page.
    root.style.zIndex = "1001";
    document.body.append(root);
    bed = attachGlassBed(root);
    place();
    bed.setOpen(true);
  } else (inside ?? stage).append(root);
  if (!triggeredByKeyboard()) {
    if (reduced()) root.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 160, easing: EASE_OUT });
    else opening = root.animate([openFrom(), { opacity: 1, transform: "none" }], { duration: 200, easing: EASE_OUT });
  }
  anchor.setAttribute("aria-expanded", "true");

  let closed = false;
  const events = new AbortController();
  const close = (): void => {
    if (closed) return;
    closed = true;
    events.abort();
    anchor.setAttribute("aria-expanded", "false");
    bed?.setOpen(false);
    const done = (): void => { root.remove(); bed?.dispose(); onClosed(); };
    if (triggeredByKeyboard() || reduced()) { done(); return; }
    root.style.pointerEvents = "none";
    root.animate([{ opacity: 1, transform: "none" }, { opacity: 0, transform: `translateY(${opensUp ? 2 : -2}px) scale(0.98)` }],
      { duration: 130, easing: EASE_OUT, fill: "forwards" }).onfinish = done;
  };
  // A confirmation anchored inside the popover lives on the body; pressing it must not dismiss the popover.
  document.addEventListener("pointerdown", (event) => {
    const target = event.target as Element;
    if (root.contains(target) || anchor.contains(target) || target.closest?.(".ui-confirm-tip")) return;
    close();
  }, { capture: true, signal: events.signal });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || document.querySelector(".ui-confirm-tip")) return;
    event.stopPropagation();
    close();
    anchor.focus({ preventScroll: true });
  }, { capture: true, signal: events.signal });
  window.addEventListener("resize", place, { signal: events.signal });
  window.visualViewport?.addEventListener("resize", place, { signal: events.signal });
  if (inside) {
    // A press inside the popover is not a press on the window behind it (a terminal would take focus and, on a phone, the keyboard).
    root.addEventListener("click", (event) => event.stopPropagation(), { signal: events.signal });
    // The window changing size moves the anchor within it.
    const resized = new ResizeObserver(place);
    resized.observe(inside);
    events.signal.addEventListener("abort", () => resized.disconnect());
    // The anchor leaving the visible area (the canvas panned away, the window closed) closes it: a popover with nothing to point at is clutter.
    // Only a button that WAS on screen and has left it closes the popover: one opened for a button that was never in view (a script, a test) is not dismissed by that.
    let seen = false;
    const watched = new IntersectionObserver((entries) => { for (const entry of entries) { if (entry.isIntersecting) seen = true; else if (seen) close(); } });
    watched.observe(anchor);
    events.signal.addEventListener("abort", () => watched.disconnect());
  }
  return { root, place, close };
}
