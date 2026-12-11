// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The phone's sidebar as a slide-over (D487, #691; kayg, 2026-12-09: "instead of a a drawer, can we do a slide-over", opened "from both
 * finger swipes from left to right when unfocused and the sidebar button (bottom left tab bar button ofc)").
 *
 * What it does. The sidebar (every section and the Inbox, D459) lies still under the page. Opening slides the whole page and its bar to
 * the right as one card with rounded corners, until a strip of it ({@link STRIP_SHARE} of the screen) is left at the right edge; the
 * sidebar brightens from under a dim veil as the card leaves it. Styles: shell.css, "the phone's slide-over".
 *
 * How it opens and closes.
 * - It follows the shell's own open state: the bar's round section button, a sidebar row, a shortcut or the address change that state,
 *   and the card moves to match in the same task. A change made from the keyboard is instant.
 * - A swipe from left to right anywhere on the page opens it, unless a field or a terminal has the keyboard focus, the finger starts on
 *   something that scrolls sideways and is not at its start, on a slider, or on a row with its own sideways swipe. At the left edge, when
 *   there is a page to go back to, the edge swipe stays "back" (`phone-swipes.ts`).
 * - A tap on the strip, or a swipe from right to left on the strip or the sidebar, closes it.
 * - While a finger holds it the card follows the finger 1:1, starting from the first pixel after the swipe is recognised, so it never
 *   jumps. On release it goes on the way the finger was moving, or, after a slow release, to the nearer side. A finger that lands on
 *   the moving card catches it where it is.
 * - The settle plays the product ease-out (`EASE_OUT`) on the compositor; its duration makes its first frames as fast as the finger was,
 *   within {@link MIN_MS} to {@link MAX_MS}. A button's open takes {@link OPEN_MS}, a close {@link CLOSE_MS}. Reduced motion is instant.
 *
 * What it costs, and why. Only `transform` and `opacity` change while it moves; nothing is laid out. The shell's state is written at the
 * tap, before the first frame, never in the middle of the motion. Measured on the JSLIDE mockup (#691 comments 132730, 132958, 133126):
 * - The card, the bar and the sidebar keep their own compositor layers for as long as the shell is in phone layout. Building them when a
 *   motion starts held its first frame back by 250 to 1,000 ms in the iPhone Simulator (8 of 8 opens); kept, they cost about 41 MB in
 *   Safari at 3x. The sidebar is laid out only as wide as the card's travel, not the screen, because the strip always covers the rest.
 * - Only the card's background is rounded. Clipping the page to the corners cost 150 to 250 ms more before each first frame, because
 *   every glass layer inside then needs a rounded mask.
 * - The card's background is a still copy of the page background, taken on the press; an animated shader look shows still while the
 *   page is aside.
 */
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import { triggeredByKeyboard } from "../../../../packages/ui/src/input-source";

/** What the slide-over needs from the shell. */
export interface SlideOverHost {
  /** The shell's root (`.sh-root`); the sidebar and the page are its children. */
  readonly root: HTMLElement;
  /** The phone bar, which moves with the page. */
  readonly dock: HTMLElement;
  sidebarOpen(): boolean;
  toggleSidebar(): void;
  /** Called after every change of the shell's state, the sidebar's open state among them. */
  onChange(listener: () => void): () => void;
  canGoBack?(): boolean;
}

/** The share of the screen's width that stays showing of the page while the sidebar is open (kayg's reference: 117 of 440 pt). */
export const STRIP_SHARE = 0.27;
/** How far a finger moves, in CSS pixels, before a swipe is recognised. */
const SLOP = 8;
/** The strip at the screen's left edge, in CSS pixels, whose swipe stays "back" when there is a page to go back to. */
const EDGE = 24;
/** The veil over the covered sidebar, at its darkest (the reference dims it by about a third). */
const VEIL = 0.35;
/** How long a button's open lasts, in ms. */
const OPEN_MS = 280;
/** How long a button's close lasts, in ms: an exit is a little shorter than its entry. */
const CLOSE_MS = 240;
/** The shortest settle after a swipe, in ms, so a fast flick still reads as motion. */
const MIN_MS = 120;
/** The longest settle, in ms: the product's motion ceiling (TASTE, motion: at or under 300 ms). */
const MAX_MS = 300;
/** `EASE_OUT` (0.23, 1, 0.32, 1) starts at 1 / 0.23 of its average speed: a settle of distance d matching speed v lasts this × d / v. */
const CURVE_START = 1 / 0.23;
/** A release faster than this (px per ms) goes the way the finger went, however far it got. */
const FLICK = 0.3;
/** The finger's speed is measured over its last moves within this window, in ms. */
const SPEED_WINDOW = 80;

/** One finger's drag, from its first touch to its lift. */
interface Drag {
  readonly id: number;
  readonly x0: number;
  readonly y0: number;
  /** Where the card was when the finger landed. */
  readonly from: number;
  /** Whether the sidebar was closed at the start: a closed one only opens by a swipe, an open one only closes. */
  readonly opening: boolean;
  claimed: boolean;
  /** The recognised slop, taken off the finger's travel so the card starts from where it was, without a jump. */
  offset: number;
  /** Recent `[time, card x]` pairs, for the speed at release. */
  readonly samples: Array<[number, number]>;
}

/** Whether `element` sits in something that scrolls sideways and is not at its start (that swipe belongs to the scroller). */
function inSidewaysScroller(element: Element | null, stop: Element): boolean {
  for (let node = element; node && node !== stop; node = node.parentElement) {
    if (node.scrollWidth > node.clientWidth + 1 && node.scrollLeft > 1) {
      const overflow = getComputedStyle(node).overflowX;
      if (overflow === "auto" || overflow === "scroll") return true;
    }
  }
  return false;
}

/** Whether the keyboard is in a field or a terminal: then a sideways swipe is the person's, not the sidebar's (kayg: "when unfocused"). */
function editing(): boolean {
  const active = document.activeElement;
  return active instanceof Element && Boolean(active.closest("input, textarea, select, [contenteditable]:not([contenteditable='false']), .terminal-host"));
}

/** The page background as one `background` value, for the moving card (the real one stays behind the shell). */
function pageBackground(root: HTMLElement): string {
  const screen = root.closest(".terminal-screen") ?? document.body;
  const fallback = screen.querySelector<HTMLElement>(".ui-shader-backdrop-fallback");
  const colourOf = (element: Element | null): string | undefined => {
    const colour = element ? getComputedStyle(element).backgroundColor : undefined;
    return colour && colour !== "rgba(0, 0, 0, 0)" && colour !== "transparent" ? colour : undefined;
  };
  const colour = colourOf(screen) ?? colourOf(document.body) ?? colourOf(document.documentElement) ?? "black";
  const image = fallback && fallback.offsetWidth > 0 ? getComputedStyle(fallback).backgroundImage : "none";
  return image && image !== "none" ? `${image}, ${colour}` : colour;
}

/**
 * Mount the slide-over on a shell in phone layout. Returns its disposer, which puts the shell back as it was (the shell calls it when it
 * leaves phone layout, and mounts it again when it comes back).
 */
export function mountSlideOver(host: SlideOverHost): () => void {
  const { root, dock } = host;
  const main = root.querySelector<HTMLElement>(":scope > .sh-main");
  const sidebar = root.querySelector<HTMLElement>(":scope > .sh-sidebar");
  if (!main || !sidebar) return () => undefined;
  const events = new AbortController();
  const { signal } = events;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");

  const veil = document.createElement("div");
  veil.className = "sh-slide-veil";
  const card = document.createElement("div");
  card.className = "sh-slide-card";
  main.prepend(card);
  const catcher = document.createElement("button");
  catcher.type = "button";
  catcher.className = "sh-slide-catch";
  catcher.setAttribute("aria-label", "Close sidebar");
  root.append(veil, catcher);
  // The layers stay built while the shell is in phone layout (see the module doc): the page and the bar on theirs, the sidebar on its own.
  for (const element of [main, dock, sidebar]) element.toggleAttribute("data-slide-layer", true);
  veil.style.opacity = String(VEIL);

  /** How far the card goes when open, in CSS pixels; measured at mount and on every resize, never during a motion. */
  let travel = 0;
  function measure(): void {
    travel = Math.round(root.clientWidth * (1 - STRIP_SHARE));
    root.style.setProperty("--sh-slide-travel", `${travel}px`);
  }
  measure();
  window.addEventListener("resize", () => { if (!x) measure(); else if (aim && !motion.length && !drag) { measure(); place(travel); } }, { signal });

  /** Where the card is now (0 = closed, `travel` = open). */
  let x = 0;
  /** Where the card is going: open or closed. */
  let aim = host.sidebarOpen();
  let motion: Animation[] = [];
  let drag: Drag | undefined;
  /** What this module last told the shell, or heard from it: only a real change of the shell's open state moves the card. */
  let seen = aim;

  /** Copy the page background onto the card, on a press before the tap; an unchanged value writes nothing. */
  function warm(): void {
    const background = pageBackground(root);
    if (card.style.background !== background) card.style.background = background;
  }

  /**
   * The card ready for its first frame: its background copied, the sidebar and veil shown under it. Idempotent. The card is still square
   * and covers the screen, so this changes nothing on screen.
   */
  function prepare(): void {
    warm();
    if (main!.hasAttribute("data-out")) return;
    main!.toggleAttribute("data-out", true);
    sidebar!.toggleAttribute("data-shown", true);
    veil.toggleAttribute("data-shown", true);
  }

  /** Back to rest: an open card keeps its place; a closed one drops its transform and corners, so the page lays out as without it. */
  function settled(open: boolean): void {
    catcher.toggleAttribute("data-shown", open);
    if (open) return;
    for (const element of [main!, dock]) element.style.removeProperty("transform");
    card.style.removeProperty("border-radius");
    main!.removeAttribute("data-out");
    sidebar!.removeAttribute("data-shown");
    veil.removeAttribute("data-shown");
    veil.style.opacity = String(VEIL);
  }

  const shift = (at: number): string => `translate3d(${at}px, 0, 0)`;
  const dim = (at: number): string => String(VEIL * (1 - at / Math.max(1, travel)));

  /** Put the card at `at` now (a finger's move). Writes only transform and opacity, and the card's corners once per motion. */
  function place(at: number): void {
    x = at;
    // The corners round only once the card leaves rest: at rest a rounded card would show the sidebar in the screen's corners. Written on
    // the card itself, not as an attribute on the page, so only the card restyles.
    if (at > 0 && !card.style.borderRadius) card.style.borderRadius = "calc(var(--r-lg) * 2)";
    main!.style.transform = shift(at);
    dock.style.transform = shift(at);
    veil.style.opacity = dim(at);
  }

  /** Stop a running motion where the card is on screen now. */
  function catchCard(): void {
    if (!motion.length) return;
    const now = new DOMMatrixReadOnly(getComputedStyle(main!).transform).m41;
    for (const animation of motion) animation.cancel();
    motion = [];
    place(now);
  }

  /** Make the shell's own state match where the card is going, in the task that starts the motion. Idempotent. */
  function commit(open: boolean): void {
    if (host.sidebarOpen() === open) return;
    seen = open;
    host.toggleSidebar();
  }

  /**
   * Move the card to open or closed. `speed` is the finger's speed toward that side in px/ms (0 for a button), which sets the duration so
   * the motion starts as fast as the finger moved. Interruptible: a new call or a finger starts from wherever the card is.
   */
  function go(open: boolean, speed: number, instant = false): void {
    catchCard();
    aim = open;
    const to = open ? travel : 0;
    const distance = Math.abs(to - x);
    if (open) prepare();
    // The strip takes a tap from the start of an opening, so a tap during the motion turns it back.
    catcher.toggleAttribute("data-shown", open);
    commit(open);
    if (instant || reduced.matches || distance < 0.5) {
      place(to);
      settled(open);
      return;
    }
    let ms = open ? OPEN_MS : CLOSE_MS;
    if (speed > 0.05) ms = Math.min(MAX_MS, Math.max(MIN_MS, (CURVE_START * distance) / speed));
    else ms = Math.max(MIN_MS, ms * Math.min(1, distance / Math.max(1, travel) + 0.25));
    const from = x;
    // The duration is the speed's, so the motion gate cannot read it from this call: it holds OPEN_MS, CLOSE_MS, MIN_MS and MAX_MS
    // instead (motion-speed.test.ts), and both branches above stay inside them.
    const slideTiming: KeyframeAnimationOptions = { duration: ms, easing: EASE_OUT };
    // The end state goes inline first, so when each animation ends (and drops its effect) the card is already where it stops.
    place(to);
    motion = [
      main!.animate([{ transform: shift(from) }, { transform: shift(to) }], slideTiming),
      dock.animate([{ transform: shift(from) }, { transform: shift(to) }], slideTiming),
      veil.animate([{ opacity: dim(from) }, { opacity: dim(to) }], slideTiming),
    ];
    const lead = motion[0]!;
    lead.addEventListener("finish", () => {
      if (motion[0] !== lead) return;
      motion = [];
      settled(open);
    }, { signal });
  }

  // The round section button: copy the background on the press, so the tap's own task only starts the motion.
  root.addEventListener("pointerdown", (event) => {
    if (event.target instanceof Element && event.target.closest(".sh-section-button") && !host.sidebarOpen()) warm();
  }, { capture: true, signal });
  catcher.addEventListener("click", () => { if (!drag?.claimed) go(false, 0, triggeredByKeyboard()); }, { signal });

  // Every change of the shell's open state (the section button, a row chosen, a shortcut, the address) moves the card to match.
  const off = host.onChange(() => {
    const open = host.sidebarOpen();
    if (open === seen) return;
    seen = open;
    if (open !== aim) go(open, 0, triggeredByKeyboard());
  });
  if (aim) { prepare(); place(travel); settled(true); }

  /** Whether a touch may start the sidebar's swipe. */
  function mayStart(event: TouchEvent): boolean {
    const touch = event.touches[0];
    if (event.touches.length !== 1 || !touch) return false;
    const target = event.target instanceof Element ? event.target : null;
    if (target?.closest("[data-row-swipes], input, textarea, select, [role='slider'], .sh-palette, .ui-anchored-popover")) return false;
    if (aim || motion.length) return true;
    if (editing()) return false;
    if (touch.clientX - root.getBoundingClientRect().left <= EDGE && host.canGoBack?.()) return false;
    return !inSidewaysScroller(target, root);
  }

  root.addEventListener("touchstart", (event) => {
    if (drag || !mayStart(event)) return;
    const touch = event.touches[0]!;
    // A finger on a moving card catches it where it is, and the drag goes on from there at once.
    const caught = motion.length > 0;
    catchCard();
    if (!aim) warm();
    drag = { id: touch.identifier, x0: touch.clientX, y0: touch.clientY, from: x, opening: !aim, claimed: caught, offset: 0, samples: [[performance.now(), x]] };
  }, { capture: true, passive: true, signal });

  root.addEventListener("touchmove", (event) => {
    if (!drag) return;
    const touch = Array.from(event.touches).find((item) => item.identifier === drag!.id);
    if (!touch || event.touches.length !== 1) { release(true); return; }
    const dx = touch.clientX - drag.x0;
    const dy = touch.clientY - drag.y0;
    if (!drag.claimed) {
      if (Math.abs(dy) > SLOP && Math.abs(dy) >= Math.abs(dx)) { drag = undefined; return; }
      if (Math.abs(dx) < SLOP || Math.abs(dx) < 1.5 * Math.abs(dy)) return;
      if ((dx > 0) !== drag.opening || !event.cancelable) { drag = undefined; return; }
      drag.claimed = true;
      drag.offset = Math.sign(dx) * SLOP;
      prepare();
    }
    event.preventDefault();
    event.stopPropagation();
    place(Math.min(travel, Math.max(0, drag.from + dx - drag.offset)));
    const now = performance.now();
    drag.samples.push([now, x]);
    while (drag.samples.length > 2 && now - drag.samples[0]![0] > SPEED_WINDOW) drag.samples.shift();
  }, { capture: true, passive: false, signal });

  /**
   * The finger lifted (or was lost): settle by its speed, or by the nearer side after a slow release. The speed is the card's travel over
   * the moves of the last {@link SPEED_WINDOW} ms; a finger that stood still before lifting has none.
   */
  function release(lost = false): void {
    const ended = drag;
    drag = undefined;
    if (!ended?.claimed) return;
    const now = performance.now();
    const recent = ended.samples.filter(([time]) => now - time <= SPEED_WINDOW);
    const first = recent[0], last = recent.at(-1);
    const speed = first && last && last !== first && now - last[0] < SPEED_WINDOW / 2 ? (last[1] - first[1]) / (last[0] - first[0]) : 0;
    const open = !lost && Math.abs(speed) > FLICK ? speed > 0 : x > travel / 2;
    go(open, Math.max(0, open ? speed : -speed));
  }
  root.addEventListener("touchend", (event) => {
    if (drag && !Array.from(event.touches).some((item) => item.identifier === drag!.id)) {
      if (drag.claimed) event.stopPropagation();
      release();
    }
  }, { capture: true, passive: true, signal });
  root.addEventListener("touchcancel", () => { if (drag) release(true); }, { capture: true, passive: true, signal });

  return () => {
    events.abort();
    off();
    for (const animation of motion) animation.cancel();
    motion = [];
    settled(false);
    for (const element of [veil, card, catcher]) element.remove();
    for (const element of [main, dock, sidebar]) element.removeAttribute("data-slide-layer");
    root.style.removeProperty("--sh-slide-travel");
  };
}
