// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The edge: what happens where content scrolls under something fixed (a title, a header, a floating bar). There are no
 * solid bands and no bands of even blur (owner, 2026-12-01). The content blurs more the nearer it comes to the edge and
 * not at all where the edge ends, so no line can be seen.
 *
 * `attachEdge(scroller, …)` lays one edge over a side of a scrolling box. It is a few stacked backdrop-blur layers,
 * each stronger and masked to a shorter strip, with a light wash of the page colour so that fixed text over it stays
 * readable. It shows only while content is beyond that side, takes no pointer, and is a sibling of the scroller, so it
 * never scrolls and never changes the scroller's layout. Its length and strength are style tokens (`shell.css`:
 * `--ui-edge-blur`, `--ui-edge-wash`), and the caller gives the length.
 *
 * Two cases draw a soft fade of the content itself in place of blur, never a solid band: the system's reduced
 * transparency setting (by style alone), and a device that cannot keep its frame rate while scrolling with the blur on.
 * The second is measured here: frames are timed while an edged box scrolls, and after two scrolls that drop too many of
 * them the root gets `data-edge="fade"` for the rest of the page's life.
 */

/** Where an edge sits and how long it is. */
export interface EdgeOptions {
  side: "top" | "bottom";
  /** The edge's length now, in pixels: what is covered by the fixed thing plus the run in which the blur fades out. */
  size(): number;
  /** Of that length, the part that fades from nothing to full, in pixels. */
  run(): number;
  /**
   * How far from the scroller's side the edge starts, in pixels (default 0). An edge that starts below a fixed title
   * leaves everything above its lower end alone: the content there is faded out by the scroller's own mask, so no
   * blurred slab stands behind the title.
   */
  inset?(): number;
  /**
   * Takes the pointer over the whole of the edge and what lies between it and the side (owner, 2026-12-02: no click,
   * hover or focus may reach content under the blur). Wheel and touch drags on it scroll the scroller, so the edge never
   * traps a scroll. Only while content is beyond that side.
   */
  shield?: boolean;
  /** Uses a content mask with no painted glass layer or frame sampling. */
  fadeOnly?: boolean;
}

/** A laid edge. `update` places it again after the layout around it changed. */
export interface Edge { readonly root: HTMLElement; update(): void; dispose(): void }

/** The blur layers of one edge, weakest and longest first. */
const LAYERS = 3;
/** A frame this much longer than the screen's own frame is a dropped one. */
const LATE = 1.5;
/** The share of late frames in one scroll that counts against the blur. */
const TOO_MANY = 0.2;

/** What the frame watch has seen: the shortest frame (the screen's rate) and the scrolls that dropped too much. */
const watch = { frame: 0, strikes: 0, sampling: false, last: 0 };

/** The figures of one measured scroll, for a test or a report. */
export interface ScrollSample { frames: number; frameMs: number; late: number }

/** Judges a list of frame intervals against the screen's own frame time. Exported for the bench and the tests. */
export function judgeFrames(intervals: readonly number[], known = 0): ScrollSample {
  const sorted = [...intervals].sort((a, b) => a - b);
  // The tenth percentile stands for the screen's frame: the odd short frame after a long one does not set it.
  const frameMs = Math.max(4, Math.min(known || Infinity, sorted[Math.floor(sorted.length / 10)] ?? 16.7));
  const late = intervals.length ? intervals.filter((i) => i > frameMs * LATE).length / intervals.length : 0;
  return { frames: intervals.length, frameMs, late };
}

/** Times frames from now until the scrolling has been still for a moment, then judges them. */
function sample(root: HTMLElement): void {
  watch.last = performance.now();
  if (watch.sampling || root.dataset.edge === "fade") return;
  watch.sampling = true;
  const intervals: number[] = [];
  let before = 0;
  const tick = (now: number): void => {
    if (before) intervals.push(now - before);
    before = now;
    if (now - watch.last < 160) { requestAnimationFrame(tick); return; }
    watch.sampling = false;
    // The frames after the last scroll event show nothing about scrolling.
    const scrolled = intervals.slice(0, -8);
    if (scrolled.length < 30) return;
    const result = judgeFrames(scrolled, watch.frame);
    watch.frame = result.frameMs;
    watch.strikes = result.late > TOO_MANY ? watch.strikes + 1 : 0;
    if (watch.strikes >= 2) root.dataset.edge = "fade";
  };
  requestAnimationFrame(tick);
}

/** Lays an edge over one side of `scroller`. The scroller's parent must be positioned. */
export function attachEdge(scroller: HTMLElement, options: EdgeOptions): Edge {
  const root = document.createElement("div");
  root.className = "ui-edge";
  root.dataset.side = options.side;
  root.hidden = options.fadeOnly === true;
  root.setAttribute("aria-hidden", "true");
  for (let i = 0; i < LAYERS; i++) root.append(document.createElement("i"));
  scroller.after(root);
  scroller.dataset[options.side === "top" ? "edgeTop" : "edgeBottom"] = "";
  if (options.fadeOnly) scroller.dataset.edgeFade = "";
  let size = 0;
  const show = (): void => {
    const beyond = options.side === "top" ? scroller.scrollTop > 0.5 : scroller.scrollTop + scroller.clientHeight < scroller.scrollHeight - 0.5;
    const on = beyond && size > 0 && scroller.clientHeight > 0;
    root.toggleAttribute("data-on", on);
    if (shield) shield.hidden = !on;
    // The scroller's own fade (data-edge-keep in the style sheet) only applies while content is beyond this side.
    scroller.toggleAttribute(options.side === "top" ? "data-edge-top-on" : "data-edge-bottom-on", on);
  };
  const update = (): void => {
    size = Math.max(0, options.size());
    const run = Math.max(0, Math.min(size, options.run()));
    const inset = Math.max(0, options.inset?.() ?? 0);
    const top = options.side === "top" ? scroller.offsetTop + inset : scroller.offsetTop + scroller.offsetHeight - size - inset;
    root.style.cssText = `top:${top}px;left:${scroller.offsetLeft}px;width:${scroller.offsetWidth}px;height:${size}px;--ui-edge-run:${run}px`;
    if (shield) {
      const shieldTop = options.side === "top" ? scroller.offsetTop : top;
      shield.style.cssText = `top:${shieldTop}px;left:${scroller.offsetLeft}px;width:${scroller.offsetWidth}px;height:${size + inset}px`;
    }
    // The fade that stands in for the blur is the scroller's own mask, so it needs the same two lengths.
    scroller.style.setProperty(`--ui-edge-${options.side}`, `${size + inset}px`);
    scroller.style.setProperty(`--ui-edge-${options.side}-run`, `${run}px`);
    show();
  };
  // The shield: a sibling over the band that takes the pointer and hands scrolling on to the scroller.
  const shield = options.shield ? document.createElement("div") : undefined;
  let glide = 0;
  if (shield) {
    shield.className = "ui-edge-shield";
    shield.setAttribute("aria-hidden", "true");
    root.after(shield);
    shield.addEventListener("wheel", (event) => { scroller.scrollBy({ left: event.deltaX, top: event.deltaY }); event.preventDefault(); }, { passive: false });
    let touch: { y: number; t: number; v: number } | undefined;
    shield.addEventListener("touchstart", (event) => { cancelAnimationFrame(glide); const t = event.touches[0]!; touch = { y: t.clientY, t: event.timeStamp, v: 0 }; }, { passive: true });
    shield.addEventListener("touchmove", (event) => {
      if (!touch) return;
      const t = event.touches[0]!, dy = touch.y - t.clientY;
      scroller.scrollTop += dy;
      touch.v = dy / Math.max(1, event.timeStamp - touch.t);
      touch = { y: t.clientY, t: event.timeStamp, v: touch.v };
      event.preventDefault();
    }, { passive: false });
    shield.addEventListener("touchcancel", () => { touch = undefined; }, { passive: true });
    shield.addEventListener("touchend", () => {
      // A flick carries on and slows down, as a native scroll does.
      let v = touch?.v ?? 0; touch = undefined;
      let last = performance.now();
      const step = (now: number): void => { scroller.scrollTop += v * (now - last); v *= 0.95; last = now; if (Math.abs(v) > 0.02) glide = requestAnimationFrame(step); };
      if (Math.abs(v) > 0.05) glide = requestAnimationFrame(step);
    }, { passive: true });
  }
  /** A fixed fade needs only the scroll position. */
  const onScroll = (): void => {
    show();
    if (!options.fadeOnly) sample(document.documentElement);
  };
  scroller.addEventListener("scroll", onScroll, { passive: true });
  const sizes = new ResizeObserver(update);
  sizes.observe(scroller);
  for (const child of scroller.children) sizes.observe(child);
  const children = new MutationObserver(() => { for (const child of scroller.children) sizes.observe(child); show(); });
  children.observe(scroller, { childList: true });
  update();
  return {
    root,
    update,
    dispose() {
      cancelAnimationFrame(glide);
      scroller.removeEventListener("scroll", onScroll);
      sizes.disconnect();
      children.disconnect();
      root.remove();
      shield?.remove();
    },
  };
}
