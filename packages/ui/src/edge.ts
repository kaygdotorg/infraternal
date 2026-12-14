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
 *
 * Cost (#1016, #1031). A scroll reads one number, the scroll offset, and writes only when the edge shows or hides: the
 * scroll range is read with the layout (a resize of the scroller or a child, a change of its children, `update`), never in
 * a scroll handler, where a read could force a layout another handler left dirty. A change of the scroller's children
 * visits only the boxes that came or went. Accepted limit: content that overflows without resizing the scroller or any
 * child of it (an absolutely placed box deep inside) changes the range unseen until the next resize, child change or
 * `update`; the callers' scrollers hold rows that size their own children.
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
  /**
   * A fade of the scroller's own rows BELOW the edge, in pixels (default none: the fade is the edge's own `run`). With it the rows are gone behind
   * the whole edge and come back over this length below it, while the blur stays inside the edge. A header that is as tall as its blur band uses it,
   * so that rows do not end in a hard line at the band's lower end.
   */
  fade?(): number;
}

/**
 * A laid edge. `update` places it again after the layout around it changed. `measure` is the read half of `update`: it
 * reads and returns the write, so a caller that moves several edges at once reads them all before it writes any and the
 * page is laid out once, not once per edge.
 */
export interface Edge { readonly root: HTMLElement; update(): void; measure(): () => void; dispose(): void }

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

/** An edge as the shared size watch sees it: measured with the others, then written with the others. */
export interface Laid { measure(): () => void }
/** The edges each watched box belongs to. */
const watched = new Map<Element, Set<Laid>>();
/** One watch for every edge on the page: all edges whose boxes changed are measured first and written after, so a resize
 *  of many windows lays the page out once, not once per edge (#691, D427). */
const sizes = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver((entries) => {
  const due = new Set<Laid>();
  for (const entry of entries) for (const laid of watched.get(entry.target) ?? []) due.add(laid);
  const writes = [...due].map((laid) => laid.measure());
  for (const write of writes) write();
});
/** Watches a box for an edge. */
function watchSize(box: Element, laid: Laid): void {
  const all = watched.get(box);
  if (all) { all.add(laid); return; }
  watched.set(box, new Set([laid]));
  sizes?.observe(box);
}
/** Stops watching one box for an edge, and stops the shared watch on it once no edge needs it. */
function unwatchBox(box: Element, laid: Laid): void {
  const all = watched.get(box);
  if (all?.delete(laid) && !all.size) { watched.delete(box); sizes?.unobserve(box); }
}
/**
 * Brings an edge's watch up to date after its scroller's children changed. It visits only the nodes in the records, so a
 * log that appends one line costs O(1), not O(lines). A node that was removed and is still a child (it moved) stays
 * watched; one that was added and has already left again is not watched. Exported for the tests.
 */
export function rewatchChildren(scroller: Element, records: readonly Pick<MutationRecord, "addedNodes" | "removedNodes">[], laid: Laid): void {
  for (const record of records) {
    for (const node of record.removedNodes) if (node instanceof Element && node.parentElement !== scroller) unwatchBox(node, laid);
    for (const node of record.addedNodes) if (node instanceof Element && node.parentElement === scroller) watchSize(node, laid);
  }
}
/** Stops watching every box for an edge. */
function unwatch(laid: Laid): void {
  for (const [box, all] of watched) if (all.delete(laid) && !all.size) { watched.delete(box); sizes?.unobserve(box); }
}

/** Lays an edge over one side of `scroller` and places it at once. The scroller's parent must be positioned. */
export function attachEdge(scroller: HTMLElement, options: EdgeOptions): Edge {
  const edge = layEdge(scroller, options);
  edge.update();
  return edge;
}

/**
 * Lays several edges at once (a sidebar's lists, a palette's two sides): every edge's elements are added first, then
 * every edge is measured, then every edge is written, so the page is laid out once for all of them. Placing each as it is
 * laid out (`attachEdge` in a loop) lays the page out once per edge.
 */
export function attachEdges(list: ReadonlyArray<readonly [scroller: HTMLElement, options: EdgeOptions]>): Edge[] {
  const edges = list.map(([scroller, options]) => layEdge(scroller, options));
  updateEdges(edges);
  return edges;
}

/** Places several edges again after the layout around them changed: all are read before any is written. */
export function updateEdges(edges: readonly Edge[]): void {
  const writes = edges.map((edge) => edge.measure());
  for (const write of writes) write();
}

/** Adds an edge's elements and watches, without placing it: the caller runs `update`, or `measure` and its write. */
function layEdge(scroller: HTMLElement, options: EdgeOptions): Edge {
  const root = document.createElement("div");
  root.className = "ui-edge";
  root.dataset.side = options.side;
  root.setAttribute("aria-hidden", "true");
  for (let i = 0; i < LAYERS; i++) root.append(document.createElement("i"));
  scroller.after(root);
  scroller.dataset[options.side === "top" ? "edgeTop" : "edgeBottom"] = "";
  let size = 0;
  /** Whether the edge shows now, so that a scroll that changes nothing writes nothing. */
  let shown: boolean | undefined;
  /** What was last written, for the same reason. */
  let placed = "";
  /** How far the scroller can scroll, and whether it has a height: read with the layout by `extent`, never on a scroll. */
  let range = 0, tall = false;
  const extent = (): void => {
    const height = scroller.clientHeight;
    tall = height > 0;
    range = scroller.scrollHeight - height;
  };
  /** Whether content is beyond this side. It reads only the scroll offset, so a scroll handler never forces a layout. */
  const beyond = (): boolean => size > 0 && tall && (options.side === "top" ? scroller.scrollTop > 0.5 : scroller.scrollTop < range - 0.5);
  const write = (on: boolean): void => {
    if (on === shown) return;
    shown = on;
    root.toggleAttribute("data-on", on);
    if (shield) shield.hidden = !on;
    // The scroller's own fade (data-edge-keep in the style sheet) only applies while content is beyond this side.
    scroller.toggleAttribute(options.side === "top" ? "data-edge-top-on" : "data-edge-bottom-on", on);
  };
  const show = (): void => write(beyond());
  /** Reads everything the edge depends on; the returned call writes it. The edge is placed by its distances from the
   *  parent's sides, which a resize of the parent does not change, so a resize usually writes nothing. */
  const measure = (): (() => void) => {
    size = Math.max(0, options.size());
    const run = Math.max(0, Math.min(size, options.run()));
    const inset = Math.max(0, options.inset?.() ?? 0);
    const fade = Math.max(0, options.fade?.() ?? 0);
    const parent = scroller.parentElement;
    const left = scroller.offsetLeft, right = (parent?.clientWidth ?? 0) - left - scroller.offsetWidth;
    const near = options.side === "top" ? scroller.offsetTop : (parent?.clientHeight ?? 0) - scroller.offsetTop - scroller.offsetHeight;
    extent();
    const on = beyond();
    return () => {
      const next = [near, left, right, size, run, inset, fade].join();
      if (next !== placed) {
        placed = next;
        root.style.cssText = `${options.side}:${near + inset}px;left:${left}px;right:${right}px;height:${size}px;--ui-edge-run:${run}px`;
        if (shield) shield.style.cssText = `${options.side}:${near}px;left:${left}px;right:${right}px;height:${size + inset}px`;
        // The fade that stands in for the blur is the scroller's own mask, so it needs the same two lengths.
        scroller.style.setProperty(`--ui-edge-${options.side}`, `${size + inset + fade}px`);
        scroller.style.setProperty(`--ui-edge-${options.side}-run`, `${fade || run}px`);
      }
      write(on);
    };
  };
  const laid: Laid = { measure };
  const update = (): void => measure()();
  // The shield: a sibling over the band that takes the pointer and hands scrolling on to the scroller.
  const shield = options.shield ? document.createElement("div") : undefined;
  let glide = 0;
  if (shield) {
    shield.className = "ui-edge-shield";
    shield.dataset.side = options.side;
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
  /** A scroll shows or hides the edge and times its frames. */
  const onScroll = (): void => {
    show();
    sample(document.documentElement);
  };
  scroller.addEventListener("scroll", onScroll, { passive: true });
  watchSize(scroller, laid);
  for (const child of scroller.children) watchSize(child, laid);
  const children = new MutationObserver((records) => {
    // Boxes that left are let go, so that a long-lived scroller (a log) does not keep every line it ever held.
    rewatchChildren(scroller, records, laid);
    // New or removed rows change how far the content scrolls: read the range once per batch of changes, never per scroll.
    extent();
    show();
  });
  children.observe(scroller, { childList: true });
  return {
    root,
    update,
    measure,
    dispose() {
      cancelAnimationFrame(glide);
      scroller.removeEventListener("scroll", onScroll);
      unwatch(laid);
      children.disconnect();
      root.remove();
      shield?.remove();
    },
  };
}
