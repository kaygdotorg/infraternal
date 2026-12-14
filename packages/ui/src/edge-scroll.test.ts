// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Tests of the edge's scroll path and child watch (#1016, #1031), over a small stand-in DOM so they run in `bun test`
 * without a browser.
 *
 * What they hold the edge to:
 * - a scroll reads the scroll offset and nothing else, so a scroll handler can never force a layout;
 * - the range it compares against is read again when the layout changes (a resize, a child change, `update`), so the
 *   edge still shows and hides at the right offsets after the content grows or shrinks;
 * - a child change starts and stops watching only the boxes that came or went, and a box that moved stays watched;
 * - `measure` reads and writes nothing until its returned write runs.
 *
 * The stand-in counts every read of a layout property on the scroller. The pixel behaviour of the edge in a real build is
 * covered by the tracer's browser specs; the cost in a real browser by `apps/tracer/test/edge-scroll-bench.ts`.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";

/**
 * The stand-in layout: a write to any element leaves it dirty, and a layout read while it is dirty counts as one forced
 * layout and cleans it, as a browser lays the page out once and then answers reads from that layout.
 */
const layout = { dirty: false, forced: 0 };
/** Marks the stand-in layout dirty: called by every stand-in write. */
const wrote = (): void => { layout.dirty = true; };

/** A stand-in element: the attributes, styles and tree calls `edge.ts` uses, nothing more. */
class FakeElement {
  /** The class list as one string, as `edge.ts` sets it. */
  className = "";
  /** The `hidden` flag the edge sets on its shield. */
  hidden = false;
  /** The `data-*` attributes set through `dataset`. */
  dataset: Record<string, string> = {};
  /** Every other attribute, by name. */
  attributes = new Map<string, string>();
  /** The element children, in order. */
  children: FakeElement[] = [];
  /** The parent, or `null` once removed. */
  parentElement: FakeElement | null = null;
  /** The inline style: the text the edge writes and the custom properties it sets. */
  style = { cssText: "", props: new Map<string, string>(), setProperty(name: string, value: string) { wrote(); this.props.set(name, value); } };
  /** The event listeners, by event type. */
  listeners = new Map<string, Array<(event: unknown) => void>>();
  /** Sets an attribute. */
  setAttribute(name: string, value: string): void { wrote(); this.attributes.set(name, value); }
  /** Removes an attribute. */
  removeAttribute(name: string): void { wrote(); this.attributes.delete(name); }
  /** Sets or removes an empty attribute. */
  toggleAttribute(name: string, on: boolean): void { wrote(); if (on) this.attributes.set(name, ""); else this.attributes.delete(name); }
  /** Moves the nodes to the end of this element's children. */
  append(...nodes: FakeElement[]): void { wrote(); for (const node of nodes) { node.remove(); node.parentElement = this; this.children.push(node); } }
  /** Puts `node` right after this element in its parent. */
  after(node: FakeElement): void {
    const parent = this.parentElement!;
    wrote();
    node.remove();
    node.parentElement = parent;
    parent.children.splice(parent.children.indexOf(this) + 1, 0, node);
  }
  /** Takes the element out of its parent. */
  remove(): void {
    const parent = this.parentElement;
    if (!parent) return;
    parent.children.splice(parent.children.indexOf(this), 1);
    this.parentElement = null;
  }
  /** Adds a listener; options are ignored. */
  addEventListener(type: string, listener: (event: unknown) => void): void { this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]); }
  /** Removes a listener. */
  removeEventListener(type: string, listener: (event: unknown) => void): void { this.listeners.set(type, (this.listeners.get(type) ?? []).filter((l) => l !== listener)); }
  /** Calls every listener of `type` now, as the browser does for a scroll. */
  dispatch(type: string): void { for (const listener of this.listeners.get(type) ?? []) listener({ type }); }
}

/** A stand-in scroller whose layout numbers the test sets, and which counts each read of them by name. */
class FakeScroller extends FakeElement {
  /** How many times each layout number was read since the test last cleared this. */
  reads: Record<string, number> = {};
  /** The layout numbers the getters return. */
  layout = { scrollTop: 0, scrollHeight: 1000, clientHeight: 400, offsetTop: 0, offsetLeft: 0, offsetWidth: 300, offsetHeight: 400 };
  /** Counts a read of one layout number and returns it. */
  private read(name: keyof FakeScroller["layout"]): number {
    if (layout.dirty) { layout.forced += 1; layout.dirty = false; }
    this.reads[name] = (this.reads[name] ?? 0) + 1;
    return this.layout[name];
  }
  /** The scroll offset: the one number a scroll may read. */
  get scrollTop(): number { return this.read("scrollTop"); }
  /** The content's height: a layout read. */
  get scrollHeight(): number { return this.read("scrollHeight"); }
  /** The visible height: a layout read. */
  get clientHeight(): number { return this.read("clientHeight"); }
  /** A layout read of the box's place. */
  get offsetTop(): number { return this.read("offsetTop"); }
  /** A layout read of the box's place. */
  get offsetLeft(): number { return this.read("offsetLeft"); }
  /** A layout read of the box's size. */
  get offsetWidth(): number { return this.read("offsetWidth"); }
  /** A layout read of the box's size. */
  get offsetHeight(): number { return this.read("offsetHeight"); }
}

/** The stand-in parent, positioned, with a size. */
class FakeParent extends FakeElement {
  /** The parent's inner width. */
  clientWidth = 300;
  /** The parent's inner height. */
  clientHeight = 400;
}

/** Every stand-in mutation observer made, so a test can deliver records to the edge's. */
const mutationObservers: FakeMutationObserver[] = [];
/** A stand-in mutation observer: the test calls `deliver` with the records a real one would have batched. */
class FakeMutationObserver {
  /** Keeps the callback and lists the observer. */
  constructor(readonly callback: (records: unknown[]) => void) { mutationObservers.push(this); }
  /** Nothing to do: the test delivers the records itself. */
  observe(): void {}
  /** Takes the observer off the list. */
  disconnect(): void { mutationObservers.splice(mutationObservers.indexOf(this), 1); }
  /** Hands one batch of records to the callback. */
  deliver(records: unknown[]): void { this.callback(records); }
}

/** The boxes the shared resize watch observes now. */
const observed = new Set<unknown>();
/** How many times a box was given to the shared resize watch: each new observation costs a measure of its edges. */
let observeCalls = 0;
/** The shared resize watch's callback, so a test can report a resize. */
let resized: ((entries: Array<{ target: unknown }>) => void) | undefined;
/** A stand-in resize observer that records which boxes it watches. */
class FakeResizeObserver {
  /** Keeps the callback, so a test can report a resize. */
  constructor(callback: (entries: Array<{ target: unknown }>) => void) { resized = callback; }
  /** Starts watching a box. */
  observe(box: unknown): void { observeCalls += 1; observed.add(box); }
  /** Stops watching a box. */
  unobserve(box: unknown): void { observed.delete(box); }
}

/** The edge module, loaded once the stand-ins are in place. */
let edge: typeof import("./edge");
/** The globals this file replaces, put back after it so other test files see the runtime as it was. */
const STUBBED = ["Element", "MutationObserver", "ResizeObserver", "document", "requestAnimationFrame", "cancelAnimationFrame"] as const;
/** The original descriptors of {@link STUBBED}, or `undefined` where the runtime had none. */
const saved = new Map(STUBBED.map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]));

beforeAll(async () => {
  Object.assign(globalThis, {
    Element: FakeElement,
    MutationObserver: FakeMutationObserver,
    ResizeObserver: FakeResizeObserver,
    document: { createElement: () => new FakeElement(), documentElement: new FakeElement() },
    requestAnimationFrame: () => 0,
    cancelAnimationFrame: () => {},
  });
  // The shared resize watch is made when the module loads, so the stand-ins must be in place first. The query gives this
  // file its own copy of the module, even when another test file loaded `edge.ts` before without them.
  edge = await import("./edge.ts?scroll-test");
});

afterAll(() => {
  for (const [name, descriptor] of saved) {
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else delete (globalThis as Record<string, unknown>)[name];
  }
});

/** A scroller with `rows` children inside a positioned parent, and a bottom edge on it. */
function laidBottom(rows = 3) {
  const parent = new FakeParent();
  const scroller = new FakeScroller();
  parent.append(scroller);
  for (let i = 0; i < rows; i++) scroller.append(new FakeElement());
  const laid = edge.attachEdge(scroller as unknown as HTMLElement, { side: "bottom", size: () => 40, run: () => 20 });
  const observer = mutationObservers.at(-1)!;
  return { scroller, laid, observer, on: () => (laid.root as unknown as FakeElement).attributes.has("data-on") };
}

describe("a scroll", () => {
  test("reads only the scroll offset", () => {
    const { scroller } = laidBottom();
    scroller.reads = {};
    for (let i = 0; i < 20; i++) { scroller.layout.scrollTop = i * 10; scroller.dispatch("scroll"); }
    expect(scroller.reads).toEqual({ scrollTop: 20 });
  });

  test("shows the bottom edge until the end and hides it there, against the range read at the last layout", () => {
    const { scroller, on } = laidBottom();
    expect(on()).toBe(true);
    scroller.layout.scrollTop = 600; // 1000 - 400: at the end.
    scroller.dispatch("scroll");
    expect(on()).toBe(false);
    scroller.layout.scrollTop = 599;
    scroller.dispatch("scroll");
    expect(on()).toBe(true);
  });

  test("a top edge shows once the content has left its side", () => {
    const parent = new FakeParent();
    const scroller = new FakeScroller();
    parent.append(scroller);
    const laid = edge.attachEdge(scroller as unknown as HTMLElement, { side: "top", size: () => 40, run: () => 20 });
    const root = laid.root as unknown as FakeElement;
    expect(root.attributes.has("data-on")).toBe(false);
    scroller.layout.scrollTop = 1;
    scroller.dispatch("scroll");
    expect(root.attributes.has("data-on")).toBe(true);
  });
});

describe("the range follows the layout", () => {
  test("content that grows shows the edge again after a resize of a child", () => {
    const { scroller, on } = laidBottom();
    scroller.layout.scrollTop = 600;
    scroller.dispatch("scroll");
    expect(on()).toBe(false);
    scroller.layout.scrollHeight = 1400;
    resized!([{ target: scroller.children[0] }]);
    expect(on()).toBe(true);
    scroller.layout.scrollTop = 1000;
    scroller.dispatch("scroll");
    expect(on()).toBe(false);
  });

  test("a row added at the end shows the edge again at the old end", () => {
    const { scroller, observer, on } = laidBottom();
    scroller.layout.scrollTop = 600;
    scroller.dispatch("scroll");
    expect(on()).toBe(false);
    const row = new FakeElement();
    scroller.append(row);
    scroller.layout.scrollHeight = 1100;
    observer.deliver([{ addedNodes: [row], removedNodes: [] }]);
    expect(on()).toBe(true);
  });

  test("a scroller with no height shows no edge", () => {
    const { scroller, laid, on } = laidBottom();
    scroller.layout.clientHeight = 0;
    laid.update();
    expect(on()).toBe(false);
  });
});

describe("the child watch", () => {
  test("watches a row that came and lets go of one that left", () => {
    const { scroller, observer } = laidBottom(2);
    const [first, second] = scroller.children as [FakeElement, FakeElement];
    expect(observed.has(first) && observed.has(second)).toBe(true);
    const row = new FakeElement();
    scroller.append(row);
    first.remove();
    observer.deliver([{ addedNodes: [row], removedNodes: [] }, { addedNodes: [], removedNodes: [first] }]);
    expect(observed.has(row)).toBe(true);
    expect(observed.has(first)).toBe(false);
    expect(observed.has(second)).toBe(true);
  });

  test("a row that moved stays watched, and one that came and went in one batch is never watched", () => {
    const { scroller, observer } = laidBottom(2);
    const before = observeCalls;
    const [first] = scroller.children as [FakeElement];
    scroller.append(first); // A move: removed, then added again, in one batch.
    const passing = new FakeElement();
    observer.deliver([{ addedNodes: [], removedNodes: [first] }, { addedNodes: [first], removedNodes: [] }, { addedNodes: [passing], removedNodes: [] }, { addedNodes: [], removedNodes: [passing] }]);
    expect(observed.has(first)).toBe(true);
    expect(observed.has(passing)).toBe(false);
    // Neither is handed to the resize watch again: a new observation would make it measure the edge for nothing.
    expect(observeCalls).toBe(before);
  });

  test("a box two edges share is watched until the last of them lets go", () => {
    const parent = new FakeParent();
    const scroller = new FakeScroller();
    parent.append(scroller);
    const row = new FakeElement();
    scroller.append(row);
    edge.attachEdge(scroller as unknown as HTMLElement, { side: "top", size: () => 40, run: () => 20 });
    const top = mutationObservers.at(-1)!;
    edge.attachEdge(scroller as unknown as HTMLElement, { side: "bottom", size: () => 40, run: () => 20 });
    const bottom = mutationObservers.at(-1)!;
    row.remove();
    top.deliver([{ addedNodes: [], removedNodes: [row] }]);
    expect(observed.has(row)).toBe(true);
    bottom.deliver([{ addedNodes: [], removedNodes: [row] }]);
    expect(observed.has(row)).toBe(false);
  });
});

describe("several edges at once", () => {
  /** Three scrollers, each in its own positioned parent, and the options of a bottom edge for each. */
  const three = () => Array.from({ length: 3 }, () => {
    const parent = new FakeParent();
    const scroller = new FakeScroller();
    parent.append(scroller);
    return [scroller as unknown as HTMLElement, { side: "bottom", size: () => 40, run: () => 20 }] as const;
  });

  test("laid together, they lay the page out once; one by one, once each", () => {
    layout.forced = 0;
    const together = edge.attachEdges(three());
    expect(layout.forced).toBe(1);
    layout.forced = 0;
    for (const [scroller, options] of three()) edge.attachEdge(scroller, options);
    expect(layout.forced).toBe(3);
    // Placed again after a change around them: one layout for all.
    wrote();
    layout.forced = 0;
    edge.updateEdges(together);
    expect(layout.forced).toBe(1);
  });
});

describe("measure", () => {
  test("reads now and writes only when its write runs", () => {
    const { scroller, laid, on } = laidBottom();
    scroller.layout.scrollTop = 600;
    scroller.reads = {};
    const write = laid.measure();
    expect(scroller.reads.scrollHeight).toBe(1);
    expect(on()).toBe(true);
    write();
    expect(on()).toBe(false);
  });
});
