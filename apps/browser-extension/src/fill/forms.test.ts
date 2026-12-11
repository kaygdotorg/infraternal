// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The form finder's promises over small fake pages (#830 B1): which fields it picks, that it never reads a value, and
 * that a fill lands only in fields that are still eligible. A real-browser check of the same code runs from
 * `apps/tracer/test/extension-fill-forms.check.ts` (shadow DOM, a controlled input, a re-rendered page, trap fields).
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { defaultShadowOpener, fillPage as fillPageAt, findForms, summarise, writeValue, type Ancestor, type FieldElement, type FieldKind, type FillValues, type SearchRoot, type StyleView } from "./forms";

/** The origin every fake page is on. */
const ORIGIN = "https://example.com";
/** Fills a fake page that is still on the origin the values were released for. */
const fillPage = (page: SearchRoot, values: FillValues) => fillPageAt(page, values, ORIGIN, { here: () => ORIGIN });

/** Every value written by any fake field, in order, so a test can see exactly what was filled where. */
let writes: string[] = [];

/** The computed style of a node nobody styled. */
const PLAIN: StyleView = { opacity: "1", position: "static" };

/** A fake window: an 800 x 600 viewport, no scroll, and computed styles read from each fake node's `style`. */
const VIEW = {
  scrollX: 0,
  scrollY: 0,
  innerWidth: 800,
  innerHeight: 600,
  getComputedStyle: (node: { style?: Partial<StyleView> }) => ({ ...PLAIN, ...node.style }),
};

/** A fake ancestor element: a box, a style, attributes and a parent. */
class FakeNode implements Ancestor {
  parentElement: Ancestor | null = null;
  /** A wrapper with this style and attributes, as large as the page unless a test shrinks it; `tagName` is `HTML` or `BODY` for a page root. */
  constructor(public style: Partial<StyleView> = {}, public attributes: Record<string, string> = {},
    public box = { left: 0, top: 0, width: 1000, height: 1000 }, readonly tagName = "DIV") {}
  /** Whether the page set the attribute. */
  hasAttribute(name: string) { return name in this.attributes; }
  /** The wrapper's box. */
  getBoundingClientRect() { return this.box; }
  /** True when a test puts the wrapper in the top layer (an open modal dialog or popover); `unsupported` makes a selector throw. */
  topLayer = false;
  unsupported: string[] = [];
  /** The root the node sits in; a test puts a dialog in a shadow root. */
  getRootNode?: () => unknown;
  /** `matches` for the two top-layer pseudo-classes only; a browser that lacks one throws a SyntaxError for it. */
  matches(selector: string) {
    if (this.unsupported.includes(selector)) throw new SyntaxError(`${selector} is not a valid selector`);
    return this.topLayer && (selector === ":modal" || selector === ":popover-open");
  }
}

/** The class every fake field belongs to: its `value` setter records, its getter fails the test. */
class FakeField implements FieldElement {
  readonly tagName = "INPUT";
  type: string;
  disabled = false;
  readOnly = false;
  isConnected = true;
  form: object | null;
  maxLength: number;
  hidden = false;
  events: string[] = [];
  attributes: Record<string, string>;
  labels: { textContent: string }[];
  /** The field's parent; tests wrap it in fake ancestors. */
  parentElement: Ancestor | null = null;
  /** The slot the field is assigned to, when a test slots it into a shadow tree. */
  assignedSlot?: Ancestor | null;
  /** The root the field sits in; a test puts it in a shadow root whose host is `inert`. */
  getRootNode?: () => unknown;
  /** The field's own computed style, over `PLAIN`. */
  style: Partial<StyleView> = {};
  /**
   * What the browser's hit test finds over the field: nothing but the field, unless a test puts a `cover` over it (an opaque
   * box, a modal's backdrop, an inert subtree, a clip that cut the field's centre away: the browser answers the same way).
   */
  cover?: unknown;
  /** The fake window and document every fake field lives in; a test swaps it to scroll the page. Its hit test answers `cover` or the field. */
  ownerDocument: NonNullable<FieldElement["ownerDocument"]> = { defaultView: VIEW as never, elementFromPoint: () => this.cover ?? this };
  /** A field named `tag` (for the write log) with a type, attributes, an optional form and an optional label. */
  constructor(public tag: string, type: string, attributes: Record<string, string> = {}, form: object | null = null, label?: string) {
    this.type = type;
    this.attributes = attributes;
    this.form = form;
    this.maxLength = attributes.maxlength ? Number(attributes.maxlength) : -1;
    this.labels = label ? [{ textContent: label }] : [];
  }
  /** An attribute as the page wrote it. */
  getAttribute(name: string) { return this.attributes[name] ?? null; }
  /** Whether the page set the attribute. */
  hasAttribute(name: string) { return name in this.attributes; }
  /** True when a test puts the field in a `content-visibility: auto` section the browser has not rendered. */
  unrendered = false;
  /** True when an ancestor has `opacity: 0`: the browser's own check fails the field only for a caller that asks about opacity. */
  faded = false;
  /** False once a test hides the field; an unrendered one is hidden only for a caller that asks about `contentVisibilityAuto`, a faded one for `checkOpacity`. */
  checkVisibility(options?: { contentVisibilityAuto?: boolean; checkOpacity?: boolean }) {
    return !this.hidden && !(this.unrendered && options?.contentVisibilityAuto) && !(this.faded && options?.checkOpacity);
  }
  /** Where the field sits; a test moves it off the page or shrinks it. */
  box = { left: 10, top: 10, width: 200, height: 32 };
  /** The field's box; empty when hidden. */
  getBoundingClientRect() { return this.hidden ? { left: 0, top: 0, width: 0, height: 0 } : this.box; }
  /** What the page's own `input` handler does, if the test gives it one: pages change their forms as they are filled. */
  onInput?: () => void;
  /** Records the event's type and runs the page's `input` handler. */
  dispatchEvent(event: Event) { this.events.push(event.type); if (event.type === "input") this.onInput?.(); return true; }
  /** What the page's `focus` (or the previous field's `blur`) listener does when the fill focuses this field. */
  onFocus?: () => void;
  /**
   * True when something stops the field from taking focus: it is inert, or an open modal dialog blocks it (HTML §6.6.3 and
   * §4.11.4 "focusable area"; measured in Chromium 158: `focus()` then fires no event and `activeElement` stays where it was).
   */
  unfocusable = false;
  /** Records the focus, makes the field its document's active element unless it cannot take focus, and runs the page's focus listener. */
  focus() {
    if (this.unfocusable) return;
    this.events.push("focus");
    (this.ownerDocument as { activeElement?: unknown }).activeElement = this;
    this.onFocus?.();
  }
  /** Reading a value is the one thing the finder must never do: it fails the test. */
  get value(): string { throw new Error(`the finder read the value of ${this.tag}`); }
  /** Records the write as `tag=value`. */
  set value(next: string) { writes.push(`${this.tag}=${next}`); }
}

/** A fake document or shadow root holding `nodes` in document order; a node may carry its own shadow root. */
function root(nodes: unknown[], activeElement?: unknown): SearchRoot {
  return { querySelectorAll: () => nodes, activeElement };
}

/** A shadow host element: not an input, with a shadow root. */
const host = (shadow: SearchRoot) => ({ tagName: "DIV", shadowRoot: shadow });

/** Fields of a classic login form. */
function classic() {
  const form = {};
  const user = new FakeField("user", "text", { name: "login" }, form);
  const pass = new FakeField("pass", "password", {}, form);
  const remember = new FakeField("remember", "checkbox", {}, form);
  return { form, user, pass, remember, page: root([user, pass, remember]) };
}

describe("a capped fill: values for the kinds the menu named are the only ones written (#830, D491)", () => {
  test("a password field the page added after the menu opened gets nothing when only a user name was named", () => {
    writes = [];
    const { page } = classic();
    expect(fillPage(page, { username: "alex" })).toEqual({ filled: ["username"], skipped: [] });
    expect(writes).toEqual(["user=alex"]);
  });

  test("a user name field the page swapped for a one-time code field gets no code and no user name", () => {
    writes = [];
    const code = new FakeField("code", "text", { autocomplete: "one-time-code" }, {});
    expect(fillPage(root([code]), { username: "alex" })).toEqual({ filled: [], skipped: ["username"] });
    expect(writes).toEqual([]);
  });

  test("a hidden field the page re-labelled as an email field is not written, and the visible login gets only the user name", () => {
    writes = [];
    const form = {};
    const trap = new FakeField("trap", "email", { name: "email", autocomplete: "email" }, form);
    trap.hidden = true;
    const user = new FakeField("user", "text", { name: "login" }, form);
    const pass = new FakeField("pass", "password", {}, form);
    expect(fillPage(root([trap, user, pass]), { username: "alex" })).toEqual({ filled: ["username"], skipped: [] });
    expect(writes).toEqual(["user=alex"]);
  });
});

describe("finding the form", () => {
  test("a classic form has a user name and a password; the checkbox is ignored", () => {
    writes = [];
    const { user, pass, page } = classic();
    const [form] = findForms(page);
    expect(form?.username).toBe(user);
    expect(form?.password).toBe(pass);
    expect(summarise(form)).toEqual({ fields: ["username", "password"] });
    expect(writes).toEqual([]);
  });

  test("autocomplete tokens decide before words do", () => {
    const form = {};
    const email = new FakeField("email", "text", { autocomplete: "section-login email", name: "q" }, form);
    const pass = new FakeField("pass", "text", { autocomplete: "current-password" }, form);
    const [found] = findForms(root([email, pass]));
    expect([found?.username, found?.password]).toEqual([email, pass]);
  });

  test("a new-password field is the generator's, not the filler's", () => {
    const form = {};
    const user = new FakeField("user", "email", {}, form);
    const fresh = new FakeField("new", "password", { autocomplete: "new-password" }, form);
    expect(summarise(findForms(root([user, fresh]))[0])).toEqual({ fields: ["username"] });
  });

  test("hidden, disabled and read-only fields are skipped (honeypots included)", () => {
    const form = {};
    const trap = new FakeField("trap", "text", { name: "username" }, form);
    trap.hidden = true;
    const off = new FakeField("off", "password", {}, form);
    off.disabled = true;
    const ro = new FakeField("ro", "password", {}, form);
    ro.readOnly = true;
    const real = new FakeField("real", "email", {}, form);
    const pass = new FakeField("pass", "password", {}, form);
    const [found] = findForms(root([trap, off, ro, real, pass]));
    expect([found?.username, found?.password]).toEqual([real, pass]);
  });

  test("a field off the left or top of the page, or a box too small to click, is a trap and is skipped", () => {
    const form = {};
    const left = new FakeField("left", "text", { name: "username" }, form);
    left.box = { left: -9999, top: 10, width: 200, height: 32 };
    const above = new FakeField("above", "email", {}, form);
    above.box = { left: 10, top: -500, width: 200, height: 32 };
    const tiny = new FakeField("tiny", "email", {}, form);
    tiny.box = { left: 10, top: 10, width: 3, height: 3 };
    const real = new FakeField("real", "email", {}, form);
    const pass = new FakeField("pass", "password", {}, form);
    expect(findForms(root([left, above, tiny, real, pass]))[0]?.username).toBe(real);
  });

  test("a field covered, faded out or inside an inert subtree is a trap and is neither scanned nor filled", () => {
    /** A user-name trap before a real password, hidden by `hide`; the form must offer only the password. */
    const trapped = (hide: (trap: FakeField) => void) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      hide(trap);
      const pass = new FakeField("pass", "password", {}, form);
      return { trap, page: root([trap, pass]) };
    };
    const inside = (trap: FakeField, wrapper: FakeNode) => { trap.parentElement = wrapper; };
    const cases: [string, (trap: FakeField) => void][] = [
      // Clips, overflow and modals are the browser's to judge: whatever hides the field's centre answers the hit test instead of it.
      ["covered by another element (an opaque box, a clip that cut its centre away, a modal's backdrop)", (trap) => { trap.cover = new FakeNode(); }],
      ["opacity 0.01", (trap) => { trap.style = { opacity: "0.01" }; }],
      ["opacity 0.2 under an ancestor at 0.2", (trap) => { trap.style = { opacity: "0.2" }; inside(trap, new FakeNode({ opacity: "0.2" })); }],
      ["[inert] ancestor", (trap) => inside(trap, new FakeNode({}, { inert: "" }))],
      ["inert host of its shadow root", (trap) => { trap.getRootNode = () => ({ host: new FakeNode({}, { inert: "" }) }); }],
    ];
    for (const [name, hide] of cases) {
      writes = [];
      const { page } = trapped(hide);
      expect([name, summarise(findForms(page)[0]).fields]).toEqual([name, ["password"]]);
      expect([name, fillPage(page, { username: "alex", password: "pw" }).filled]).toEqual([name, ["password"]]);
      expect([name, writes]).toEqual([name, ["pass=pw"]]);
    }
  });

  test("hit test: nine random points of the box must all be the field; a cover of a good part of it, a slit or pinholes refuse it", () => {
    // `elementFromPoint` answers per point, as the browser does. The field is 200 x 32 at (10, 10).
    const asked: [number, number][] = [];
    const login = (covered: (x: number, y: number) => boolean) => {
      const form = {};
      const field = new FakeField("user", "email", {}, form);
      const pass = new FakeField("pass", "password", {}, form);
      field.ownerDocument = { defaultView: VIEW as never, elementFromPoint: (x: number, y: number) => { asked.push([x, y]); return covered(x, y) ? {} : field; } };
      return { field, page: root([field, pass]) };
    };
    const fills = (covered: (x: number, y: number) => boolean) => findForms(login(covered).page)[0]?.username !== undefined;
    asked.length = 0;
    expect(fills(() => false)).toBe(true);
    // Nine points, and each is inside the field's box.
    expect(asked.length).toBe(9);
    expect(asked.every(([x, y]) => x >= 10 && x <= 210 && y >= 10 && y <= 42)).toBe(true);
    // A cover over the top edge, over the middle or over a bottom quadrant refuses.
    expect(fills((_x, y) => y < 17)).toBe(false);
    expect(fills((x, y) => x > 60 && x < 160 && y > 16 && y < 36)).toBe(false);
    // The right-hand probes stop short of the last 64 px (or 22%) of the field, where a Show button sits (#830, D491): this field is 200
    // wide, so they reach 136 px in. The cover is the right half of the bottom, which every draw of the lower right probes is inside.
    expect(fills((x, y) => x > 115 && y > 30)).toBe(false);
    // The left and right edges are not probed: a lock icon or a show-password button there does not refuse a real login.
    expect(fills((x) => x < 36 || x > 184)).toBe(true);
    // Two white rectangles that leave a 2 px slit through the old public centre, and a cover with pinholes at the old public
    // points (the middle and the four corners inset 4 px), fail on every draw.
    for (let i = 0; i < 40; i++) {
      expect(fills((x) => !(x >= 109 && x < 111))).toBe(false);
      const holes = [[110, 26], [14, 14], [206, 14], [14, 38], [206, 38]];
      expect(fills((x, y) => !holes.some(([hx, hy]) => Math.abs(x - hx!) < 2 && Math.abs(y - hy!) < 2))).toBe(false);
    }
    // One module-level buffer is refilled for every field: a page of many logins does not allocate a draw per hit test (#830, D491).
    const buffers = new Set<unknown>();
    const real = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
    globalThis.crypto.getRandomValues = ((array: Uint32Array) => { buffers.add(array); return real(array); }) as typeof real;
    try { for (let i = 0; i < 4; i++) findForms(login(() => false).page); } finally { globalThis.crypto.getRandomValues = real; }
    expect(buffers.size).toBe(1);
    // The points move from draw to draw: a pinhole at one place cannot be kept.
    asked.length = 0;
    for (let i = 0; i < 5; i++) findForms(login(() => false).page);
    expect(new Set(asked.map(([x, y]) => `${x.toFixed(3)},${y.toFixed(3)}`)).size).toBeGreaterThan(40);
  });

  test("the default opener reaches a closed root through Firefox's element property, then Chrome's chrome.dom, after an open root", () => {
    const closed = root([]), open = root([]), viaDom = root([]);
    const host = (extra: object) => ({ attachShadow: () => closed, ...extra });
    const g = globalThis as { chrome?: unknown };
    const before = g.chrome;
    try {
      // Firefox: content scripts see the closed root on the element itself (`openOrClosedShadowRoot`), and there is no chrome.dom.
      delete g.chrome;
      expect(defaultShadowOpener()(host({ openOrClosedShadowRoot: closed }))).toBe(closed);
      // An open root is the page's own and comes first, whatever else the element offers.
      expect(defaultShadowOpener()(host({ shadowRoot: open, openOrClosedShadowRoot: closed }))).toBe(open);
      // An element that cannot host a shadow root is never asked (no `attachShadow`), and one with no root answers nothing.
      expect(defaultShadowOpener()({ openOrClosedShadowRoot: closed })).toBeUndefined();
      expect(defaultShadowOpener()(host({ openOrClosedShadowRoot: null }))).toBeUndefined();
      // Chrome: the property is absent and `chrome.dom` answers. When `chrome.dom` exists the element's own property is never
      // read: on Chromium it is a failed prototype lookup, once for each element of a page the scan asks about (#830, D491).
      g.chrome = { dom: { openOrClosedShadowRoot: () => viaDom } };
      expect(defaultShadowOpener()(host({}))).toBe(viaDom);
      let reads = 0;
      const counted = Object.defineProperty(host({}), "openOrClosedShadowRoot", { get: () => { reads++; return closed; } });
      expect(defaultShadowOpener()(counted)).toBe(viaDom);
      expect(reads).toBe(0);
      // A throw from either is no root, not a crash.
      g.chrome = { dom: { openOrClosedShadowRoot: () => { throw new Error("denied"); } } };
      expect(defaultShadowOpener()(host({}))).toBeUndefined();
      delete g.chrome;
      const denied = Object.defineProperty(host({}), "openOrClosedShadowRoot", { get: () => { throw new Error("denied"); } });
      expect(defaultShadowOpener()(denied)).toBeUndefined();
    } finally { g.chrome = before; }
  });

  test("covers: the browser's top element decides; an opaque box that takes pointer events refuses, and so does a transparent one", () => {
    // The hit test answers the topmost element that takes pointer events. The fill no longer judges what that element paints
    // (#830, D491, owner choice 2026-12-11): a box over the field that the browser reports on top is a cover whatever it draws.
    const under = (cover: unknown): "filled" | "refused" => {
      const form = {};
      const field = new FakeField("user", "email", {}, form);
      const pass = new FakeField("pass", "password", {}, form);
      field.ownerDocument = { defaultView: VIEW as never, elementFromPoint: () => cover };
      return findForms(root([field, pass]))[0]?.username !== undefined ? "filled" : "refused";
    };
    const wrapper = (style: Partial<StyleView>) => new FakeNode(style, {}, { left: 0, top: 0, width: 800, height: 600 });
    expect(under(wrapper({ backgroundColor: "rgb(255, 255, 255)" }))).toBe("refused");
    expect(under(wrapper({ backgroundColor: "rgba(0, 0, 0, 0)" }))).toBe("refused");
    // The field must be the answer; a document that answers nothing refuses.
    expect(under(undefined)).toBe("refused");
  });

  test("covers: a cover with pointer-events none is not seen and the field fills (the accepted residual, owner choice 2026-12-11)", () => {
    // Known gap, kept visible: the browser's hit test skips such a cover, so the field is the topmost element and is written.
    // The menu names the field before the fill; a direct fill is guarded by `directFill` (flow.ts). Both the light DOM and a
    // shadow tree behave the same, and the fill reads no style of any cover in either.
    const form = {};
    const field = new FakeField("user", "email", {}, form);
    const pass = new FakeField("pass", "password", {}, form);
    // The cover would take no pointer events; the hit test never lists it, and nothing reads its style.
    const cover = new FakeNode({ backgroundColor: "rgb(255, 255, 255)" }, {}, { left: 0, top: 0, width: 800, height: 600 });
    field.ownerDocument = { defaultView: VIEW as never, elementFromPoint: () => field };
    expect(findForms(root([field, pass]))[0]?.username).toBe(field);
    // Inside a shadow tree: the tree's other elements are not listed or read.
    let listed = 0;
    const read: unknown[] = [];
    const view = { ...VIEW, getComputedStyle: (n: { style?: Partial<StyleView> }) => { read.push(n); return VIEW.getComputedStyle(n); } };
    const inside = new FakeField("user", "email", {}, form);
    inside.getRootNode = () => ({ host: { tagName: "X-LOGIN" }, querySelectorAll: () => { listed++; return [cover]; } });
    inside.ownerDocument = { defaultView: view as never, elementFromPoint: () => inside };
    expect(findForms(root([inside, pass]))[0]?.username).toBe(inside);
    expect([listed, read.includes(cover)]).toEqual([0, false]);
  });


  test("labels: the labels tied to a field are part of it while their ink together is at most 35% of it and their text at most 60%", () => {
    // A floating label, a label pill over the border and the white pad a design system draws behind a label are the page's own
    // label of the field, and refusing them refused real logins (#830, D491). The field is 200 x 32 at (10, 10): 6400 square px.
    type Rect = { left: number; top: number; width: number; height: number };
    const rects = (rect: Rect) => ({ left: rect.left, top: rect.top, right: rect.left + rect.width, bottom: rect.top + rect.height });
    /** The share of 30 draws that filled the user name, for one page with the given labels (each tied to the field when `tied`). */
    const draws = (labels: { box: Rect; style?: Partial<StyleView>; pseudo?: Partial<StyleView>; text?: Rect; tied?: boolean }[]): number => {
      let filled = 0;
      for (let i = 0; i < 30; i++) {
        const form = {};
        const field = new FakeField("user", "email", {}, form);
        const pass = new FakeField("pass", "password", {}, form);
        const nodes = labels.map((label) => Object.assign(new FakeNode({ backgroundColor: "rgba(0, 0, 0, 0)", ...label.style }, {}, label.box, "LABEL"), {
          childNodes: label.text ? [{ nodeType: 3, data: "Email" }] : [],
          offsetWidth: label.box.width, offsetHeight: label.box.height,
          ownerDocument: { createRange: () => ({ selectNodeContents() {}, getClientRects: () => (label.text ? [{ ...label.text, ...rects(label.text) }] : []) }) },
        }));
        const at = (x: number, y: number) => nodes.filter((_, n) => { const b = labels[n]!.box; return x >= b.left && x <= b.left + b.width && y >= b.top && y <= b.top + b.height; });
        const view = { ...VIEW, getComputedStyle: (n: { style?: Partial<StyleView> }, pseudo?: string) => {
          const label = labels[nodes.indexOf(n as never)];
          return { ...VIEW.getComputedStyle(n), ...(pseudo && label?.pseudo ? { content: '""', ...label.pseudo } : {}) };
        } };
        field.labels = nodes.filter((_, n) => labels[n]!.tied !== false) as never;
        field.ownerDocument = {
          defaultView: view as never,
          createRange: () => ({ selectNodeContents() {}, getClientRects: () => labels.flatMap((label) => (label.text ? [{ ...label.text, ...rects(label.text) }] : [])) }),
          elementFromPoint: (x: number, y: number) => at(x, y)[0] ?? field,
          elementsFromPoint: (x: number, y: number) => [...at(x, y), field],
        };
        if (findForms(root([field, pass]))[0]?.username !== undefined) filled++;
      }
      return filled;
    };
    const field = { left: 10, top: 10, width: 200, height: 32 };
    const white = { backgroundColor: "rgb(255, 255, 255)" };
    // A white pill over the field's top edge (8% of it) is part of it; the same pill that is no label of the field is a cover where a probe meets it.
    expect(draws([{ box: { left: 10, top: 6, width: 200, height: 12 }, style: white }])).toBe(30);
    expect(draws([{ box: { left: 74, top: 10, width: 60, height: 32 }, style: white, tied: false }])).toBeLessThan(30);
    // 30% of the field in its middle is accepted; 36%, the whole field and two labels of 30% each (60% together) are not.
    expect(draws([{ box: { left: 80, top: 10, width: 60, height: 32 }, style: white }])).toBe(30);
    expect(draws([{ box: { left: 74, top: 10, width: 72, height: 32 }, style: white }])).toBe(0);
    expect(draws([{ box: field, style: white }])).toBe(0);
    expect(draws([{ box: { left: 40, top: 10, width: 60, height: 32 }, style: white }, { box: { left: 100, top: 10, width: 60, height: 32 }, style: white }])).toBe(0);
    // A label the size of the field that paints nothing of its own, with a pseudo-element that does: counted by the pseudo's computed size.
    expect(draws([{ box: field, pseudo: { width: "100px", height: "10px", position: "absolute" } }])).toBe(30);
    expect(draws([{ box: field, pseudo: { width: "200px", height: "32px", position: "absolute" } }])).toBe(0);
    expect(draws([{ box: field, pseudo: { width: "auto", height: "auto" } }])).toBe(0);
    // A painted border is ink (#830, D491, Neon r4 P5): a transparent label with an opaque border covers what the border covers. A
    // border that is not painted (style none, a transparent colour) is not, and a thin ring inside the budget is accepted.
    const ring = (width: string, colour = "rgb(255, 255, 255)", border = "solid"): Partial<StyleView> => Object.fromEntries(["Top", "Right", "Bottom", "Left"].flatMap((side) =>
      [[`border${side}Width`, width], [`border${side}Style`, border], [`border${side}Color`, colour]])) as Partial<StyleView>;
    expect(draws([{ box: field, style: ring("20px") }])).toBe(0);
    expect(draws([{ box: field, style: ring("8px") }])).toBe(0);
    expect(draws([{ box: field, style: ring("4px") }])).toBe(30);
    expect(draws([{ box: field, style: ring("20px", "rgba(0, 0, 0, 0)") }])).toBe(30);
    expect(draws([{ box: field, style: ring("20px", "rgb(255, 255, 255)", "none") }])).toBe(30);
    expect(draws([{ box: field, style: { ...ring("20px", "rgba(0, 0, 0, 0)"), borderImageSource: "linear-gradient(red, red)" } }])).toBe(0);
    // A pseudo-element that has its own transform or scale is measured in space this cannot read, so it counts as the whole field.
    expect(draws([{ box: field, pseudo: { width: "10px", height: "10px", position: "absolute", transform: "matrix(40, 0, 0, 40, 0, 0)" } }])).toBe(0);
    expect(draws([{ box: field, pseudo: { width: "10px", height: "10px", position: "absolute", scale: "40" } }])).toBe(0);
    expect(draws([{ box: field, pseudo: { width: "10px", height: "10px", position: "absolute" } }])).toBe(30);
    // Text alone: line boxes over a quarter of the field are the field's own label; over all of it they are a cover.
    expect(draws([{ box: field, text: { left: 10, top: 10, width: 100, height: 16 } }])).toBe(30);
    expect(draws([{ box: field, text: field }])).toBe(0);
  });

  test("labels: what the budget cannot measure fails closed (#830, D491, Neon r5 P1-3 to P2-1)", () => {
    // Every row is a page whose label paints little by its sizes and lines, yet can paint the whole field; each counts as the whole field.
    type Rect = { left: number; top: number; width: number; height: number };
    /** The share of 12 draws that filled the user name; `parent` is the style of the label's wrapper, `many` repeats the label. */
    const draws = (label: { box: Rect; style?: Partial<StyleView>; pseudo?: Partial<StyleView>; parent?: Partial<StyleView>; many?: number }): number => {
      let filled = 0;
      for (let i = 0; i < 12; i++) {
        const form = {};
        const field = new FakeField("user", "email", {}, form);
        const pass = new FakeField("pass", "password", {}, form);
        const wrapper = new FakeNode(label.parent ?? {});
        const nodes = Array.from({ length: label.many ?? 1 }, () => Object.assign(new FakeNode({ backgroundColor: "rgba(0, 0, 0, 0)", ...label.style }, {}, label.box, "LABEL"), {
          childNodes: [], offsetWidth: label.box.width, offsetHeight: label.box.height, parentElement: wrapper as Ancestor,
          ownerDocument: { createRange: () => ({ selectNodeContents() {}, getClientRects: () => [] }) },
        }));
        const b = label.box;
        const at = (x: number, y: number) => (x >= b.left && x <= b.left + b.width && y >= b.top && y <= b.top + b.height ? nodes : []);
        const view = { ...VIEW, getComputedStyle: (n: { style?: Partial<StyleView> }, pseudo?: string) =>
          ({ ...VIEW.getComputedStyle(n), ...(pseudo && label.pseudo ? { content: '""', ...label.pseudo } : {}) }) };
        field.labels = nodes as never;
        field.ownerDocument = {
          defaultView: view as never,
          createRange: () => ({ selectNodeContents() {}, getClientRects: () => [] }),
          elementFromPoint: (x: number, y: number) => at(x, y)[0] ?? field,
          elementsFromPoint: (x: number, y: number) => [...at(x, y), field],
        };
        if (findForms(root([field, pass]))[0]?.username !== undefined) filled++;
      }
      return filled;
    };
    const field = { left: 10, top: 10, width: 200, height: 32 };
    const side = (name: string, value: string) => Object.fromEntries(["Top", "Right", "Bottom", "Left"].map((s) => [`border${s}${name}`, value]));
    const ring = (width: string): Partial<StyleView> => ({ ...side("Width", width), ...side("Style", "solid"), ...side("Color", "rgb(255, 255, 255)") }) as Partial<StyleView>;
    const picture = "linear-gradient(red, red)";
    // A normal thin ring still fits, so the rows below are failing for their own reason.
    expect(draws({ box: field, style: ring("4px") })).toBe(12);
    // border-image: its width, fill and outset can paint the whole box with a 0 or 1 px border.
    expect(draws({ box: field, style: { ...ring("1px"), borderImageSource: picture } })).toBe(0);
    expect(draws({ box: field, style: { borderImageSource: picture } })).toBe(0);
    // A warped border no longer lines up with its sides: the label's own transform, or any ancestor's, counts the whole field.
    expect(draws({ box: field, style: { ...ring("4px"), rotate: "45deg" } })).toBe(0);
    expect(draws({ box: field, style: ring("4px"), parent: { transform: "matrix(1, 0, 0, -1, 0, 0)" } })).toBe(0);
    expect(draws({ box: field, style: { rotate: "45deg" } })).toBe(12);
    expect(draws({ box: field, parent: { zoom: "2" } })).toBe(12);
    // Pseudo-element content other than an empty string is drawn at a size its box does not give: a 0 x 0 box with big glyphs.
    for (const content of ['"x"', "'x'", "url(a.png)", "counter(n)", "attr(title)"]) {
      expect(draws({ box: field, pseudo: { content, width: "0px", height: "0px", position: "absolute" } })).toBe(0);
    }
    expect(draws({ box: field, pseudo: { content: "''", width: "10px", height: "10px", position: "absolute" } })).toBe(12);
    // Faint labels add up: one tint, or a few, fit; 50 layers at alpha 0.09 do not, however faint each is.
    const faint = { backgroundColor: "rgba(255, 255, 255, 0.09)" };
    expect(draws({ box: field, style: faint })).toBe(12);
    expect(draws({ box: field, style: faint, many: 3 })).toBe(12);
    expect(draws({ box: field, style: faint, many: 50 })).toBe(0);
    expect(draws({ box: field, style: { backgroundColor: "rgb(255, 255, 255)", opacity: "0.09" }, many: 50 })).toBe(0);
    expect(draws({ box: field, style: { backgroundColor: "rgb(255, 255, 255)", opacity: "0.09" } })).toBe(12);
  });

  test("labels: paint that replaces a label or spreads past its box fails closed, and a clipped pseudo-element is bounded (#830, D491, Neon r6 P1, P2-4)", () => {
    // Each label below is 60 px wide (30% of the 200 x 32 field, inside the budget by its box) and where the centre probe always meets it.
    type Rect = { left: number; top: number; width: number; height: number };
    /** The share of 12 draws that filled the user name; `parent` is the wrapper's style, `pseudo` the style of both pseudo-elements. */
    const draws = (label: { box: Rect; style?: Partial<StyleView>; pseudo?: Partial<StyleView>; parent?: Partial<StyleView> }): number => {
      let filled = 0;
      for (let i = 0; i < 12; i++) {
        const form = {};
        const field = new FakeField("user", "email", {}, form);
        const pass = new FakeField("pass", "password", {}, form);
        const wrapper = new FakeNode(label.parent ?? {});
        const node = Object.assign(new FakeNode({ backgroundColor: "rgba(0, 0, 0, 0)", ...label.style }, {}, label.box, "LABEL"), {
          childNodes: [], offsetWidth: label.box.width, offsetHeight: label.box.height, parentElement: wrapper as Ancestor,
          ownerDocument: { createRange: () => ({ selectNodeContents() {}, getClientRects: () => [] }) },
        });
        const b = label.box;
        const at = (x: number, y: number) => (x >= b.left && x <= b.left + b.width && y >= b.top && y <= b.top + b.height ? [node] : []);
        // A pseudo-element a test gives no style generates nothing (the label's own style is not its pseudo-element's).
        const view = { ...VIEW, getComputedStyle: (n: { style?: Partial<StyleView> }, pseudo?: string) =>
          pseudo ? { ...PLAIN, ...(label.pseudo ? { content: '""', ...label.pseudo } : {}) } : VIEW.getComputedStyle(n) };
        field.labels = [node] as never;
        field.ownerDocument = {
          defaultView: view as never,
          createRange: () => ({ selectNodeContents() {}, getClientRects: () => [] }),
          elementFromPoint: (x: number, y: number) => at(x, y)[0] ?? field,
          elementsFromPoint: (x: number, y: number) => [...at(x, y), field],
        };
        if (findForms(root([field, pass]))[0]?.username !== undefined) filled++;
      }
      return filled;
    };
    const field = { left: 10, top: 10, width: 200, height: 32 };
    const mid = { left: 80, top: 10, width: 60, height: 32 };
    const white = "rgb(255, 255, 255)", picture = "linear-gradient(red, red)";
    // `content` on the label replaces what it draws: the whole rectangle, which for a label the size of the field is the field.
    expect(draws({ box: field, style: { content: 'url("data:image/svg+xml;base64,AAAA")' } })).toBe(0);
    expect(draws({ box: mid, style: { content: 'url("data:image/svg+xml;base64,AAAA")' } })).toBe(12);
    for (const content of ["normal", "none", '""', "''", ""]) expect(draws({ box: field, style: { content } })).toBe(12);
    // A border image on a label that paints its own box still fills and spreads past it; on a pseudo-element of any size likewise.
    expect(draws({ box: mid, style: { backgroundColor: white } })).toBe(12);
    expect(draws({ box: mid, style: { backgroundColor: white, borderImageSource: picture } })).toBe(0);
    expect(draws({ box: mid, pseudo: { width: "1px", height: "1px", position: "absolute" } })).toBe(12);
    expect(draws({ box: mid, pseudo: { width: "1px", height: "1px", position: "absolute", borderImageSource: picture } })).toBe(0);
    // An outline reaches its width plus its offset past the box, and a shadow its offset, blur and spread; an inset shadow stays inside.
    const outline = (width: string, offset?: string): Partial<StyleView> => ({ backgroundColor: white, outlineStyle: "solid", outlineWidth: width, ...(offset ? { outlineOffset: offset } : {}) });
    expect(draws({ box: mid, style: outline("100px") })).toBe(0);
    // A thin outline passes on its own; only its offset pushes the reach past the budget (60 px wide, a 2 px ring and a 10 px offset
    // reach 12 px each side, 84 of 200 px), so these two rows turn red when `reachOf` drops `outlineOffset` (Neon r7 P2-1).
    expect(draws({ box: mid, style: outline("2px") })).toBe(12);
    expect(draws({ box: mid, style: outline("2px", "10px") })).toBe(0);
    expect(draws({ box: mid, style: outline("2px", "-1px") })).toBe(12);
    expect(draws({ box: mid, style: { backgroundColor: white, boxShadow: "rgb(255, 255, 255) 0px 0px 0px 400px" } })).toBe(0);
    expect(draws({ box: mid, style: { backgroundColor: white, boxShadow: "rgba(0, 0, 0, 0.3) 0px 1px 3px 0px" } })).toBe(12);
    expect(draws({ box: mid, style: { backgroundColor: white, boxShadow: "rgb(255, 255, 255) 0px 0px 0px 400px inset" } })).toBe(12);
    expect(draws({ box: mid, style: { backgroundColor: white, boxShadow: "rgba(0, 0, 0, 0.3) 0px 1px 3px 0px, rgb(255, 255, 255) 0px 0px 0px 400px" } })).toBe(0);
    expect(draws({ box: mid, style: { backgroundColor: white, boxShadow: "something this cannot read" } })).toBe(0);
    // A shadow in warped space cannot be placed: it counts the whole field.
    expect(draws({ box: mid, style: { backgroundColor: white, boxShadow: "rgba(0, 0, 0, 0.3) 0px 1px 3px 0px", rotate: "45deg" } })).toBe(0);

    // A required mark, a colon or an icon glyph in a pseudo-element is bounded where something clips it (Neon r6 P2-4). The pseudo-element
    // draws text, which no size the browser computes bounds, so it counts as the whole field unless its own box clips it, or it is in
    // the label's flow and the label clips it (then the label's box is the bound, 30% here).
    const star = { content: '"*"', position: "absolute", width: "10px", height: "10px" };
    const clips = { overflowX: "hidden", overflowY: "hidden", display: "block" };
    const inFlow = { content: '"*"', position: "static", width: "auto", height: "auto" };
    expect(draws({ box: mid, pseudo: star })).toBe(0);
    expect(draws({ box: mid, pseudo: { ...star, ...clips } })).toBe(12);
    expect(draws({ box: mid, pseudo: { ...star, ...clips, display: "inline" } })).toBe(0);
    expect(draws({ box: mid, pseudo: { ...star, overflowX: "hidden", overflowY: "visible", display: "block" } })).toBe(0);
    expect(draws({ box: mid, pseudo: { ...star, overflowX: "clip", overflowY: "clip", overflowClipMargin: "0px", display: "block" } })).toBe(12);
    expect(draws({ box: mid, pseudo: { ...star, overflowX: "clip", overflowY: "clip", overflowClipMargin: "400px", display: "block" } })).toBe(0);
    expect(draws({ box: mid, pseudo: { ...star, overflowX: "clip", overflowY: "clip", overflowClipMargin: "content-box 0px", display: "block" } })).toBe(0);
    expect(draws({ box: mid, pseudo: { ...star, ...clips, width: "auto", height: "auto" } })).toBe(0);
    expect(draws({ box: mid, pseudo: { ...star, ...clips, transform: "matrix(40, 0, 0, 40, 0, 0)" } })).toBe(0);
    expect(draws({ box: mid, pseudo: { ...star, ...clips, borderImageSource: picture } })).toBe(0);
    expect(draws({ box: mid, style: clips, pseudo: inFlow })).toBe(12);
    expect(draws({ box: mid, style: clips, pseudo: { ...inFlow, position: "relative" } })).toBe(12);
    expect(draws({ box: mid, style: { overflowX: "clip", overflowY: "clip", overflowClipMargin: "0px", display: "block" }, pseudo: inFlow })).toBe(12);
    expect(draws({ box: mid, style: { overflowX: "clip", overflowY: "clip", overflowClipMargin: "400px", display: "block" }, pseudo: inFlow })).toBe(0);
    // The label's box is the bound, so a label as big as the field is still the field; a label that does not clip, or cannot, is not a bound.
    expect(draws({ box: field, style: clips, pseudo: inFlow })).toBe(0);
    expect(draws({ box: mid, pseudo: inFlow })).toBe(0);
    expect(draws({ box: mid, style: { ...clips, display: "inline" }, pseudo: inFlow })).toBe(0);
    // `overflow` does nothing on a table's inner boxes or on ruby, so only the display types where it really clips are a bound
    // (Neon r7 residual 2: a `display: table-row` label with `overflow: hidden` let a huge mark spill over the field).
    for (const display of ["contents", "table-row", "table-row-group", "table-column", "table", "ruby", "ruby-text", "run-in", "something new"]) {
      expect(draws({ box: mid, pseudo: { ...star, ...clips, display } })).toBe(0);
      expect(draws({ box: mid, style: { ...clips, display }, pseudo: inFlow })).toBe(0);
    }
    for (const display of ["inline-block", "flow-root", "flex", "inline-flex", "grid", "inline-grid", "list-item"]) {
      expect(draws({ box: mid, style: { ...clips, display }, pseudo: inFlow })).toBe(12);
    }
    expect(draws({ box: mid, style: { ...clips, overflowY: "visible" }, pseudo: inFlow })).toBe(0);
    expect(draws({ box: mid, style: { overflowX: "hidden", overflowY: "hidden" }, pseudo: inFlow })).toBe(0);
    expect(draws({ box: mid, style: clips, pseudo: { ...inFlow, position: "absolute" } })).toBe(0);
    expect(draws({ box: mid, style: clips, pseudo: { ...inFlow, position: "fixed" } })).toBe(0);
    expect(draws({ box: mid, style: clips, pseudo: { ...inFlow, rotate: "10deg" } })).toBe(0);
    // Both pseudo-elements in flow count the label's box once, and an own box on top adds to it.
    expect(draws({ box: mid, style: clips, pseudo: inFlow })).toBe(12);
    expect(draws({ box: mid, style: { ...clips, backgroundColor: white }, pseudo: inFlow })).toBe(0);
  });

  test("labels: a label on top counts as part of the field only when the field is in the browser's stack there with nothing but its labels above it", () => {
    // The field's own transparent label, with `pointer-events: auto`, lies over it and is the topmost element at every probe point.
    // Two pages make that a cover without the label painting anything: the field is clipped away (it is not in the stack at all), and
    // an opaque element of the page sits between the label and the field (#830, D491; Neon r4 P1-1).
    const label = Object.assign(new FakeNode({ backgroundColor: "rgba(0, 0, 0, 0)" }, {}, { left: 10, top: 10, width: 200, height: 32 }, "LABEL"),
      { tag: "label", childNodes: [], offsetWidth: 200, offsetHeight: 32, ownerDocument: { createRange: () => ({ selectNodeContents() {}, getClientRects: () => [] }) } });
    const between = new FakeNode({ backgroundColor: "rgb(255, 255, 255)" }, {}, { left: 10, top: 10, width: 200, height: 32 });
    const found = (stack: (field: FakeField) => unknown[]): boolean => {
      const form = {};
      const field = new FakeField("user", "email", {}, form);
      const pass = new FakeField("pass", "password", {}, form);
      field.labels = [label] as never;
      field.ownerDocument = { defaultView: VIEW as never, elementFromPoint: () => label, elementsFromPoint: () => stack(field) };
      return findForms(root([field, pass]))[0]?.username !== undefined;
    };
    // The ordinary floating label: the label, then the field.
    expect(found((field) => [label, field])).toBe(true);
    // (a) The field is clipped away: the stack has the label and no field.
    expect(found(() => [label])).toBe(false);
    // (b) An opaque element between the label and the field.
    expect(found((field) => [label, between, field])).toBe(false);
    // A page that cannot give the stack at all is refused, as before.
    expect(found(() => undefined as never)).toBe(false);
  });

  test("labels: one hit test reads a label's style, and its two pseudo-elements, once, however many points it probes", () => {
    // A call-count guard on cost (#830, D491): nine probe points over the same label used to ask the browser for its computed
    // style, and for `::before` and `::after`, at every point. The reads are kept for one check only.
    const asked = new Map<string, number>();
    const view = { ...VIEW, getComputedStyle: (n: { style?: Partial<StyleView> }, pseudo?: string) => {
      const key = `${(n as { tag?: string }).tag}${pseudo ?? ""}`;
      asked.set(key, (asked.get(key) ?? 0) + 1);
      return VIEW.getComputedStyle(n);
    } };
    const form = {};
    const field = new FakeField("user", "email", {}, form);
    const pass = new FakeField("pass", "password", {}, form);
    const label = Object.assign(new FakeNode({ backgroundColor: "rgba(0, 0, 0, 0)" }, {}, { left: 10, top: 10, width: 200, height: 32 }, "LABEL"),
      { tag: "label", childNodes: [], offsetWidth: 200, offsetHeight: 32, ownerDocument: { createRange: () => ({ selectNodeContents() {}, getClientRects: () => [] }) } });
    field.labels = [label] as never;
    field.ownerDocument = { defaultView: view as never, elementFromPoint: () => label, elementsFromPoint: () => [label, field] };
    expect(findForms(root([field, pass]))[0]?.username).toBe(field);
    expect(Object.fromEntries([...asked].filter(([key]) => key.startsWith("label")))).toEqual({ label: 1, "label::before": 1, "label::after": 1 });
  });

  test("labels: thousands of labels tied to one field are judged by the few that tip the budget, and the field is still refused (#830, D491, Neon r6 P3-7)", () => {
    // A hostile page can tie as many labels to one field as it likes. Once the labels' ink passes the budget nothing else can change
    // the answer, so the rest are not measured: before the early exit every one of 2000 labels was asked for its style three times.
    let asked = 0;
    const view = { ...VIEW, getComputedStyle: (n: { style?: Partial<StyleView> }) => { if ((n as { tag?: string }).tag === "label") asked++; return VIEW.getComputedStyle(n); } };
    const form = {};
    const field = new FakeField("user", "email", {}, form);
    const pass = new FakeField("pass", "password", {}, form);
    const labels = Array.from({ length: 2000 }, () => Object.assign(new FakeNode({ backgroundColor: "rgb(255, 255, 255)" }, {}, { left: 10, top: 10, width: 200, height: 32 }, "LABEL"),
      { tag: "label", childNodes: [], offsetWidth: 200, offsetHeight: 32, ownerDocument: { createRange: () => ({ selectNodeContents() {}, getClientRects: () => [] }) } }));
    field.labels = labels as never;
    field.ownerDocument = { defaultView: view as never, elementFromPoint: () => labels[0], elementsFromPoint: () => [...labels, field] };
    expect(findForms(root([field, pass]))[0]?.username).toBeUndefined();
    expect(asked).toBeLessThan(20);
  });


  test("labels: the label that tips the ink budget is not measured for its text (#830, D491, Neon r7 P3-4)", () => {
    // Past the ink budget the field is refused whatever the text says, so the label that tips it must not pay for its line boxes.
    let ranges = 0;
    const form = {};
    const field = new FakeField("user", "email", {}, form);
    const pass = new FakeField("pass", "password", {}, form);
    const rect = { left: 10, top: 10, width: 200, height: 32 };
    const labels = Array.from({ length: 3 }, () => Object.assign(new FakeNode({ backgroundColor: "rgb(255, 255, 255)" }, {}, rect, "LABEL"),
      { tag: "label", childNodes: [{ nodeType: 3, data: "Email" }], offsetWidth: 200, offsetHeight: 32 }));
    field.labels = labels as never;
    field.ownerDocument = {
      defaultView: VIEW as never,
      createRange: () => { ranges++; return { selectNodeContents() {}, getClientRects: () => [] }; },
      elementFromPoint: () => labels[0],
      elementsFromPoint: () => [...labels, field],
    };
    expect(findForms(root([field, pass]))[0]?.username).toBeUndefined();
    expect(ranges).toBe(0);
  });

  test("hit test: a document that cannot be asked refuses the field, and a nested shadow host is asked down to its inner element", () => {
    const form = {};
    const lone = new FakeField("lone", "password", {}, form);
    lone.ownerDocument = { defaultView: VIEW as never };
    expect(findForms(root([lone]))).toEqual([]);
    // The document answers the outer host, the host's root answers the next host, and that root answers the field.
    const field = new FakeField("deep", "password", {});
    const inner = { querySelectorAll: () => [field], elementFromPoint: () => field };
    const middleHost = { tagName: "X-MIDDLE" };
    const middle = { querySelectorAll: () => [middleHost], elementFromPoint: () => middleHost };
    const outerHost = { tagName: "X-OUTER" };
    field.ownerDocument = { defaultView: VIEW as never, elementFromPoint: () => outerHost };
    const opener = (node: unknown) => (node === outerHost ? (middle as never) : node === middleHost ? (inner as never) : undefined);
    expect(findForms(root([outerHost]), opener)[0]?.password).toBe(field);
    expect(findForms(root([outerHost]), () => undefined)).toEqual([]);
  });

  test("hit test: a scan that has to scroll to a field puts the scroll position back, and one that needs no scroll does not scroll", () => {
    const moves: string[] = [];
    const doc = (field: FakeField) => ({
      defaultView: {
        ...VIEW, scrollX: 5, scrollY: 7,
        scrollBy: (o: { left: number; top: number }) => { moves.push(`by ${o.left},${o.top}`); field.box = { left: 10, top: 200, width: 200, height: 32 }; },
        scrollTo: (o: { left: number; top: number; behavior: string }) => { moves.push(`to ${o.left},${o.top},${o.behavior}`); },
      } as never,
      documentElement: new FakeNode(), body: new FakeNode(),
      elementFromPoint: () => field,
    });
    const below = new FakeField("below", "password", {});
    below.box = { left: 10, top: 4000, width: 200, height: 32 };
    below.ownerDocument = doc(below);
    expect(findForms(root([below]))[0]?.password).toBe(below);
    expect(moves).toEqual(["by -290,3716", "to 5,7,instant"]);
    moves.length = 0;
    const near = new FakeField("near", "password", {});
    near.ownerDocument = doc(near);
    expect(findForms(root([near]))[0]?.password).toBe(near);
    expect(moves).toEqual([]);
  });

  /** A fake page that really scrolls: fields sit at document positions, and `scrollBy` and `scrollTo` move them, logging each call. */
  function scrollingPage(tops: Record<string, number>, log: string[]) {
    const fields = Object.entries(tops).map(([name, top]) => {
      const field = new FakeField(name, name.startsWith("pass") ? "password" : "text", name.startsWith("pass") ? {} : { name: "username" }, formObject);
      return { field, top };
    });
    let scrollY = 0;
    const place = () => { for (const { field, top } of fields) field.box = { left: 10, top: top - scrollY, width: 200, height: 32 }; };
    place();
    const view = {
      ...VIEW,
      get scrollY() { return scrollY; },
      scrollBy: (o: { left: number; top: number }) => { log.push(`by ${Math.round(o.top)}`); scrollY += o.top; place(); },
      scrollTo: (o: { left: number; top: number }) => { log.push(`to ${o.top}`); scrollY = o.top; place(); },
    };
    // The field is answered as the topmost element only while it is inside the viewport (a person cannot hit what is off screen).
    for (const { field } of fields) {
      field.ownerDocument = { defaultView: view as never, documentElement: new FakeNode(), body: new FakeNode(), elementFromPoint: (x: number, y: number) => (y >= 0 && y < 600 && x >= 0 && x < 800 ? field : undefined) };
    }
    return { fields: fields.map(({ field }) => field), page: root(fields.map(({ field }) => field)) };
  }
  const formObject = {};

  test("scan scrolls: one scroll back for the whole scan, not one per field, and none for an in-view login when a far honeypot exists", () => {
    // A honeypot user name far above and the login far below the fold: both are scrolled to, and the position is restored once at the end.
    const log: string[] = [];
    const { page } = scrollingPage({ honey: 5000, pass: 9000 }, log);
    findForms(page);
    expect(log.filter((entry) => entry.startsWith("to"))).toEqual(["to 0"]);
    // An in-view login and a honeypot user name far below, before it in the document: the scan never scrolls.
    const quiet: string[] = [];
    const { page: view } = scrollingPage({ honey: 5000, user: 40, pass: 100 }, quiet);
    const form = findForms(view)[0];
    expect(form?.username?.tagName).toBe("INPUT");
    expect(quiet).toEqual([]);
    // The fill's own scan does not scroll back just before its writes scroll there again: only the writes' scrolling shows.
    const filling: string[] = [];
    const { page: fillable } = scrollingPage({ user: 5000, pass: 5100 }, filling);
    expect(fillPage(fillable, { username: "alex", password: "pw" }).filled).toEqual(["username", "password"]);
    expect(filling.filter((entry) => entry.startsWith("to"))).toEqual([]);
  });

  test("a viewport axis that is locked is not scrolled: a script's scroll would reach a field that no person can", () => {
    const moves: string[] = [];
    const trap = new FakeField("trap", "password", {});
    trap.box = { left: 10000, top: 10, width: 200, height: 32 };
    const body = new FakeNode({ overflowX: "hidden", overflowY: "visible" });
    trap.ownerDocument = {
      defaultView: { ...VIEW, scrollBy: (o: { left: number; top: number }) => { moves.push(`by ${o.left},${o.top}`); }, scrollTo: () => {} } as never,
      documentElement: new FakeNode({ overflowX: "visible", overflowY: "visible" }), body,
      elementFromPoint: () => trap,
    };
    // Still off screen after the (horizontal-free) scroll: refused, and the scroll asked for no horizontal move.
    expect(findForms(root([trap]))).toEqual([]);
    expect(moves.every((move) => move.startsWith("by 0,"))).toBe(true);
  });

  test("placement: a field must be where a person can see it, and a partly hidden one is scrolled to once", () => {
    // A field a few pixels inside the viewport edge, which cannot be moved (the fake has no scroll), is not placed.
    const slivers: [string, { left: number; top: number; width: number; height: number }][] = [
      ["a 4 x 4 px corner", { left: -196, top: -28, width: 200, height: 32 }],
      ["a 4 px top strip", { left: 10, top: -28, width: 200, height: 32 }],
      ["a 4 px left strip", { left: -196, top: 10, width: 200, height: 32 }],
      ["a 4 px bottom strip", { left: 10, top: 596, width: 200, height: 32 }],
      ["a 4 px right strip", { left: 796, top: 10, width: 200, height: 32 }],
      ["a field whose middle is outside the viewport", { left: 10, top: 590, width: 200, height: 32 }],
    ];
    for (const [name, box] of slivers) {
      const field = new FakeField("sliver", "password", {});
      field.box = box;
      expect([name, findForms(root([field]))]).toEqual([name, []]);
    }
    // A field that is 6 px in at the bottom is scrolled to; the scroll brings it into the middle and it passes.
    const peek = new FakeField("peek", "password", {});
    peek.box = { left: 10, top: 594, width: 200, height: 32 };
    const moves: string[] = [];
    peek.ownerDocument = {
      defaultView: { ...VIEW, scrollBy: (o: { left: number; top: number }) => { moves.push(`${o.left},${o.top}`); peek.box = { left: 10, top: 284, width: 200, height: 32 }; }, scrollTo: () => {} } as never,
      documentElement: new FakeNode(), body: new FakeNode(), elementFromPoint: () => peek,
    };
    expect(findForms(root([peek]))[0]?.password).toBe(peek);
    expect(moves).toEqual(["-290,310"]);
    // A field in view whose hit test fails (a sticky header over it) gets one scroll that centres it, and passes when that clears it.
    const sticky = new FakeField("sticky", "password", {});
    sticky.box = { left: 10, top: 40, width: 200, height: 32 };
    let cleared = false;
    const stickyMoves: string[] = [];
    sticky.ownerDocument = {
      defaultView: { ...VIEW, scrollBy: () => { stickyMoves.push("by"); cleared = true; sticky.box = { left: 10, top: 284, width: 200, height: 32 }; }, scrollTo: () => {} } as never,
      documentElement: new FakeNode(), body: new FakeNode(), elementFromPoint: () => cleared ? sticky : {},
    };
    expect(findForms(root([sticky]))[0]?.password).toBe(sticky);
    expect(stickyMoves).toEqual(["by"]);
    // The same field under a cover that a scroll does not clear is scrolled to once only, and refused.
    const stuck = new FakeField("stuck", "password", {});
    stuck.box = { left: 10, top: 40, width: 200, height: 32 };
    let tries = 0;
    stuck.ownerDocument = { defaultView: { ...VIEW, scrollBy: () => { tries++; }, scrollTo: () => {} } as never, documentElement: new FakeNode(), body: new FakeNode(), elementFromPoint: () => {} };
    expect(findForms(root([stuck]))).toEqual([]);
    expect(tries).toBe(1);
  });

  test("a field drawn with a font size under 1 px shows no glyph and is refused; an ancestor's font size does not matter", () => {
    const field = new FakeField("tiny", "password", {});
    field.style = { fontSize: "0px" };
    expect(findForms(root([field]))).toEqual([]);
    const fine = new FakeField("fine", "password", {});
    fine.style = { fontSize: "1px" };
    expect(findForms(root([fine]))[0]?.password).toBe(fine);
    const inherited = new FakeField("inherited", "password", {});
    const wrap = new FakeNode({ fontSize: "0px" });
    inherited.parentElement = wrap;
    expect(findForms(root([inherited]))[0]?.password).toBe(inherited);
  });

  test("containment on html or body stops body's overflow from reaching the viewport, so a script may scroll that axis as a person's wheel could", () => {
    /** The horizontal scroll the fill asks for a field far to the right, with `html` and `body` styled as given. */
    const asked = (html: Partial<StyleView>, body: Partial<StyleView>): number[] => {
      const moves: number[] = [];
      const field = new FakeField("far", "password", {});
      field.box = { left: 5000, top: 10, width: 200, height: 32 };
      field.ownerDocument = {
        defaultView: { ...VIEW, scrollBy: (o: { left: number; top: number }) => { moves.push(o.left); }, scrollTo: () => {} } as never,
        documentElement: new FakeNode({ overflowX: "visible", overflowY: "visible", ...html }), body: new FakeNode({ overflowY: "visible", ...body }), elementFromPoint: () => field,
      };
      findForms(root([field]));
      return moves;
    };
    // Without containment body's `overflow-x: hidden` goes to the viewport and locks it.
    expect(asked({}, { overflowX: "hidden" }).every((left) => left === 0)).toBe(true);
    // With layout, paint, content or strict containment on either, it does not: the axis is not locked by it.
    for (const contain of ["layout", "paint", "content", "strict", "layout paint"]) {
      expect([contain, asked({ contain }, { overflowX: "hidden" }).some((left) => left > 0)]).toEqual([contain, true]);
      expect([contain, asked({}, { overflowX: "hidden", contain }).some((left) => left > 0)]).toEqual([contain, true]);
    }
    // Containment that is not layout or paint (size, style, inline-size) changes nothing; html's own overflow always applies.
    expect(asked({}, { overflowX: "hidden", contain: "size" }).every((left) => left === 0)).toBe(true);
    expect(asked({ overflowX: "hidden", contain: "paint" }, {}).every((left) => left === 0)).toBe(true);
  });

  test("a field in a content-visibility:auto section the browser has not rendered is skipped", () => {
    const form = {};
    const lazy = new FakeField("lazy", "text", { name: "username" }, form);
    lazy.unrendered = true;
    const pass = new FakeField("pass", "password", {}, form);
    expect(summarise(findForms(root([lazy, pass]))[0]).fields).toEqual(["password"]);
    lazy.unrendered = false;
    expect(summarise(findForms(root([lazy, pass]))[0]).fields).toEqual(["username", "password"]);
  });

  test("a mask clips its box like a clip-path does, with overflow visible, for fixed and in-flow fields", () => {
    // CSS Masking 1 §6: a non-none `mask-image` (the `mask` shorthand and `-webkit-mask-image` set the same property)
    // paints the box's contents only inside the mask painting area, the border box by default. A 0x0 box shows nothing.
    for (const position of ["fixed", "static"]) {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      trap.style = { position };
      trap.parentElement = new FakeNode({ maskImage: "linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0))" }, {}, { left: 10, top: 10, width: 0, height: 0 });
      const pass = new FakeField("pass", "password", {}, form);
      expect([position, summarise(findForms(root([trap, pass]))[0]).fields]).toEqual([position, ["password"]]);
    }
    // No mask, or a mask on a box that holds the field, clips nothing that matters.
    const form = {};
    const plain = new FakeField("plain", "email", {}, form);
    plain.parentElement = new FakeNode({ maskImage: "none" }, {}, { left: 10, top: 10, width: 0, height: 0 });
    const held = new FakeField("held", "password", {}, form);
    held.parentElement = new FakeNode({ maskImage: "linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0))" });
    expect(summarise(findForms(root([plain, held]))[0]).fields).toEqual(["username", "password"]);
  });

  test("a mask or a filter that leaves a roomy box with nothing painted refuses it (paint-only hiding)", () => {
    // Measured in Chromium 158 by counting the pixels of a #ff0000 box: each trap below paints none while hit-testing still
    // succeeds. The wrapper is roomy, so only the paint rule can refuse the field.
    const roomy = { left: 0, top: 0, width: 600, height: 200 };
    const under = (style: Partial<StyleView>) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      trap.parentElement = new FakeNode(style, {}, roomy);
      const pass = new FakeField("pass", "password", {}, form);
      return summarise(findForms(root([trap, pass]))[0]).fields;
    };
    const black = "linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0))";
    const refused: FieldKind[] = ["password"], filled: FieldKind[] = ["username", "password"];
    const traps: [string, Partial<StyleView>][] = [
      ["mask-size:0", { maskImage: black, maskSize: "0px auto" }],
      ["mask-size with one zero side", { maskImage: black, maskSize: "10px 0px" }],
      ["mask-position offscreen, no-repeat", { maskImage: black, maskRepeat: "no-repeat", maskPosition: "-9999px 0px", maskSize: "auto" }],
      ["mask-position past the far edge, no-repeat", { maskImage: black, maskRepeat: "no-repeat", maskPosition: "700px 0px" }],
      ["transparent gradient", { maskImage: "linear-gradient(rgba(0, 0, 0, 0), rgba(0, 0, 0, 0))" }],
      ["no-repeat tile at a pixel offset inside the box (not provable)", { maskImage: black, maskRepeat: "no-repeat", maskPosition: "20px 0px" }],
      ["repeat even at a far offset (not provable)", { maskImage: black, maskRepeat: "repeat", maskPosition: "-9999px 0px" }],
      ["svg mask", { maskImage: 'url("#m")' }],
      ["svg mask among layers", { maskImage: `${black}, url("#m")` }],
      ["luminance mode", { maskImage: black, maskMode: "luminance" }],
      ["exclude composite of two layers", { maskImage: `${black}, ${black}`, maskComposite: "exclude, exclude" }],
      ["filter opacity(0)", { filter: "opacity(0)" }],
      ["filter opacity(0.01)", { filter: "opacity(0.01)" }],
      ["filter opacity(1%)", { filter: "opacity(1%)" }],
      ["filter opacity(0.5) opacity(0.01)", { filter: "opacity(0.5) opacity(0.01)" }],
      ["filter blur then opacity(0.05)", { filter: "blur(2px) opacity(0.05)" }],
      ["filter with a url()", { filter: 'url("#f")' }],
      ["filter opacity together with the element opacity", { filter: "opacity(0.5)", opacity: "0.1" }],
      // The filter allowlist (#830, D491): each of these paints nothing readable, or cannot be proven to.
      ["filter brightness(0)", { filter: "brightness(0)" }],
      ["filter brightness(0.4) just under the floor", { filter: "brightness(0.4)" }],
      ["filter brightness(1.6) just over the ceiling", { filter: "brightness(1.6)" }],
      ["filter brightness(2) after contrast(0)", { filter: "contrast(0) brightness(2)" }],
      ["filter contrast(0)", { filter: "contrast(0)" }],
      ["filter contrast(2.5)", { filter: "contrast(2.5)" }],
      ["filter invert(1)", { filter: "invert(1)" }],
      ["filter brightness(0) invert(1)", { filter: "brightness(0) invert(1)" }],
      ["filter blur(1000px)", { filter: "blur(1000px)" }],
      ["filter blur(100px)", { filter: "blur(100px)" }],
      ["filter blur(3px)", { filter: "blur(3px)" }],
      // Each function alone is on the allowlist; composed they are not (#830, D491): the product of every brightness, the product of
      // every contrast and the sum of every blur in one list, and across the ancestors, are bounded as well.
      ["filter contrast(0.5) x8 and brightness(1.5) x3", { filter: `${"contrast(0.5) ".repeat(8)}${"brightness(1.5) ".repeat(3)}`.trim() }],
      ["filter contrast(0.5) x2 under the contrast floor", { filter: "contrast(0.5) contrast(0.5)" }],
      ["filter contrast(1.5) x2 over the contrast ceiling", { filter: "contrast(1.5) contrast(1.5)" }],
      ["filter brightness(0.7) x2 under the brightness floor", { filter: "brightness(0.7) brightness(0.7)" }],
      ["filter brightness(1.3) x2 over the brightness ceiling", { filter: "brightness(1.3) brightness(1.3)" }],
      ["filter blur(2px) x40", { filter: "blur(2px) ".repeat(40).trim() }],
      ["filter blur(1.5px) x2", { filter: "blur(1.5px) blur(1.5px)" }],
      ["a filter this does not know", { filter: "sparkle(3)" }],
      ["text that is no filter function", { filter: "grayscale(1) junk" }],
      ["mix-blend-mode screen", { mixBlendMode: "screen" }],
      ["mix-blend-mode multiply", { mixBlendMode: "multiply" }],
      ["mix-blend-mode difference", { mixBlendMode: "difference" }],
    ];
    for (const [name, style] of traps) expect([name, under(style)]).toEqual([name, refused]);
    // Guards: masks and filters that paint something are left alone.
    const guards: [string, Partial<StyleView>][] = [
      ["opaque gradient", { maskImage: black, maskSize: "auto", maskRepeat: "repeat", maskPosition: "0% 0%", maskComposite: "add", maskMode: "match-source" }],
      ["fading gradient", { maskImage: "linear-gradient(rgba(0, 0, 0, 0), rgb(0, 0, 0) 16px, rgb(0, 0, 0) 90%, rgba(0, 0, 0, 0))" }],
      ["no mask at all", { maskImage: "none" }],
      ["no-repeat with the default position", { maskImage: black, maskRepeat: "no-repeat", maskPosition: "0% 0%" }],
      ["two layers that add", { maskImage: `${black}, ${black}`, maskComposite: "add, add" }],
      ["filter opacity(50%)", { filter: "opacity(0.5)" }],
      ["filter opacity(1) blur(0px)", { filter: "opacity(1) blur(0px)" }],
      ["filter brightness(1.2)", { filter: "brightness(1.2)" }],
      ["filter brightness(50%) at the floor", { filter: "brightness(50%)" }],
      ["filter contrast(1.5)", { filter: "contrast(1.5)" }],
      ["filter blur(1px)", { filter: "blur(1px)" }],
      ["filter contrast, brightness and blur that stay inside the bounds together", { filter: "contrast(1.2) contrast(1.2) brightness(1.1) brightness(1.2) blur(1px) blur(1px)" }],
      ["filter contrast(0.5) and contrast(2): the product is 1", { filter: "contrast(0.5) contrast(2)" }],
      ["filter drop-shadow with a colour", { filter: "drop-shadow(rgba(0, 0, 0, 0.3) 0px 1px 2px)" }],
      ["filter grayscale, sepia, saturate and hue-rotate", { filter: "grayscale(1) sepia(0.5) saturate(2) hue-rotate(30deg)" }],
      ["mix-blend-mode normal", { mixBlendMode: "normal" }],
    ];
    for (const [name, style] of guards) expect([name, under(style)]).toEqual([name, filled]);
  });

  test("filters on different ancestors compose: the products and the blur sum are judged over the whole walk", () => {
    // The same bounds as one filter list (#830, D491), but spread over nested boxes, each of which is on the allowlist alone.
    const under = (filters: string[]) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      let below: { parentElement: Ancestor | null } = trap;
      for (const filter of filters) {
        const wrap = new FakeNode({ filter }, {}, { left: 0, top: 0, width: 600, height: 200 });
        below.parentElement = wrap;
        below = wrap;
      }
      const pass = new FakeField("pass", "password", {}, form);
      return summarise(findForms(root([trap, pass]))[0]).fields;
    };
    const refused: FieldKind[] = ["password"], filled: FieldKind[] = ["username", "password"];
    expect(under(Array(8).fill("contrast(0.5)"))).toEqual(refused);
    expect(under([...Array(8).fill("contrast(0.5)"), ...Array(3).fill("brightness(1.5)")])).toEqual(refused);
    expect(under(Array(4).fill("brightness(1.3)"))).toEqual(refused);
    expect(under(Array(40).fill("blur(2px)"))).toEqual(refused);
    expect(under(["blur(1.5px)", "blur(1.5px)"])).toEqual(refused);
    // Inside the bounds, spread out or not, a field is still filled.
    expect(under(["contrast(1.2)", "contrast(1.2)", "brightness(1.1)", "blur(1px)", "blur(1px)"])).toEqual(filled);
    expect(under(["contrast(0.5)", "contrast(2)"])).toEqual(filled);
  });

  test("the scan reads each ancestor's style once per field and runs no document-wide selector query", () => {
    // A call-count guard on cost, not on time: a change that makes the scan ask `getComputedStyle` more often per element, or
    // that runs a `querySelector` over the whole document per field (as `:modal` would), shows up here and not in a flaky timer.
    let styles = 0, queries = 0;
    const view = { ...VIEW, getComputedStyle: (node: { style?: Partial<StyleView> }) => { styles++; return VIEW.getComputedStyle(node); } };
    const doc = { defaultView: view as never, querySelector: () => { queries++; return null; }, querySelectorAll: () => { queries++; return []; } } as NonNullable<FieldElement["ownerDocument"]>;
    const form = {};
    const wrap = new FakeNode(), outer = new FakeNode();
    wrap.parentElement = outer;
    const fields = Array.from({ length: 20 }, (_, i) => {
      const field = new FakeField(`f${i}`, i === 19 ? "password" : "text", { name: `field${i}` }, form);
      field.parentElement = wrap; field.ownerDocument = { ...doc, elementFromPoint: () => field };
      return field;
    });
    findForms(root(fields));
    // The cheap checks run on every candidate and read no style; the paint walk runs only for the two fields a form would pick
    // (the password and the text field before it). Each walks itself and its two ancestors: 3 reads.
    expect(styles).toBe(2 * 3);
    expect(queries).toBe(0);
  });

  test("a top-layer login inside an opacity:0 wrapper is drawn and filled; the same login outside the top layer is not", () => {
    // Measured in Chromium 158: a showModal() or showPopover() element ignores its ancestors' opacity (hit and painted), yet
    // checkVisibility({ checkOpacity: true }) is false for it, so the browser's own check must not ask about opacity.
    for (const top of [true, false]) {
      const form = {};
      const field = new FakeField("field", "text", { name: "username" }, form);
      const pass = new FakeField("pass", "password", {}, form);
      const layer = new FakeNode({ position: "fixed" }, {}, { left: 0, top: 0, width: 600, height: 400 }, "DIALOG");
      layer.topLayer = top;
      layer.parentElement = new FakeNode({ opacity: "0" }, {}, { left: 0, top: 0, width: 600, height: 400 });
      for (const f of [field, pass]) { f.parentElement = layer; f.faded = true; }
      expect([top, summarise(findForms(root([field, pass]))[0]).fields]).toEqual([top, top ? ["username", "password"] : []]);
    }
  });

  test("a filter opacity() is clamped to 0..1, and one that does not parse fades the box out", () => {
    // Filter Effects 1 §opacity(): above 1 acts as 1, so `opacity(5) opacity(0.05)` is 0.05 and not 0.25; a value that is not
    // a number or percentage is not skipped, which would leave an invisible box counted as fully seen.
    const under = (filter: string) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      trap.parentElement = new FakeNode({ filter });
      const pass = new FakeField("pass", "password", {}, form);
      return summarise(findForms(root([trap, pass]))[0]).fields;
    };
    for (const filter of ["opacity(5) opacity(0.05)", "opacity(500%) opacity(5%)", "opacity(-1)", "opacity(NaN)", "opacity(abc)", "opacity(1e999) opacity(0.05)"]) {
      expect([filter, under(filter)]).toEqual([filter, ["password"]]);
    }
    for (const filter of ["opacity(5)", "opacity(150%)", "opacity(0.5) opacity(2)", "opacity()"]) expect([filter, under(filter)]).toEqual([filter, ["username", "password"]]);
  });

  test("round 6: a mask must be provably opaque over the field, or the field is refused (fail-closed allowlist)", () => {
    // Twelve masks measured in Chromium 158 to paint nothing while hit-testing succeeds slipped past the round-5 denylist; an
    // allowlist reads only the shapes our own UI uses. The wrapper is roomy and the field sits at 10,10 (200 x 32).
    const roomy = { left: 0, top: 0, width: 600, height: 200 };
    const under = (style: Partial<StyleView>, box = roomy) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      trap.parentElement = new FakeNode(style, {}, box);
      const pass = new FakeField("pass", "password", {}, form);
      return summarise(findForms(root([trap, pass]))[0]).fields;
    };
    const black = "linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0))";
    const clear = "linear-gradient(rgba(0, 0, 0, 0), rgba(0, 0, 0, 0))";
    const png = 'url("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=")';
    const traps: [string, Partial<StyleView>][] = [
      ["-webkit-mask-box-image gradient", { webkitMaskBoxImage: clear }],
      ["-webkit-mask-box-image-source png", { webkitMaskBoxImageSource: png }],
      ["image-set of a transparent png", { maskImage: `image-set(${png} 1x)` }],
      ["alpha 0.01 gradient", { maskImage: "linear-gradient(rgba(0, 0, 0, 0.01), rgba(0, 0, 0, 0.01))" }],
      ["oklch zero-alpha stops", { maskImage: "linear-gradient(oklch(0 0 0 / 0), oklch(0 0 0 / 0))" }],
      ["color(srgb) zero-alpha stops", { maskImage: "linear-gradient(color(srgb 0 0 0 / 0), color(srgb 0 0 0 / 0))" }],
      ["radial gradient of radius 0", { maskImage: "radial-gradient(circle 0px at 0px 0px, rgb(0, 0, 0), rgba(0, 0, 0, 0))" }],
      ["conic gradient of zero angles", { maskImage: "conic-gradient(from 0deg, rgb(0, 0, 0) 0deg 0deg, rgba(0, 0, 0, 0) 0deg)" }],
      ["transparent until 99%, field at the top", { maskImage: "linear-gradient(rgba(0, 0, 0, 0) 99%, rgb(0, 0, 0) 100%)" }],
      ["mask-size 0.1px", { maskImage: black, maskSize: "0.1px 0.1px", maskRepeat: "no-repeat" }],
      ["mask-position 200% 0%", { maskImage: black, maskRepeat: "no-repeat", maskPosition: "200% 0%" }],
      ["mask-position calc(100% + 20px) 0px", { maskImage: black, maskRepeat: "no-repeat", maskPosition: "calc(100% + 20px) 0px" }],
      ["a 10px tile at 0,0", { maskImage: black, maskSize: "10px 10px", maskRepeat: "no-repeat", maskPosition: "0% 0%" }],
      ["mask-clip content-box", { maskImage: black, maskClip: "content-box" }],
      ["mask-origin padding-box", { maskImage: black, maskOrigin: "padding-box" }],
      ["a 45deg gradient", { maskImage: "linear-gradient(45deg, rgb(0, 0, 0), rgb(0, 0, 0))" }],
      ["repeating gradient", { maskImage: "repeating-linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0) 10px)" }],
      ["a rotated masked box", { maskImage: black, rotate: "10deg" }],
      ["subtract composite", { maskImage: `${black}, ${black}`, maskComposite: "subtract, add" }],
      ["intersect with a clear layer", { maskImage: `${black}, ${clear}`, maskComposite: "intersect, add" }],
    ];
    for (const [name, style] of traps) expect([name, under(style)]).toEqual([name, ["password"]]);
    // Guards: the exact computed shapes our own UI uses, and the multi-layer fades, still fill.
    const ui = "rgb(0, 0, 0)", none = "rgba(0, 0, 0, 0)";
    const guards: [string, Partial<StyleView>][] = [
      ["ui-scroll-fade bottom", { maskImage: `linear-gradient(${ui} calc(100% - 22px), ${none})` }],
      ["ui-scroll-fade top, field below the fade", { maskImage: `linear-gradient(${none}, ${ui} 4px)` }],
      ["ui-scroll-fade x right", { maskImage: `linear-gradient(90deg, ${ui} calc(100% - 14px), ${none})` }],
      ["ui-scroll-fade x left", { maskImage: `linear-gradient(90deg, ${none}, ${ui} 4px)` }],
      ["ui-scroll-fade left right", { maskImage: `linear-gradient(90deg, ${none}, ${ui} 4px, ${ui} calc(100% - 14px), ${none})` }],
      ["ui-scroll-fade top bottom", { maskImage: `linear-gradient(${none}, ${ui} 4px, ${ui} calc(100% - 22px), ${none})` }],
      ["side fade", { maskImage: `linear-gradient(90deg, ${none} 0px, ${ui} 4px, ${ui} calc(100% - 60px), ${none} calc(100% - 12px))` }],
      ["to right keyword", { maskImage: `linear-gradient(to right, ${ui}, ${ui})` }],
      ["2D scroll fade: two gradients, intersect", { maskImage: `linear-gradient(${none}, ${ui} 4px, ${ui} calc(100% - 22px), ${none}), linear-gradient(90deg, ${none}, ${ui} 4px, ${ui} calc(100% - 14px), ${none})`, maskComposite: "intersect, add" }],
      ["opaque layer added over a clear one", { maskImage: `${black}, ${clear}`, maskComposite: "add, add" }],
    ];
    for (const [name, style] of guards) expect([name, under(style)]).toEqual([name, ["username", "password"]]);
    // A field in the faded edge is judged by the least alpha it lies over: 0.25 at its top edge is above the floor, 0.025 is not.
    expect(under({ maskImage: `linear-gradient(${none}, ${ui} 400px)` })).toEqual(["password"]);
    expect(under({ maskImage: `linear-gradient(${none}, ${ui} 40px)` })).toEqual(["username", "password"]);
  });

  test("round 7 A: a mask is refused under any ancestor that changes the coordinate space (transform, zoom, offset-path, perspective)", () => {
    // The mask's stops are in the masked box's own coordinates and the field's rectangle is in the viewport: any box from the
    // masked one up to the top layer that flips, rotates, scales or zooms makes the two disagree. Each of these painted 0 red
    // pixels in Chromium 158 while the rectangles said the field was seen (extension-fill-forms.check.ts 1b8c).
    const fade = "linear-gradient(rgba(0, 0, 0, 0), rgb(0, 0, 0) 4px)";
    /** A field inside a masked box inside `above` (a wrapper with that style); `onMask` adds style to the masked box. */
    const under = (above: Partial<StyleView> | undefined, onMask: Partial<StyleView> = {}, between: Partial<StyleView> | undefined = undefined) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      const masked = new FakeNode({ maskImage: fade, ...onMask }, {}, { left: 0, top: 0, width: 600, height: 200 });
      const inner = between ? new FakeNode(between, {}, { left: 0, top: 0, width: 600, height: 200 }) : undefined;
      trap.parentElement = inner ?? masked;
      if (inner) inner.parentElement = masked;
      masked.parentElement = above ? new FakeNode(above, {}, { left: 0, top: 0, width: 600, height: 200 }) : null;
      const pass = new FakeField("pass", "password", {}, form);
      return summarise(findForms(root([trap, pass]))[0]).fields;
    };
    const warps: [string, Partial<StyleView>][] = [
      ["transform: scaleY(-1)", { transform: "matrix(1, 0, 0, -1, 0, 0)" }],
      ["transform: rotate(180deg)", { transform: "matrix(-1, 0, 0, -1, 0, 0)" }],
      ["transform: rotate(90deg)", { transform: "matrix(0, 1, -1, 0, 0, 0)" }],
      ["transform: scale(2)", { transform: "matrix(2, 0, 0, 2, 0, 0)" }],
      ["scale: 1 -1", { scale: "1 -1" }],
      ["rotate: 180deg", { rotate: "180deg" }],
      ["translate: 0 0 100px", { translate: "0px 0px 100px" }],
      ["zoom: 2", { zoom: "2" }],
      ["zoom: 0.5", { zoom: "0.5" }],
      ["offset-path with offset-rotate: 180deg", { offsetPath: 'path("M 150 100")' }],
      ["perspective: 200px", { perspective: "200px" }],
    ];
    for (const [name, style] of warps) {
      expect(["ancestor " + name, under(style)]).toEqual(["ancestor " + name, ["password"]]);
      expect(["masked box " + name, under(undefined, style)]).toEqual(["masked box " + name, ["password"]]);
    }
    // Several boxes up counts too, and so does the first box above the mask when a plain box sits between.
    const far = new FakeNode({ zoom: "2" }, {}, { left: 0, top: 0, width: 600, height: 200 });
    const form = {};
    const trap = new FakeField("trap", "text", { name: "username" }, form);
    const masked = new FakeNode({ maskImage: fade }, {}, { left: 0, top: 0, width: 600, height: 200 });
    const plain = new FakeNode();
    trap.parentElement = masked; masked.parentElement = plain; plain.parentElement = far;
    expect(summarise(findForms(root([trap, new FakeField("pass", "password", {}, form)]))[0]).fields).toEqual(["password"]);
    // Guards: our own fade under plain boxes, a warp with no mask anywhere, a warp between the field and the mask (the
    // field's rectangle already includes it), and a warp above a top-layer box (the top layer ignores its ancestors).
    expect(under({})).toEqual(["username", "password"]);
    expect(under({ zoom: "1", transform: "none", rotate: "none", scale: "none", translate: "none", offsetPath: "none", perspective: "none" })).toEqual(["username", "password"]);
    expect(under(undefined, {}, { transform: "matrix(2, 0, 0, 2, 0, 0)" })).toEqual(["username", "password"]);
    const free = new FakeField("free", "text", { name: "username" }, form);
    free.parentElement = new FakeNode({ transform: "matrix(-1, 0, 0, 1, 0, 0)", zoom: "2" });
    expect(summarise(findForms(root([free, new FakeField("pass2", "password", {}, form)]))[0]).fields).toEqual(["username", "password"]);
    const layer = new FakeNode({ position: "fixed", maskImage: fade }, {}, { left: 0, top: 0, width: 600, height: 200 }, "DIALOG");
    layer.topLayer = true;
    layer.parentElement = new FakeNode({ zoom: "2", transform: "matrix(-1, 0, 0, 1, 0, 0)" });
    const inTop = new FakeField("top", "text", { name: "username" }, form);
    inTop.parentElement = layer;
    const topDoc = { defaultView: VIEW as never, elementFromPoint: () => inTop };
    inTop.ownerDocument = topDoc;
    // Round 8: the top layer stops transforms, perspective and motion paths, but `zoom` multiplies through it (the dialog's own
    // computed zoom reads 1), so with a mask below, a zoom above the top-layer box is refused. (A form the modal blocks has
    // no other field: the modal hides what lies outside it, so the result is the list of kinds found anywhere.)
    const kinds = () => findForms(root([inTop])).flatMap((found) => summarise(found).fields);
    expect(kinds()).toEqual([]);
    layer.parentElement = new FakeNode({ transform: "matrix(-1, 0, 0, 1, 0, 0)" });
    expect(kinds()).toEqual(["username"]);
    // Zoom at any height above the top-layer box, up to body and html.
    for (const at of [0, 1, 2]) {
      const chain = ["HTML", "BODY", "DIV"].map((tag) => new FakeNode({}, {}, { left: 0, top: 0, width: 600, height: 200 }, tag));
      chain[1]!.parentElement = chain[0]!; chain[2]!.parentElement = chain[1]!;
      chain[at]!.style = { zoom: "2" };
      layer.parentElement = chain[2]!;
      expect(["zoom above the top layer at " + at, kinds()]).toEqual(["zoom above the top layer at " + at, []]);
    }
    // Guard: with no mask below the top-layer box, the zoom above it is no reason to refuse.
    layer.style = { position: "fixed" };
    layer.parentElement = new FakeNode({ zoom: "2" });
    expect(kinds()).toEqual(["username"]);
  });

  test("round 7 D: a mask is judged over the field's central band, and the whole-box sizes Chromium serialises are read", () => {
    // Our own scroll fade runs 22 px from its edge, so a field against that edge is mostly opaque yet its top rows are not.
    // Judged over its whole extent it was refused, and round 6 moved two guards off the edge to get around it. The band is the
    // field's extent inset by min(4 px, a quarter of it) on the gradient axis. The field here is 200 x 32 at 10,10.
    const ui = "rgb(0, 0, 0)", none = "rgba(0, 0, 0, 0)";
    const at = (offset: number, style: Partial<StyleView>, field: { width?: number; height?: number } = {}) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      trap.box = { left: 10, top: 10, width: field.width ?? 200, height: field.height ?? 32 };
      // The masked box starts `offset` px above the field, so the field's top edge is `offset` px into the mask.
      trap.parentElement = new FakeNode(style, {}, { left: 0, top: 10 - offset, width: 600, height: 200 });
      return summarise(findForms(root([trap, new FakeField("pass", "password", {}, form)]))[0]).fields;
    };
    const fadeIn = { maskImage: `linear-gradient(${none}, ${ui} 22px, ${ui} calc(100% - 22px), ${none})` };
    const both: FieldKind[] = ["username", "password"];
    // Guards: the field's top edge 0, 1 and 2 px into a 22 px fade (the field is mostly opaque; the first pixels are not).
    for (const offset of [0, 1, 2]) expect([offset, at(offset, fadeIn)]).toEqual([offset, both]);
    // The same against the left edge of a horizontal fade.
    for (const offset of [0, 2]) {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      trap.parentElement = new FakeNode({ maskImage: `linear-gradient(90deg, ${none}, ${ui} 14px)` }, {}, { left: 10 - offset, top: 0, width: 600, height: 200 });
      expect([offset, summarise(findForms(root([trap, new FakeField("pass", "password", {}, form)]))[0]).fields]).toEqual([offset, both]);
    }
    // Traps: a mask that hides the middle and shows only the field's edges hides the band, whatever the edge width.
    const field32 = { left: 10, top: 10, width: 200, height: 32 };
    const hideMiddle = (edge: number) => ({ maskImage: `linear-gradient(${ui} ${edge}px, ${none} ${edge}px, ${none} calc(100% - ${edge}px), ${ui} calc(100% - ${edge}px))` });
    for (const edge of [1, 3, 4, 5, 8, 12]) {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      trap.parentElement = new FakeNode(hideMiddle(edge), {}, field32);
      expect([edge, summarise(findForms(root([trap, new FakeField("pass", "password", {}, form)]))[0]).fields]).toEqual([edge, ["password"]]);
    }
    // A field under a mask needs a band of at least MIN_BOX: 8 px is the shortest (an inset of 2 px each side), 7 px is not.
    expect(at(0, { maskImage: `linear-gradient(${ui}, ${ui})` }, { height: 8 })).toEqual(both);
    expect(at(0, { maskImage: `linear-gradient(${ui}, ${ui})` }, { height: 7 })).toEqual(["password"]);
    // A fade so slow that the band starts below the floor is still refused.
    expect(at(0, { maskImage: `linear-gradient(${none}, ${ui} 400px)` })).toEqual(["password"]);
    // `mask-size: 100% 100%` is the box (as `auto` is for a gradient); `mask-position: 0px 0px` is the origin. A size or a
    // position that is anything else is not read.
    const opaque = "linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0))";
    expect(at(10, { maskImage: opaque, maskSize: "100% 100%" })).toEqual(both);
    expect(at(10, { maskImage: opaque, maskPosition: "0px 0px" })).toEqual(both);
    expect(at(10, { maskImage: opaque, maskSize: "100% 100%", maskPosition: "0px 0px", maskRepeat: "no-repeat" })).toEqual(both);
    for (const maskSize of ["100% auto", "auto 100%", "cover", "99% 100%", "100px 100px"]) expect([maskSize, at(10, { maskImage: opaque, maskSize })]).toEqual([maskSize, ["password"]]);
    for (const maskPosition of ["0px 50%", "1px 0px", "50% 50%", "0% 100%"]) expect([maskPosition, at(10, { maskImage: opaque, maskPosition })]).toEqual([maskPosition, ["password"]]);
  });

  test("a list of only `none` mask layers is no mask, and a list with an image layer is one", () => {
    // Measured in Chromium 158: a 0x0 box with `mask-image: none, none` clips nothing (hit, 10,000 red pixels), while
    // `none, linear-gradient(...)` clips it.
    const zero = { left: 10, top: 10, width: 0, height: 0 };
    const under = (maskImage: string) => {
      const form = {};
      const field = new FakeField("field", "email", {}, form);
      field.parentElement = new FakeNode({ maskImage }, {}, zero);
      const pass = new FakeField("pass", "password", {}, form);
      return summarise(findForms(root([field, pass]))[0]).fields;
    };
    for (const none of ["none", "none, none", "none, none, none"]) expect([none, under(none)]).toEqual([none, ["username", "password"]]);
    expect(under("none, linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0))")).toEqual(["password"]);
  });

  test("the plain text field nearest before the password is the user name", () => {
    const form = {};
    const other = new FakeField("other", "text", {}, form);
    const user = new FakeField("user", "text", {}, form);
    const pass = new FakeField("pass", "password", {}, form);
    expect(findForms(root([other, user, pass]))[0]?.username).toBe(user);
  });

  test("search and name fields are never taken for a user name", () => {
    const form = {};
    const search = new FakeField("search", "text", { placeholder: "Search" }, form);
    const first = new FakeField("first", "text", { name: "firstName" }, form);
    expect(findForms(root([search, first]))).toEqual([]);
  });

  test("a user-name-first step (no password yet) is found", () => {
    const user = new FakeField("user", "email", { name: "identifier" });
    expect(summarise(findForms(root([user]))[0])).toEqual({ fields: ["username"] });
  });

  test("a one-time code field is found by autocomplete or by its words", () => {
    const a = new FakeField("a", "text", { autocomplete: "one-time-code" });
    expect(summarise(findForms(root([a]))[0])).toEqual({ fields: ["otp"] });
    const b = new FakeField("b", "tel", { name: "totpCode", inputmode: "numeric" });
    expect(summarise(findForms(root([b]))[0])).toEqual({ fields: ["otp"] });
  });

  test("postcodes, promotion and country codes are not one-time codes", () => {
    for (const name of ["zipCode", "postcode", "promo_code", "countryCode", "coupon code"]) {
      const field = new FakeField(name, "text", { name });
      expect(summarise(findForms(root([field]))[0]).fields).not.toContain("otp");
    }
  });

  test("six one-digit boxes are one split one-time code", () => {
    const boxes = Array.from({ length: 6 }, (_, i) => new FakeField(`d${i}`, "tel", { maxlength: "1", inputmode: "numeric" }));
    const [found] = findForms(root(boxes));
    expect(found?.otp).toEqual(boxes);
  });

  test("an email-type field is never taken for a code, whatever its words", () => {
    const field = new FakeField("e", "email", { name: "verification code email" });
    expect(summarise(findForms(root([field]))[0])).toEqual({ fields: ["username"] });
  });

  test("an email field named or labelled as an address is still the login name", () => {
    for (const [type, attributes] of [
      ["email", { "aria-label": "Email address" }],
      ["text", { name: "emailAddress" }],
      ["text", { placeholder: "E-mail address" }],
    ] as const) {
      const field = new FakeField("e", type, attributes);
      expect(summarise(findForms(root([field, new FakeField("p", "password", {})]))[0]).fields).toEqual(["username", "password"]);
    }
  });

  test("street and network addresses, and a search for an email, are still not a login name", () => {
    for (const name of ["street address", "billingAddress", "ip_address", "search by email"]) {
      const field = new FakeField("a", "text", { name });
      expect(summarise(findForms(root([field, new FakeField("p", "password", {})]))[0]).fields).toEqual(["password"]);
    }
  });

  test("fields with no form are grouped by the root they are in; the focused one wins", () => {
    const searchUser = new FakeField("u1", "email", {});
    const loginUser = new FakeField("u2", "email", {});
    const loginPass = new FakeField("p2", "password", {});
    const shadow = root([loginUser, loginPass], loginUser);
    const page = root([searchUser, host(shadow)], { tagName: "DIV", shadowRoot: shadow });
    const forms = findForms(page);
    expect(forms[0]?.focused).toBe(true);
    expect(forms[0]?.username).toBe(loginUser);
  });

  test("a form inside an open shadow root is found", () => {
    const user = new FakeField("user", "email", {});
    const pass = new FakeField("pass", "password", {});
    const page = root([{ tagName: "MAIN" }, host(root([host(root([user, pass]))]))]);
    expect(findForms(page)[0]?.password).toBe(pass);
  });

  test("a closed shadow root is reached only through the opener the browser gives", () => {
    const pass = new FakeField("pass", "password", {});
    const closed = root([pass]);
    const element = { tagName: "LOGIN-BOX", attachShadow() {} };
    expect(findForms(root([element]), () => undefined)).toEqual([]);
    expect(findForms(root([element]), (node) => (node === element ? closed : undefined))[0]?.password).toBe(pass);
  });

  test("a password form ranks before a user-name-only one elsewhere on the page", () => {
    const newsletter = new FakeField("news", "email", {}, {});
    const loginForm = {};
    const user = new FakeField("user", "email", {}, loginForm);
    const pass = new FakeField("pass", "password", {}, loginForm);
    expect(findForms(root([newsletter, user, pass]))[0]?.password).toBe(pass);
  });
});

describe("filling", () => {
  test("fills the user name and password through the class setter, with input and change events, and reads nothing", () => {
    writes = [];
    const { user, pass, page } = classic();
    expect(fillPage(page, { username: "alex", password: "s3cret" })).toEqual({ filled: ["username", "password"], skipped: [] });
    expect(writes).toEqual(["user=alex", "pass=s3cret"]);
    expect(user.events).toEqual(["focus", "input", "change"]);
    expect(pass.events).toEqual(["focus", "input", "change"]);
  });

  test("a fill walks the page a bounded number of times, never through a live list, and asks the opener only about tags that can host a root", () => {
    // Cost guard, not a timer. Every walk lists each element under the root, and the opener is a call into the extension's API
    // for a closed root: about 3 us each in Chromium 158, so a 10,000-element page spent 35 ms per walk on the opener alone and a
    // 6-box code fill (which walks again after each write) 450 ms. HTML §4.13.2 lets only some tags host a root, so the rest
    // are not asked. The root's `querySelectorAll` is the only list taken: in Chromium 158 a live `getElementsByTagName("*")`
    // and an indexed NodeList both measured slower than the array copy (1.1 ms and 1.0 ms against 0.6 ms for 10,000 elements).
    writes = [];
    const form = {};
    const user = new FakeField("user", "email", {}, form), pass = new FakeField("pass", "password", {}, form);
    const digits = Array.from({ length: 6 }, (_, i) => new FakeField(`d${i}`, "text", { maxlength: "1", autocomplete: "one-time-code" }, form));
    const never = ["A", "LI", "TD", "SVG", "BUTTON"].map((tagName) => ({ tagName }));
    const hosts = ["DIV", "SPAN", "X-CARD", "div", "SECTION", "H3"].map((tagName) => ({ tagName }));
    const nodes = [...never, user, pass, ...digits, ...hosts];
    let lists = 0, live = 0;
    const page = { querySelectorAll: () => { lists++; return nodes; }, getElementsByTagName: () => { live++; return nodes; } } as unknown as SearchRoot;
    const asked: string[] = [];
    const openShadow = (node: unknown) => { asked.push((node as { tagName: string }).tagName); return undefined; };
    const outcome = fillPageAt(page, { username: "alex", password: "pw", otp: "482913" }, ORIGIN, { here: () => ORIGIN, openShadow });
    expect(outcome).toEqual({ filled: ["username", "password", "otp"], skipped: [] });
    // One walk, the scan: the write path asks the browser (focus gate) instead of walking the page again after each event.
    // It was 16 (one per page event, 15 for these 8 writes). A change that adds a walk per field moves this number and has to
    // be justified with a measurement.
    expect(lists).toBe(1);
    expect(live).toBe(0);
    expect(new Set(asked)).toEqual(new Set(hosts.map((node) => node.tagName)));
    // The one walk asks each host once.
    expect(asked.length).toBe(lists * hosts.length);
  });

  test("a field that left the page since the scan is not filled; the form is found again", () => {
    writes = [];
    const { user, pass } = classic();
    const nodes: unknown[] = [user, pass];
    const page = root(nodes);
    expect(summarise(findForms(page)[0]).fields).toEqual(["username", "password"]);
    // The single-page app re-renders: the old password field is detached and a new one takes its place.
    pass.isConnected = false;
    const fresh = new FakeField("fresh", "password", {}, user.form);
    nodes.splice(1, 1, fresh);
    expect(fillPage(page, { username: "alex", password: "pw" })).toEqual({ filled: ["username", "password"], skipped: [] });
    expect(writes).toEqual(["user=alex", "fresh=pw"]);
  });

  test("a field that turned into another kind is skipped, not filled", () => {
    writes = [];
    const { user, pass, page } = classic();
    // The form is found with its password field; then the user name's input handler turns that field into a search box.
    // Only the check right before the password write (`still`) stands between the password and the search box.
    user.onInput = () => {
      pass.type = "text";
      pass.attributes = { name: "comment", placeholder: "Search" };
    };
    expect(fillPage(page, { username: "alex", password: "pw" })).toEqual({ filled: ["username"], skipped: ["password"] });
    expect(writes).toEqual(["user=alex"]);
  });

  test("a document that is no longer on the released origin gets nothing", () => {
    writes = [];
    const { page } = classic();
    expect(fillPageAt(page, { username: "alex", password: "pw" }, ORIGIN, { here: () => "https://evil.com" }))
      .toEqual({ filled: [], skipped: ["username", "password"] });
    expect(fillPageAt(page, { password: "pw" }, ORIGIN, { here: () => undefined })).toEqual({ filled: [], skipped: ["password"] });
    expect(writes).toEqual([]);
  });

  test("a value the item does not have leaves its field alone", () => {
    writes = [];
    const { page } = classic();
    expect(fillPage(page, { password: "pw" })).toEqual({ filled: ["password"], skipped: [] });
    expect(writes).toEqual(["pass=pw"]);
  });

  test("a split code is written one character per box, and refused when the lengths differ", () => {
    writes = [];
    const boxes = Array.from({ length: 6 }, (_, i) => new FakeField(`d${i}`, "tel", { maxlength: "1", inputmode: "numeric" }));
    expect(fillPage(root(boxes), { otp: "123456" }).filled).toEqual(["otp"]);
    expect(writes).toEqual(["d0=1", "d1=2", "d2=3", "d3=4", "d4=5", "d5=6"]);
    writes = [];
    expect(fillPage(root(boxes), { otp: "12345678" })).toEqual({ filled: [], skipped: ["otp"] });
    expect(writes).toEqual([]);
  });

  test("a code field the password's input handler turned into something else is not written", () => {
    writes = [];
    const { form, pass, page } = classic();
    const code = new FakeField("code", "text", { autocomplete: "one-time-code" }, form);
    (page.querySelectorAll("*") as unknown[]).push(code);
    pass.onInput = () => { code.attributes = { name: "promo_code" }; };
    const outcome = fillPage(page, { username: "alex", password: "pw", otp: "123456" });
    expect(outcome).toEqual({ filled: ["username", "password"], skipped: ["otp"] });
    expect(writes).toEqual(["user=alex", "pass=pw"]);
  });

  test("a code box that the previous box's input handler removed is not written, nor any after it", () => {
    writes = [];
    const boxes = Array.from({ length: 6 }, (_, i) => new FakeField(`d${i}`, "tel", { maxlength: "1", inputmode: "numeric" }));
    boxes[0]!.onInput = () => { boxes[1]!.isConnected = false; };
    expect(fillPage(root(boxes), { otp: "123456" })).toEqual({ filled: [], skipped: ["otp"] });
    expect(writes).toEqual(["d0=1"]);
  });

  test("a root the page attaches during a write is seen by the next check: no cache outlives a page event", () => {
    /**
     * A light-DOM `host` that gets a closed root with an `opacity: 0` wrapper around its slot once `attach()` runs. Fields
     * inside it are walked through the opener only after that, as a real browser reports no assigned slot for them.
     */
    const lateRoot = (fields: FakeField[]) => {
      const hostNode = new FakeNode();
      let attached = false;
      const slot = Object.assign(new FakeNode(), { assignedElements: () => fields });
      slot.parentElement = new FakeNode({ opacity: "0" });
      const shadow = { querySelectorAll: () => [slot] } as unknown as SearchRoot;
      for (const field of fields) { field.assignedSlot = null; field.parentElement = hostNode; }
      return { attach: () => { attached = true; }, opener: (node: unknown) => (node === hostNode && attached ? shadow : undefined) };
    };
    // Username, then password: the user name's input handler fades the password's parent out.
    writes = [];
    const form = {};
    const user = new FakeField("user", "text", { name: "login" }, form);
    const pass = new FakeField("pass", "password", {}, form);
    // Both sit in the same host, so the user name's own check already asked about it (and got "no root yet").
    const late = lateRoot([user, pass]);
    user.onInput = late.attach;
    const outcome = fillPageAt(root([user, pass]), { username: "alex", password: "pw" }, ORIGIN, { here: () => ORIGIN, openShadow: late.opener });
    expect(outcome).toEqual({ filled: ["username"], skipped: ["password"] });
    expect(writes).toEqual(["user=alex"]);
    // Split code: the first box's handler hides the other five.
    writes = [];
    const boxes = Array.from({ length: 6 }, (_, i) => new FakeField(`d${i}`, "tel", { maxlength: "1", inputmode: "numeric" }));
    const hidden = lateRoot(boxes.slice(1));
    boxes[0]!.onInput = hidden.attach;
    boxes[0]!.parentElement = null;
    expect(fillPageAt(root(boxes), { otp: "123456" }, ORIGIN, { here: () => ORIGIN, openShadow: hidden.opener })).toEqual({ filled: [], skipped: ["otp"] });
    expect(writes).toEqual(["d0=1"]);
  });

  test("a focus listener that makes the field ineligible stops the write: the check runs after focus() and before the setter", () => {
    // `focus()` fires blur/focusout on the previous field and focus/focusin on this one, into page code, after every check
    // the caller made. Each case changes the password field from its own focus listener.
    const changes: [string, (field: FakeField) => void][] = [
      ["detached", (f) => { f.isConnected = false; }],
      ["hidden", (f) => { f.hidden = true; }],
      ["disabled", (f) => { f.disabled = true; }],
      ["read-only", (f) => { f.readOnly = true; }],
      ["retyped to text", (f) => { f.type = "text"; }],
      ["made inert", (f) => { f.attributes = { ...f.attributes, inert: "" }; }],
      ["faded out", (f) => { f.style = { opacity: "0" }; }],
      ["covered by a box the listener opened", (f) => { f.cover = new FakeNode(); }],
      ["moved to the far left", (f) => { f.box = { left: -9999, top: 10, width: 200, height: 32 }; f.style = { position: "fixed" }; }],
    ];
    for (const [name, change] of changes) {
      writes = [];
      const { pass, page } = classic();
      pass.onFocus = () => change(pass);
      expect([name, fillPage(page, { username: "alex", password: "pw" }), writes])
        .toEqual([name, { filled: ["username"], skipped: ["password"] }, ["user=alex"]]);
      expect(pass.events).toEqual(["focus"]);
    }
    // The first field written is guarded too: its own focus listener hides it.
    writes = [];
    const { user, page } = classic();
    user.onFocus = () => { user.hidden = true; };
    expect(fillPage(page, { username: "alex", password: "pw" })).toEqual({ filled: ["password"], skipped: ["username"] });
    expect(writes).toEqual(["pass=pw"]);
  });

  test("focus gate: a field that cannot take focus (inert, blocked by a modal) is skipped, and nothing is written into it", () => {
    // HTML §6.6.3 and §4.11.4: an inert or modal-blocked element is not focusable, so `focus()` does nothing and the
    // document's active element is not the field. The write path asks the browser (`deepActive`) instead of re-walking the page.
    writes = [];
    const { pass, page } = classic();
    pass.unfocusable = true;
    expect(fillPage(page, { username: "alex", password: "pw" })).toEqual({ filled: ["username"], skipped: ["password"] });
    expect(writes).toEqual(["user=alex"]);
    expect(pass.events).toEqual([]);
  });

  test("fields found but none visible: the scan offers nothing and a fill refuses every kind, writing and focusing nothing", () => {
    writes = [];
    const { user, pass, page } = classic();
    user.cover = new FakeNode();
    pass.hidden = true;
    expect(findForms(page)).toEqual([]);
    expect(fillPage(page, { username: "alex", password: "pw" })).toEqual({ filled: [], skipped: ["username", "password"] });
    expect(writes).toEqual([]);
    expect([user.events, pass.events]).toEqual([[], []]);
  });

  test("focus gate guard: a page whose focus listener does nothing is filled as before", () => {
    writes = [];
    const { user, pass, page } = classic();
    user.onFocus = () => {};
    pass.onFocus = () => {};
    expect(fillPage(page, { username: "alex", password: "pw" })).toEqual({ filled: ["username", "password"], skipped: [] });
    expect(writes).toEqual(["user=alex", "pass=pw"]);
  });

  test("focus gate, documented skip: a focus listener that moves focus elsewhere (or blurs) skips that field", () => {
    // This fails closed on purpose (owner choice (b)): a page that redirects focus is not one whose fields we can vouch for.
    writes = [];
    const { user, pass, page } = classic();
    const doc = pass.ownerDocument as { activeElement?: unknown };
    pass.onFocus = () => { doc.activeElement = user; };
    expect(fillPage(page, { username: "alex", password: "pw" })).toEqual({ filled: ["username"], skipped: ["password"] });
    writes = [];
    const second = classic();
    second.pass.onFocus = () => { (second.pass.ownerDocument as { activeElement?: unknown }).activeElement = undefined; };
    expect(fillPage(second.page, { username: "alex", password: "pw" })).toEqual({ filled: ["username"], skipped: ["password"] });
    expect(writes).toEqual(["user=alex"]);
  });

  test("focus gate follows the active element down through a shadow root, closed ones too", () => {
    writes = [];
    const field = new FakeField("deep", "password", {});
    const inner = { querySelectorAll: () => [field], activeElement: undefined as unknown };
    const hostNode = { tagName: "X-LOGIN" };
    const outer = { querySelectorAll: () => [hostNode], activeElement: undefined as unknown };
    field.ownerDocument = outer as never;
    // The hit test answers the host at the document and the field at the host's root.
    (outer as { elementFromPoint?: unknown }).elementFromPoint = () => hostNode;
    (inner as { elementFromPoint?: unknown }).elementFromPoint = () => field;
    (outer as { defaultView?: unknown }).defaultView = VIEW;
    // The browser reports the host as the document's active element; the field is the active element of its own root.
    const realFocus = field.focus.bind(field);
    field.focus = () => { realFocus(); outer.activeElement = hostNode; inner.activeElement = field; };
    const opener = (node: unknown) => (node === hostNode ? (inner as never) : undefined);
    expect(fillPageAt(outer as never, { password: "pw" }, ORIGIN, { here: () => ORIGIN, openShadow: opener })).toEqual({ filled: ["password"], skipped: [] });
    expect(writes).toEqual(["deep=pw"]);
  });

  test("a focus listener on a code box stops that box and the rest", () => {
    writes = [];
    const boxes = Array.from({ length: 6 }, (_, i) => new FakeField(`d${i}`, "tel", { maxlength: "1", inputmode: "numeric" }));
    boxes[1]!.onFocus = () => { boxes[1]!.style = { opacity: "0" }; };
    expect(fillPage(root(boxes), { otp: "123456" })).toEqual({ filled: [], skipped: ["otp"] });
    expect(writes).toEqual(["d0=1"]);
    // A single code field is guarded the same way.
    writes = [];
    const single = new FakeField("code", "text", { autocomplete: "one-time-code" });
    single.onFocus = () => { single.disabled = true; };
    expect(fillPage(root([single]), { otp: "123456" })).toEqual({ filled: [], skipped: ["otp"] });
    expect(writes).toEqual([]);
  });

  test("each field is checked once at the scan and once after its focus, right before the setter, and not in between", () => {
    // `findForms` fires no event, and the check after `focus()` follows every event that came before it (earlier writes'
    // handlers and this field's own focus handlers), so a pre-check would only repeat it. Each check is a hit test, which costs
    // a full layout and paint update after a write (about 9 ms on a 10,000-element page).
    const reads = new Map<string, number>();
    const view = { ...VIEW, getComputedStyle: (node: { tag?: string }) => { reads.set(node.tag!, (reads.get(node.tag!) ?? 0) + 1); return PLAIN; } };
    const docOf = (field: FakeField) => ({ defaultView: view as never, elementFromPoint: () => field });
    const boxes = Array.from({ length: 6 }, (_, i) => new FakeField(`d${i}`, "tel", { maxlength: "1", inputmode: "numeric" }));
    for (const box of boxes) box.ownerDocument = docOf(box);
    expect(fillPage(root(boxes), { otp: "123456" }).filled).toEqual(["otp"]);
    expect(boxes.map((box) => reads.get(box.tag))).toEqual([2, 2, 2, 2, 2, 2]);
    reads.clear();
    const { user, pass, page } = classic();
    for (const field of [user, pass]) field.ownerDocument = docOf(field);
    expect(fillPage(page, { username: "alex", password: "pw" }).filled).toEqual(["username", "password"]);
    expect([reads.get("user"), reads.get("pass")]).toEqual([2, 2]);
  });

  test("round 8 C: a mask under an SVG element is refused, because a viewBox scales its space with no CSS property", () => {
    const SVG = "http://www.w3.org/2000/svg";
    const px = "linear-gradient(90deg, rgba(0, 0, 0, 0) 110px, rgb(0, 0, 0) 110px)";
    const kinds = (svgAt: "above" | "between" | "none", names = ["svg", "foreignObject"], mask = px) => {
      const form = {};
      const trap = new FakeField("trap", "text", { name: "username" }, form);
      const masked = new FakeNode({ maskImage: mask }, {}, { left: 0, top: 0, width: 300, height: 200 });
      trap.parentElement = masked;
      let top: FakeNode | null = masked;
      for (const name of names) {
        if (svgAt === "none") break;
        const node = Object.assign(new FakeNode({}, {}, { left: 0, top: 0, width: 300, height: 200 }, name), { namespaceURI: SVG });
        if (svgAt === "between") { node.parentElement = masked; trap.parentElement = node; } else { top!.parentElement = node; top = node; }
      }
      return findForms(root([trap, new FakeField("pass", "password", {}, form)])).flatMap((found) => summarise(found).fields);
    };
    // svg and foreignObject above the mask (a viewBox scales what is inside the foreignObject, the mask included).
    expect(kinds("above")).toEqual(["password"]);
    expect(kinds("above", ["foreignObject"])).toEqual(["password"]);
    // Guards: no SVG ancestor, and an SVG box between the field and the mask (the field's rectangle already includes it).
    const opaque = "linear-gradient(rgb(0, 0, 0), rgb(0, 0, 0))";
    expect(kinds("none", undefined, opaque)).toEqual(["username", "password"]);
    expect(kinds("between", undefined, opaque)).toEqual(["username", "password"]);
    expect(kinds("above", undefined, opaque)).toEqual(["password"]);
  });

  test("round 8 D: tags are judged by local name in the HTML namespace, so a prefixed name is the element it names", () => {
    const XHTML = "http://www.w3.org/1999/xhtml", SVG = "http://www.w3.org/2000/svg";
    // `createElementNS(XHTML, "a:div")` has tagName "A:DIV" and localName "div", and can attach a shadow root.
    const prefixed = (tagName: string, localName: string, namespaceURI = XHTML) => ({ tagName, localName, namespaceURI });
    const hostScan = (hostNode: object) => {
      const form = {};
      const user = new FakeField("user", "text", { name: "login" }, form);
      const pass = new FakeField("pass", "password", {}, form);
      const asked: unknown[] = [];
      const shadow = root([user, pass]);
      const found = findForms(root([hostNode]), ((node: unknown) => { asked.push(node); return node === hostNode ? shadow : undefined; }) as never);
      return { fields: found.flatMap((f) => summarise(f).fields), asked: asked.length };
    };
    expect(hostScan(Object.assign(prefixed("A:DIV", "div"), { shadowRoot: {} })).fields).toEqual(["username", "password"]);
    // An element in another namespace cannot host a shadow root, so the opener is never asked about it.
    expect(hostScan(prefixed("DIV", "div", SVG)).asked).toBe(0);
    // A prefixed `input` is a real input and is found like any other.
    const form = {};
    const pass = new FakeField("pass", "password", {}, form);
    const user = Object.assign(new FakeField("user", "text", { name: "login" }, form), prefixed("A:INPUT", "input"));
    expect(findForms(root([user, pass])).flatMap((f) => summarise(f).fields)).toEqual(["username", "password"]);
    // A prefixed `dialog` is a real `HTMLDialogElement`: an open modal one blocks the page, and the browser's hit test says so by
    // answering with the dialog, not the field. The control shows the same document fills when the hit test answers with the field.
    const dialog = new FakeNode({ position: "fixed" }, {}, { left: 0, top: 0, width: 300, height: 200 }, "A:DIALOG");
    dialog.topLayer = true;
    // Each field gets a document whose hit test answers with `top(field)`.
    const pageWith = (top: (field: unknown) => unknown) => {
      const user2: FakeField = Object.assign(new FakeField("outside", "text", { name: "login" }, form), { ownerDocument: { defaultView: VIEW as never, elementFromPoint: () => top(user2) } });
      const pass2: FakeField = Object.assign(new FakeField("pass2", "password", {}, form), { ownerDocument: { defaultView: VIEW as never, elementFromPoint: () => top(pass2) } });
      return root([user2, pass2]);
    };
    expect(findForms(pageWith(() => dialog)).flatMap((f) => summarise(f).fields)).toEqual([]);
    expect(findForms(pageWith((field) => field)).flatMap((f) => summarise(f).fields)).toEqual(["username", "password"]);
  });

  test("round 8 E: the visibility walk asks the opener only about elements that could host a shadow root", () => {
    const form = {};
    const asked: string[] = [];
    const opener = ((node: { tagName?: string }) => { asked.push(node.tagName ?? "?"); return undefined; }) as never;
    const make = (tag: string) => {
      const field = new FakeField("user", "text", { name: "login" }, form);
      field.assignedSlot = null;
      field.parentElement = new FakeNode({}, {}, { left: 0, top: 0, width: 600, height: 200 }, tag);
      return field;
    };
    asked.length = 0;
    findForms(root([make("LI"), new FakeField("pass", "password", {}, form)]), opener);
    expect(asked.filter((tag) => tag === "LI")).toEqual([]);
    asked.length = 0;
    findForms(root([make("DIV"), new FakeField("pass", "password", {}, form)]), opener);
    expect(asked.filter((tag) => tag === "DIV").length).toBeGreaterThan(0);
  });

  test("a page with no form fills nothing", () => {
    expect(fillPage(root([]), { username: "a", password: "b" })).toEqual({ filled: [], skipped: ["username", "password"] });
  });

  test("writeValue refuses an element with no value setter instead of assigning a property", () => {
    const bare = Object.assign(Object.create(null), { dispatchEvent: () => true }) as FieldElement;
    expect(() => writeValue(bare, "x", () => true)).toThrow("cannot be filled");
  });
});

describe("how the finder walks a page", () => {
  test("every element query is copied with Array.from before it is looped over, never iterated as a NodeList", () => {
    // A guard on the shape of the code (#830, D491): in Chromium 158 `for..of` over a `querySelectorAll` result is 6 to 8 times
    // slower than `Array.from` of it (3.3 to 5.3 ms against 0.5 to 0.6 ms for 10,000 elements) and retained 133 to 166 KB more
    // heap on a page with shadow roots. A count of calls cannot tell the two apart (`Array.from` asks for the same iterator), and a
    // timer is flaky, so the source says it: each `querySelectorAll(` that is not in a comment sits inside `Array.from(`.
    const code = readFileSync(new URL("./forms.ts", import.meta.url), "utf8").split("\n").filter((line) => !/^\s*(?:\/\/|\*|\/\*)/u.test(line));
    const queries = code.filter((line) => line.includes(".querySelectorAll("));
    expect(queries.length).toBeGreaterThanOrEqual(2);
    for (const line of queries) expect([line, /Array\.from\([^)]*\.querySelectorAll\(/u.test(line)]).toEqual([line, true]);
  });
});
