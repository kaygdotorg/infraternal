// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The terminal window's one notice (`.cl-noaccess`) when the "Can't reach" watchdog and the ended state meet (#909).
 *
 * The watchdog's clear means "the device is reachable again, or this window stopped waiting": it takes down its own
 * words only. An ended notice the inventory painted while "Can't reach" was up must survive that clear, or the window
 * is left blank with no New shell. The page here is a few fake elements, enough for `mountTerminal`'s notice.
 */
import { afterAll, afterEach, beforeEach, expect, test } from "bun:test";
import type { TerminalServices } from "./console-terminal";
import type { SessionRecord } from "../../canvas/sessions/inventory";

// The module graph reads matchMedia when it loads (canvas/dom.ts), which bun has no page for: give it a fine pointer first,
// and take it away again after this file so later files in the same process see the runtime as it was.
/** True when this file added `matchMedia` and must remove it. */
const addedMatchMedia = typeof (globalThis as { matchMedia?: unknown }).matchMedia === "undefined";
if (addedMatchMedia) (globalThis as { matchMedia?: unknown }).matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
afterAll(() => { if (addedMatchMedia) delete (globalThis as { matchMedia?: unknown }).matchMedia; });
const { mountTerminal } = await import("./console-terminal");

/** One fake element: the few DOM members the notice uses. */
class FakeElement {
  /** The class the notice sets. */
  className = "";
  /** The words shown. */
  textContent = "";
  /** Whether the button is hidden. */
  hidden = false;
  /** The button type. */
  type = "";
  /** The element this one sits in, if any. */
  parent: FakeElement | undefined;
  /** The elements in this one, in order. */
  readonly children: FakeElement[] = [];
  /** Attributes are not read here. */
  setAttribute(): void {}
  /** Events are not sent here. */
  addEventListener(): void {}
  /** Events are not sent here. */
  removeEventListener(): void {}
  /** True while the element sits in another. */
  get isConnected(): boolean { return this.parent !== undefined; }
  /** Moves the nodes into this element, at its end. */
  append(...nodes: FakeElement[]): void { for (const node of nodes) { node.remove(); node.parent = this; this.children.push(node); } }
  /** Takes the element out of the one it sits in. */
  remove(): void {
    if (!this.parent) return;
    this.parent.children.splice(this.parent.children.indexOf(this), 1);
    this.parent = undefined;
  }
}

/** The real `document`, if the runtime has one, put back after each test. */
const prior = Object.getOwnPropertyDescriptor(globalThis, "document");
beforeEach(() => { Object.defineProperty(globalThis, "document", { configurable: true, value: { createElement: () => new FakeElement() } }); });
afterEach(() => { if (prior) Object.defineProperty(globalThis, "document", prior); else delete (globalThis as { document?: unknown }).document; });

/** Mounts one window on a fake binding and inventory, and returns the hooks the binding was given. */
function mount() {
  const body = new FakeElement();
  const record: SessionRecord = { id: "s1", name: "shell", pinned: false, state: "open", lastOutput: "", age: "", viewers: 0, size: "", frecency: 0, screen: [] };
  const listeners = new Set<() => void>();
  let env: Parameters<TerminalServices["sessions"]["bind"]>[1] | undefined;
  const services = {
    sessions: {
      open: () => ({ host: "studio", sessionId: "s1" }),
      bind: (_model: unknown, given: typeof env) => { env = given; return { connected: false, mount() {}, dispose() {}, openNew() {}, retry() {} }; },
    },
    inventory: {
      get: () => record,
      onChange: (listener: () => void) => { listeners.add(listener); return () => listeners.delete(listener); },
      attach() {},
      detach() {},
    },
  } as unknown as TerminalServices;
  mountTerminal(services, { body: body as unknown as HTMLElement, hostId: "studio", sessionId: "s1", setTitle() {}, openSessions() {}, close() {} });
  const hint = (): string | undefined => body.children[0]?.children[0]?.textContent;
  const button = (): FakeElement | undefined => body.children[0]?.children[1];
  return { env: env!, record, hint, button, emit: () => listeners.forEach((listener) => listener()) };
}

test("the watchdog's clear leaves an ended notice painted while Can't reach was up", () => {
  const w = mount();
  w.env.unreachable?.("Can't reach studio privately. Still trying.");
  expect(w.hint()).toBe("Can't reach studio privately. Still trying.");
  // The census ends the session first; the binding then hears the final Close and stops its watchdog.
  w.record.gone = true;
  w.emit();
  expect(w.hint()).toBe("This session has ended.");
  w.env.unreachable?.(undefined);
  expect(w.hint()).toBe("This session has ended.");
  expect(w.button()?.textContent).toBe("New shell");
  expect(w.button()?.hidden).toBe(false);
});

test("the watchdog's clear still takes its own words down once the window connects", () => {
  const w = mount();
  w.env.unreachable?.("Can't reach studio privately. Still trying.");
  w.env.unreachable?.(undefined);
  expect(w.hint()).toBeUndefined();
});

test("when the watchdog changes its words, its clear still takes the newer words down", () => {
  const w = mount();
  w.env.unreachable?.("Can't reach studio privately. Still trying.");
  w.env.unreachable?.("studio can't open private terminals yet.");
  expect(w.hint()).toBe("studio can't open private terminals yet.");
  w.env.unreachable?.(undefined);
  expect(w.hint()).toBeUndefined();
});

test("a refusal that replaces Can't reach survives the watchdog's clear", () => {
  const w = mount();
  w.env.unreachable?.("Can't reach studio privately. Still trying.");
  w.env.refused?.("studio can't open a shell right now.", "retry");
  w.env.unreachable?.(undefined);
  expect(w.hint()).toBe("studio can't open a shell right now.");
  expect(w.button()?.textContent).toBe("Try again");
});
