// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal window on the built-in row's route (`embedded/<session>`) opens on the server-recorded
 * `serverAgent` host's ID, whichever comes first, the route or the device list (#901 Q10). It goes
 * through the Console's real registration and mount, with the real sessions service; only the
 * terminal binding and the page are stand-ins.
 */
import { afterAll, afterEach, beforeEach, expect, test } from "bun:test";
import type { LiveSessionsOptions } from "../../canvas/sessions/live";
import type { WindowModel } from "../../canvas/model/types";
import type { ConsoleServices } from "./console.on-demand";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";

/** True when this file added `matchMedia` and must remove it. */
const addedMatchMedia = typeof (globalThis as { matchMedia?: unknown }).matchMedia === "undefined";
if (addedMatchMedia) (globalThis as { matchMedia?: unknown }).matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
afterAll(() => { if (addedMatchMedia) delete (globalThis as { matchMedia?: unknown }).matchMedia; });
const { createLiveSessions } = await import("../../canvas/sessions/live");
const { registerConsole } = await import("./console.on-demand");

/** The server's name. */
const SERVER = "atlas";
/** The host the server recorded as the infraternal agent on your server. */
const LINKED = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";
/** The session the saved window shows. */
const SESSION = "5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11";

/** One fake element: the few DOM members the terminal window uses. */
class FakeElement {
  /** The class set on it. */
  className = "";
  /** The words shown. */
  textContent = "";
  /** Whether it is hidden. */
  hidden = false;
  /** A button's type. */
  type = "";
  /** The elements in it. */
  children: FakeElement[] = [];
  /** Attributes are not read here. */
  setAttribute(): void {}
  /** Events are not sent here. */
  addEventListener(): void {}
  /** Events are not sent here. */
  removeEventListener(): void {}
  /** Adds nodes at the end. */
  append(...nodes: FakeElement[]): void { this.children.push(...nodes); }
  /** Replaces every child. */
  replaceChildren(...nodes: FakeElement[]): void { this.children = nodes; this.textContent = ""; }
  /** Not in a page. */
  remove(): void {}
  /** Not in a page. */
  closest(): null { return null; }
}

/** The real `document`, if the runtime has one, put back after each test. */
const prior = Object.getOwnPropertyDescriptor(globalThis, "document");
beforeEach(() => { Object.defineProperty(globalThis, "document", { configurable: true, value: { createElement: () => new FakeElement() } }); });
afterEach(() => { if (prior) Object.defineProperty(globalThis, "document", prior); else delete (globalThis as { document?: unknown }).document; });

/** The Console's terminal window, mounted on `embedded/<SESSION>`. */
function world() {
  const sessions = createLiveSessions({
    core: {}, connection: {}, host: { name: SERVER, user: "kayg" },
  } as unknown as LiveSessionsOptions);
  const bound: WindowModel[] = [];
  sessions.bind = ((model: WindowModel) => { bound.push(model); return { connected: false, mount() {}, dispose() {}, setActive() {}, setVisible() {}, focus() {} }; }) as unknown as typeof sessions.bind;
  const services = {
    sessions,
    inventory: { get: () => undefined, list: () => [], onChange: () => () => {}, attach() {}, detach() {} },
    ownDevice: { get: () => sessions.ownDevice(), ready: () => sessions.hostsLoaded() },
  } as unknown as ConsoleServices;
  const mounts = new Map<string, (context: ViewContext) => MountedView>();
  registerConsole({ register: (definition: { kind: string; mount?: (context: ViewContext) => MountedView }) => { if (definition.mount) mounts.set(definition.kind, definition.mount); } } as unknown as WindowRegistry, services);
  const targets: WindowTarget[] = [];
  const body = new FakeElement();
  const context = {
    id: "w-1", target: { section: "console", kind: "terminal", ref: `embedded/${SESSION}` }, body, signal: new AbortController().signal,
    setIcon() {}, setTitle() {}, setStatus() {}, open() {}, close() {}, replaceTarget: (target: WindowTarget) => { targets.push(target); },
  } as unknown as ViewContext;
  const mount = () => mounts.get("terminal")!(context);
  return { sessions, bound, targets, body, mounts, mount };
}

test("no own-device chooser route is registered in Console", () => {
  const w = world();
  expect(w.mounts.has("own-device")).toBe(false);
});

test("device list first, then the built-in route: the window opens once on the serverAgent host's ID", () => {
  const w = world();
  w.sessions.replaceHosts([{ id: LINKED, name: SERVER, serverAgent: true }]);
  w.mount();
  expect(w.bound.map((model) => model.hostId)).toEqual([LINKED]);
  // Its target is left alone: the shell would remount a window whose target changes, binding the terminal twice.
  expect(w.targets).toEqual([]);
});

test("route first, then the device list: the window waits for the host list and never binds to the built-in row", () => {
  const w = world();
  w.mount();
  expect(w.bound).toEqual([]);
  expect(w.body.textContent).toBe("Waiting for devices…");
  w.sessions.replaceHosts([{ id: LINKED, name: SERVER, serverAgent: true }]);
  expect(w.bound.map((model) => model.hostId)).toEqual([LINKED]);
  expect(w.targets).toEqual([]);
});

test("when the host list arrives with no serverAgent, the built-in route opens on the built-in row as before", () => {
  const w = world();
  w.mount();
  expect(w.bound).toEqual([]);
  w.sessions.replaceHosts([]);
  expect(w.bound).toHaveLength(1);
  expect(w.bound[0]!.hostId).toBeUndefined();
  expect(w.targets).toEqual([]);
});
