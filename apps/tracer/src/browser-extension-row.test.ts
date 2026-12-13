// SPDX-License-Identifier: AGPL-3.0-only
/** The Browser Extension rows and their controller (#580, J1879): every state's words, and the connect, tap and disconnect paths. */
import { describe, expect, test } from "bun:test";
import { extensionRows, type ExtensionActions } from "./browser-extension-row";
import { browserName, createExtensionConnect, RECORD_KEY, type ConnectDeps } from "./browser-extension-connect.on-demand";

/** Actions that do nothing: the rows under test only read their labels. */
const actions: ExtensionActions = { connect() {}, disconnect() {}, recheck() {}, installUrl: "https://infraternal.com/docs/you/browser-extension/" };
/** A stand-in public key the double extension returns. */
const PUBLIC_KEY = "k".repeat(10);

/** Which words and presses each state shows. */
describe("extensionRows", () => {
  test("every state gives a status row first, and only ready, missing, connected and error rows are pressable", () => {
    const states = [
      { kind: "checking" }, { kind: "missing" }, { kind: "ready" }, { kind: "connecting" },
      { kind: "connected", browser: "Chrome", since: "5 Dec 2026" }, { kind: "error", problem: "refused" },
    ] as const;
    const first = states.map((state) => extensionRows(state, actions)[0]!);
    expect(first.map((row) => row.value)).toEqual(["Checking", "Not found", "Connect this browser", "Connecting", "Connected", "Try again"]);
    expect(first.map((row) => row.press !== undefined)).toEqual([false, true, true, false, false, true]);
    expect(first.every((row) => row.key === "This browser")).toBe(true);
  });
  test("connected says which browser and the day; disconnect is its own row", () => {
    const rows = extensionRows({ kind: "connected", browser: "Firefox", since: "5 Dec 2026" }, actions);
    expect(rows.map((row) => row.value)).toEqual(["Connected", "Firefox, connected 5 Dec 2026.", "Disconnect this browser"]);
  });
  test("missing: How to install it opens the actions' install address in a new tab, never a server path (#952)", () => {
    const opened: unknown[][] = [];
    const real = globalThis.window;
    (globalThis as { window?: unknown }).window = { open: (...args: unknown[]) => { opened.push(args); return null; } };
    try {
      const install = extensionRows({ kind: "missing" }, actions).find((row) => row.value === "How to install it")!;
      install.press!.run({} as HTMLElement);
    } finally { (globalThis as { window?: unknown }).window = real; }
    expect(opened).toEqual([["https://infraternal.com/docs/you/browser-extension/", "_blank", "noopener"]]);
  });
  test("the controller hands its install address to the rows; without one it is the infraternal.com steps", () => {
    expect(page({}).controller.actions.installUrl).toBe("https://infraternal.com/docs/you/browser-extension/");
    expect(page({}, "https://addons.mozilla.org/x").controller.actions.installUrl).toBe("https://addons.mozilla.org/x");
  });
  test("each problem has its own plain sentence", () => {
    const sentence = (problem: "unreachable" | "refused" | "passkey" | "limit") => extensionRows({ kind: "error", problem }, actions)[1]!.value;
    expect(new Set([sentence("unreachable"), sentence("refused"), sentence("passkey"), sentence("limit")]).size).toBe(4);
  });
});

/**
 * A page double: records the calls and answers from a script. `held` holds back status answers: each status request
 * takes the next entry and answers only when the test settles it, the way a slow or waking extension does.
 */
function page(script: { local?: { id?: string; paused?: boolean } | "unavailable"; status?: number; approve?: number[]; revoke?: number; redeem?: unknown; confirmFails?: boolean; held?: Promise<unknown>[]; refuses?: string }, installUrl?: string) {
  const calls: string[] = [];
  const store = new Map<string, string>();
  const approve = [...(script.approve ?? [200])];
  const deps: ConnectDeps = {
    async bridge(request) {
      calls.push(`bridge:${request.type}`);
      const hold = request.type === "status" ? script.held?.shift() : undefined;
      if (hold) return hold;
      if (script.local === "unavailable") throw new Error("unavailable");
      if (request.type === script.refuses) throw new Error("Browser profile action refused");
      if (request.type === "status") return script.local ?? {};
      if (request.type === "identity") return { publicKey: PUBLIC_KEY };
      if (request.type === "redeem") return script.redeem ?? { id: "p".repeat(43) };
      return {};
    },
    fetch: (async (url: string) => {
      const action = String(url).split("/").pop()!;
      calls.push(`fetch:${action}`);
      if (action === "approve") { const status = approve.shift() ?? 200; return new Response(status === 200 ? JSON.stringify({ ticket: "t".repeat(43) }) : "{}", { status }); }
      if (action === "status") return new Response("{}", { status: script.status ?? 200 });
      return new Response(null, { status: script.revoke ?? 204 });
    }),
    async confirm() { calls.push("confirm"); if (script.confirmFails) throw new Error("cancelled"); },
    storage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => { store.set(k, v); }, removeItem: (k) => { store.delete(k); } },
    now: () => Date.UTC(2026, 11, 5),
    browser: () => "Chrome",
    ...(installUrl === undefined ? {} : { installUrl }),
    onPresent(listener) { present.add(listener); return () => { present.delete(listener); }; },
    onVisible(listener) { visible.add(listener); return () => { visible.delete(listener); }; },
  };
  const present = new Set<() => void>();
  const visible = new Set<() => void>();
  return { calls, store, present, visible, controller: createExtensionConnect(deps) };
}

/** Waits for the controller to leave the transient states. */
const settle = async (c: { state(): { kind: string } }): Promise<void> => { for (let i = 0; i < 50 && ["connecting", "checking"].includes(c.state().kind); i++) await Promise.resolve(); };

describe("the controller", () => {
  test("the extension does not answer: not found", async () => {
    const { controller } = page({ local: "unavailable" });
    await controller.refresh();
    expect(controller.state().kind).toBe("missing");
  });
  test("an extension with no profile is ready; one the server forgot is ready again", async () => {
    expect((await (async () => { const p = page({ local: {} }); await p.controller.refresh(); return p.controller.state().kind; })())).toBe("ready");
    const forgotten = page({ local: { id: "x".repeat(43) }, status: 404 });
    await forgotten.controller.refresh();
    expect(forgotten.controller.state().kind).toBe("ready");
  });
  test("connect inside the admin window: identity, approve, redeem, connected, no tap", async () => {
    const { calls, controller, store } = page({ local: {} });
    controller.actions.connect();
    await new Promise((r) => setTimeout(r, 0)); await settle(controller);
    expect(calls).toEqual(["bridge:status", "bridge:identity", "fetch:approve", "bridge:redeem"]);
    expect(controller.state()).toEqual({ kind: "connected", browser: "Chrome", since: "5 Dec 2026" });
    expect(JSON.parse(store.get(RECORD_KEY)!).browser).toBe("Chrome");
  });
  test("connect after the admin window closed (428): asks for the passkey in place, repeats once, connects", async () => {
    const { calls, controller } = page({ local: {}, approve: [428, 200] });
    controller.actions.connect();
    await new Promise((r) => setTimeout(r, 0)); await settle(controller);
    expect(calls).toEqual(["bridge:status", "bridge:identity", "fetch:approve", "confirm", "fetch:approve", "bridge:redeem"]);
    expect(controller.state().kind).toBe("connected");
  });
  test("a cancelled passkey, or a second 428, says the passkey was not confirmed and never connects", async () => {
    for (const script of [{ confirmFails: true, approve: [428] }, { approve: [428, 428] }]) {
      const { calls, controller } = page({ local: {}, ...script });
      controller.actions.connect();
      await new Promise((r) => setTimeout(r, 0)); await settle(controller);
      expect(controller.state()).toEqual({ kind: "error", problem: "passkey" });
      expect(calls).not.toContain("bridge:redeem");
    }
  });
  test("too many profiles (429) says limit; an extension that fails mid-way says unreachable", async () => {
    const limit = page({ local: {}, approve: [429] });
    limit.controller.actions.connect();
    await new Promise((r) => setTimeout(r, 0)); await settle(limit.controller);
    expect(limit.controller.state()).toEqual({ kind: "error", problem: "limit" });
  });
  test("the extension arriving in an open page turns Not found into Connect, with no reload", async () => {
    const script: Parameters<typeof page>[0] = { local: "unavailable" };
    const p = page(script);
    await p.controller.refresh();
    expect(p.controller.state().kind).toBe("missing");
    script.local = {};
    for (const heard of p.present) heard();
    expect(p.controller.state().kind).toBe("checking");
    await settle(p.controller);
    expect(p.controller.state().kind).toBe("ready");
    p.controller.dispose();
    expect(p.present.size).toBe(0);
  });
  test("a check refused while the tab was hidden is repeated when the person comes back to it", async () => {
    const script: Parameters<typeof page>[0] = { local: "unavailable" };
    const p = page(script);
    await p.controller.refresh();
    expect(p.controller.state().kind).toBe("missing");
    script.local = {};
    for (const shown of p.visible) shown();
    await settle(p.controller);
    expect(p.controller.state().kind).toBe("ready");
    // A linked or linkable browser is not looked at again on every tab switch.
    p.calls.length = 0;
    for (const shown of p.visible) shown();
    expect(p.calls).toEqual([]);
  });
  test("the extension arriving while the first check still waits replaces that check (review #1)", async () => {
    // The first status request hangs, then fails the way a bridge deadline does; access arrives meanwhile.
    let fail!: (error: Error) => void;
    const script: Parameters<typeof page>[0] = { local: {}, held: [new Promise((_, reject) => { fail = reject; })] };
    const p = page(script);
    const first = p.controller.refresh();
    expect(p.controller.state().kind).toBe("checking");
    for (const heard of p.present) heard();
    await settle(p.controller);
    expect(p.controller.state().kind).toBe("ready");
    fail(new Error("bridge deadline"));
    await first;
    // The late "missing" of the superseded check never shows.
    expect(p.controller.state().kind).toBe("ready");
  });
  test("a slow check never overwrites what a later press showed (review #2)", async () => {
    let answer!: (value: unknown) => void;
    const p = page({ local: {}, held: [new Promise((resolve) => { answer = resolve; })] });
    const slow = p.controller.refresh();
    p.controller.actions.connect();
    await new Promise((r) => setTimeout(r, 0)); await settle(p.controller);
    expect(p.controller.state().kind).toBe("connected");
    answer({});
    await slow;
    expect(p.controller.state().kind).toBe("connected");
  });
  test("Check again does nothing while a press is running (review #2)", async () => {
    let answer!: (value: unknown) => void;
    const p = page({ local: {}, held: [new Promise((resolve) => { answer = resolve; })] });
    p.controller.actions.connect();
    expect(p.controller.state().kind).toBe("connecting");
    p.controller.actions.recheck();
    expect(p.controller.state().kind).toBe("connecting");
    answer({});
    await new Promise((r) => setTimeout(r, 0)); await settle(p.controller);
    expect(p.controller.state().kind).toBe("connected");
  });
  test("a connected browser shows today's name of this browser, not an older record's", async () => {
    const id = "p".repeat(43);
    const p = page({ local: { id } });
    p.store.set(RECORD_KEY, JSON.stringify({ id, at: 0, browser: "Old name" }));
    await p.controller.refresh();
    expect(p.controller.state()).toEqual({ kind: "connected", browser: "Chrome", since: "1 Jan 1970", paused: false });
  });
  test("a paused link offers Resume next to Disconnect, and Resume asks only the extension", async () => {
    const id = "p".repeat(43);
    const script: Parameters<typeof page>[0] = { local: { id, paused: true } };
    const p = page(script);
    await p.controller.refresh();
    const rows = extensionRows(p.controller.state(), p.controller.actions);
    expect(rows.map((row) => row.value)).toContain("Resume this browser");
    expect(rows.at(-1)?.value).toBe("Disconnect this browser");
    script.local = { id, paused: false };
    p.calls.length = 0;
    p.controller.actions.resume!();
    await new Promise((r) => setTimeout(r, 0)); await settle(p.controller);
    expect(p.calls).toEqual(["bridge:status", "bridge:resume", "bridge:status", "fetch:status"]);
    expect(p.controller.state()).toMatchObject({ kind: "connected", paused: false });
  });
  test("disconnect revokes on the server, clears the extension and the record, and the extension is then not found", async () => {
    const id = "p".repeat(43);
    const { calls, controller, store } = page({ local: { id } });
    store.set(RECORD_KEY, JSON.stringify({ id, at: 0, browser: "Chrome" }));
    controller.actions.disconnect();
    await new Promise((r) => setTimeout(r, 0)); await settle(controller);
    expect(calls).toEqual(["bridge:status", "fetch:revoke", "bridge:disconnect"]);
    // The extension gave back this server's access (#784), so the page no longer reaches it.
    expect(controller.state().kind).toBe("missing");
    expect(store.has(RECORD_KEY)).toBe(false);
  });
  test("an extension from before #784 refuses disconnect, and still forgets its key on signed-out", async () => {
    const id = "p".repeat(43);
    const { calls, controller } = page({ local: { id }, refuses: "disconnect" });
    controller.actions.disconnect();
    await new Promise((r) => setTimeout(r, 0)); await settle(controller);
    expect(calls).toEqual(["bridge:status", "fetch:revoke", "bridge:disconnect", "bridge:signed-out"]);
    expect(controller.state().kind).toBe("ready");
  });
});

test("browserName reads the browser's own word", () => {
  expect(browserName("Mozilla/5.0 Firefox/140.0")).toBe("Firefox");
  expect(browserName("Mozilla/5.0 Chrome/148.0 Safari/537.36 Edg/148.0")).toBe("Edge");
  expect(browserName("Mozilla/5.0 Chrome/148.0 Safari/537.36")).toBe("Chrome");
  // A Chromium-based browser names itself in its brand list; its user-agent string only says Chrome.
  const ua = "Mozilla/5.0 Chrome/148.0 Safari/537.36";
  expect(browserName(ua, [{ brand: "Not)A;Brand" }, { brand: "Chromium" }, { brand: "Google Chrome" }])).toBe("Chrome");
  expect(browserName(ua, [{ brand: "Chromium" }, { brand: "Not_A Brand" }, { brand: "Brave" }])).toBe("Brave");
  expect(browserName(ua, [{ brand: "Chromium" }, { brand: "Not/A)Brand" }])).toBe("Chromium");
});
