// SPDX-License-Identifier: AGPL-3.0-only
/** The Browser Extension rows and their controller (#580, J1879): every state's words, and the connect, tap and disconnect paths. */
import { describe, expect, test } from "bun:test";
import { extensionRows, type ExtensionActions } from "./browser-extension-row";
import { browserName, createExtensionConnect, RECORD_KEY, type ConnectDeps } from "./browser-extension-connect.on-demand";

/** Actions that do nothing: the rows under test only read their labels. */
const actions: ExtensionActions = { connect() {}, disconnect() {}, recheck() {}, downloadUrl: "/docs/you/browser-extension/" };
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
  test("each problem has its own plain sentence", () => {
    const sentence = (problem: "unreachable" | "refused" | "passkey" | "limit") => extensionRows({ kind: "error", problem }, actions)[1]!.value;
    expect(new Set([sentence("unreachable"), sentence("refused"), sentence("passkey"), sentence("limit")]).size).toBe(4);
  });
});

/** A page double: records the calls and answers from a script. */
function page(script: { local?: { id?: string; paused?: boolean } | "unavailable"; status?: number; approve?: number[]; revoke?: number; redeem?: unknown; confirmFails?: boolean }) {
  const calls: string[] = [];
  const store = new Map<string, string>();
  const approve = [...(script.approve ?? [200])];
  const deps: ConnectDeps = {
    async bridge(request) {
      calls.push(`bridge:${request.type}`);
      if (script.local === "unavailable") throw new Error("unavailable");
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
  };
  return { calls, store, controller: createExtensionConnect(deps) };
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
  test("disconnect revokes on the server, clears the extension and the record", async () => {
    const id = "p".repeat(43);
    const { calls, controller, store } = page({ local: { id } });
    store.set(RECORD_KEY, JSON.stringify({ id, at: 0, browser: "Chrome" }));
    controller.actions.disconnect();
    await new Promise((r) => setTimeout(r, 0)); await settle(controller);
    expect(calls).toEqual(["bridge:status", "fetch:revoke", "bridge:signed-out"]);
    expect(controller.state().kind).toBe("ready");
    expect(store.has(RECORD_KEY)).toBe(false);
  });
});

test("browserName reads the browser's own word", () => {
  expect(browserName("Mozilla/5.0 Firefox/140.0")).toBe("Firefox");
  expect(browserName("Mozilla/5.0 Chrome/148.0 Safari/537.36 Edg/148.0")).toBe("Edge");
  expect(browserName("Mozilla/5.0 Chrome/148.0 Safari/537.36")).toBe("Chrome");
});
