// SPDX-License-Identifier: AGPL-3.0-only
/** The page script stays registered for exactly the chosen server, even when two contexts race (#580 review #3). */
import { expect, test } from "bun:test";
import { serialized, syncBridgeScript, type ScriptRegistry } from "./registration";

/** The bridge's script id. */
const ID = "infraternal-browser-peer";
/** Server A's host grant. */
const A = ["https://a.example.test:443/*"];
/** Server B's host grant. */
const B = ["https://b.example.test:443/*"];

/** A browser scripting API double: one registry, a call log, and an optional number of refused registrations. */
function registry(start?: string[], refusals = 0) {
  let current = start ? { id: ID, matches: [...start] } : undefined;
  let refuse = refusals;
  const calls: string[] = [];
  const api: ScriptRegistry = {
    async getRegisteredContentScripts() { return current ? [current] : []; },
    async unregisterContentScripts() { calls.push("unregister"); current = undefined; },
    async registerContentScripts([script]) {
      calls.push(`register ${script!.matches.join(",")}`);
      if (refuse > 0) { refuse--; throw new Error("Duplicate script ID"); }
      if (current) throw new Error("Duplicate script ID");
      current = { id: script!.id, matches: script!.matches };
    },
  };
  return { api, calls, now: () => current };
}
/** A retry pause that does not wait, so the tests stay instant. */
const noWait = async (): Promise<void> => {};

test("no registration yet: registers the chosen server's patterns", async () => {
  const r = registry();
  await syncBridgeScript(r.api, ID, A, noWait);
  expect(r.now()?.matches).toEqual(A);
});

test("already registered for this server: nothing changes", async () => {
  const r = registry(A);
  await syncBridgeScript(r.api, ID, A, noWait);
  expect(r.calls).toEqual([]);
});

test("registered for the previous server: replaced by the new server's patterns (switch A to B)", async () => {
  // The old check ("is our id registered?") returned here and left A's patterns, so B never got the bridge.
  const r = registry(A);
  await syncBridgeScript(r.api, ID, B, noWait);
  expect(r.now()?.matches).toEqual(B);
  expect(r.calls).toEqual(["unregister", `register ${B[0]}`]);
});

test("a registration refused while another context writes the same id is retried, then succeeds", async () => {
  const r = registry(undefined, 2);
  await syncBridgeScript(r.api, ID, B, noWait);
  expect(r.now()?.matches).toEqual(B);
});

test("a registration that keeps failing is reported, not hidden", async () => {
  const r = registry(undefined, 1000);
  await expect(syncBridgeScript(r.api, ID, B, noWait)).rejects.toThrow("Duplicate script ID");
});

test("serialized runs one job at a time, so the last call's result is the one that stays", async () => {
  const order: string[] = [];
  let release!: () => void;
  const first = new Promise<void>((resolve) => { release = resolve; });
  let n = 0;
  const run = serialized(async () => {
    const mine = ++n;
    order.push(`start ${mine}`);
    if (mine === 1) await first;
    order.push(`end ${mine}`);
  });
  const a = run();
  const b = run();
  await Promise.resolve();
  expect(order).toEqual(["start 1"]);
  release();
  await Promise.all([a, b]);
  expect(order).toEqual(["start 1", "end 1", "start 2", "end 2"]);
});

test("serialized keeps going after a failed job", async () => {
  let n = 0;
  const run = serialized(async () => { if (++n === 1) throw new Error("first fails"); return n; });
  await expect(run()).rejects.toThrow("first fails");
  expect(await run()).toBe(2);
});
