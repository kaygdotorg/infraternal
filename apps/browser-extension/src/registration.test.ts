// SPDX-License-Identifier: AGPL-3.0-only
/** The page script stays registered for exactly the chosen server, even when two contexts race (#580 review #3). */
import { expect, test } from "bun:test";
import { exclusive, forgetChoice, syncBridgeScript, type Chosen, type ForgetApi, type ScriptRegistry } from "./registration";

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

test("exclusive runs one job at a time, so the last call's result is the one that stays", async () => {
  const order: string[] = [];
  let release!: () => void;
  const first = new Promise<void>((resolve) => { release = resolve; });
  let n = 0;
  const turn = exclusive("test", undefined);
  const run = () => turn(async () => {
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

test("exclusive keeps going after a failed job", async () => {
  let n = 0;
  const turn = exclusive("test", undefined);
  const run = () => turn(async () => { if (++n === 1) throw new Error("first fails"); return n; });
  await expect(run()).rejects.toThrow("first fails");
  expect(await run()).toBe(2);
});

test("exclusive also takes the shared lock, so another context's job cannot run inside this one's turn", async () => {
  const held: string[] = [];
  const locks = { request: <T>(name: string, job: () => Promise<T>) => { held.push(name); return job(); } };
  expect(await exclusive("infraternal-deployment", locks)(async () => 7)).toBe(7);
  expect(held).toEqual(["infraternal-deployment"]);
});

/** A browser stand-in for forgetting: storage, one script id and a set of host grants, each step awaitable. */
function browser(choice: string | undefined, script: string[] | undefined, grants: string[]) {
  const state = { choice, script, grants: new Set(grants) };
  /** While set, unregistering waits for it: the moment another context could save a newer choice. */
  let gate: Promise<void> | undefined;
  const api: ForgetApi = {
    scripting: {
      async getRegisteredContentScripts() { return state.script ? [{ id: ID, matches: state.script }] : []; },
      async unregisterContentScripts() { await gate; state.script = undefined; },
      async registerContentScripts([entry]) { state.script = entry!.matches; },
    },
    permissions: { async remove({ origins }) { for (const o of origins) state.grants.delete(o); return true; } },
    storage: {
      async get(key) { return state.choice === undefined ? {} : { [key]: state.choice }; },
      async remove() { state.choice = undefined; },
    },
  };
  return { api, state, hold(until: Promise<void>) { gate = until; } };
}

/** A server named by origin, with the grant pattern the test gives it. */
const server = (origin: string, pattern: string): Chosen => ({ origin, grant: { origins: [pattern] } });
/** The server being forgotten. */
const OLD = server("https://a.example.test", "https://a.example.test:443/*");
/** The server chosen after it. */
const NEXT = server("https://b.example.test", "https://b.example.test:443/*");
/** Reads a stored origin back as one of the two test servers. */
const read = (value: unknown) => value === OLD.origin ? OLD : value === NEXT.origin ? NEXT : undefined;

test("forgetting the chosen server removes its choice first, then its script and grant (P2-1)", async () => {
  const b = browser(OLD.origin, OLD.grant.origins, OLD.grant.origins);
  await forgetChoice(b.api, ID, "deployment", OLD, read);
  expect(b.state).toEqual({ choice: undefined, script: undefined, grants: new Set() });
});

test("a server chosen while the old one is being forgotten keeps its choice, script and grant (P2-1)", async () => {
  // The worker forgets server A (Disconnect) while the setup page saves server B and registers its script: both in one turn each.
  const b = browser(OLD.origin, OLD.grant.origins, [...OLD.grant.origins, ...NEXT.grant.origins]);
  // Two contexts, each with its own runner, share one lock, as the browser's Web Locks do.
  let tail: Promise<unknown> = Promise.resolve();
  const locks = { request<T>(_name: string, job: () => Promise<T>): Promise<T> {
    const run = tail.then(job);
    tail = run.catch(() => undefined);
    return run;
  } };
  const worker = exclusive("infraternal-deployment", locks);
  const setup = exclusive("infraternal-deployment", locks);
  const unblock = Promise.withResolvers<void>();
  b.hold(unblock.promise);
  const forgetting = worker(() => forgetChoice(b.api, ID, "deployment", OLD, read));
  await Promise.resolve();
  const choosing = setup(async () => {
    b.state.choice = NEXT.origin;
    await syncBridgeScript(b.api.scripting, ID, NEXT.grant.origins);
  });
  for (let turn = 0; turn < 5; turn++) await Promise.resolve();
  unblock.resolve();
  await Promise.all([forgetting, choosing]);
  expect(b.state).toEqual({ choice: NEXT.origin, script: NEXT.grant.origins, grants: new Set(NEXT.grant.origins) });
});

test("forgetting an old server after a newer choice leaves the newer one's choice, script and shared grant (P2-1)", async () => {
  // Another context already chose B. A's late forget must not take B's key or script.
  const b = browser(NEXT.origin, NEXT.grant.origins, [...OLD.grant.origins, ...NEXT.grant.origins]);
  await forgetChoice(b.api, ID, "deployment", OLD, read);
  expect(b.state).toEqual({ choice: NEXT.origin, script: NEXT.grant.origins, grants: new Set(NEXT.grant.origins) });
  // Firefox: the same host on another port is one grant, which the newer choice still needs.
  const samePort = server("https://a.example.test:8443", "https://a.example.test/*");
  const firefoxA = server("https://a.example.test", "https://a.example.test/*");
  const f = browser(samePort.origin, samePort.grant.origins, samePort.grant.origins);
  await forgetChoice(f.api, ID, "deployment", firefoxA, (v) => v === samePort.origin ? samePort : undefined);
  expect(f.state).toEqual({ choice: samePort.origin, script: samePort.grant.origins, grants: new Set(samePort.grant.origins) });
});

test("a store that cannot remove the choice still loses the script and the grant, then reports the error (#830)", async () => {
  const b = browser(OLD.origin, OLD.grant.origins, OLD.grant.origins);
  const broken = new Error("the extension's database did not open");
  const api: ForgetApi = { ...b.api, storage: { get: () => Promise.reject(broken), remove: () => Promise.reject(broken) } };
  expect(await forgetChoice(api, ID, "deployment", OLD, read).then(() => undefined, (error: unknown) => error)).toBe(broken);
  expect(b.state.script).toBeUndefined();
  expect(b.state.grants).toEqual(new Set());
});
