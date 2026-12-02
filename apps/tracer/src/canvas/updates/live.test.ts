/** Tests of the live Updates source against a scripted server: what the state means, the history, refusals and the passkey retry. */
import { describe, expect, test } from "bun:test";
import { ActionRefused } from "../../connection";
import { connectUpdates, historyOf, stateOf, type UpdatesLink } from "./live";

/** A fixed time (seconds) the scripted statuses are measured from. */
const NOW = 1_800_000_000;

/** The explicit renewal response received from a governed action. */
function renewal() {
  return new ActionRefused(undefined, "confirm with your passkey again", undefined, undefined, {
    code: "proof_required", actionId: "release.update.settings",
    proof: { kind: "passkey", purpose: "renew_admin_window" },
  });
}

/** A link with a scripted server: `answers` by action id, every call recorded, and a way to push a topic event. */
function link(answers: Record<string, () => Record<string, unknown>>, refuseFirst: string[] = []) {
  const calls: Array<[string, Record<string, unknown>]> = [];
  let push: ((event: Record<string, unknown>) => void) | undefined;
  let confirmed = 0;
  const refused = new Set(refuseFirst);
  const l: UpdatesLink = {
    async call(id, input) {
      calls.push([id, input]);
      if (refused.delete(id)) throw renewal();
      const answer = answers[id];
      if (!answer) throw new Error(`no answer for ${id}`);
      return answer();
    },
    subscribe(_filter, onEvent) { push = onEvent; return () => { push = undefined; }; },
    async confirmAndReconnect() { confirmed++; },
  };
  return { l, calls, confirmed: () => confirmed, push: (e: Record<string, unknown>) => push?.(e) };
}

/** A scripted `release.update.status` answer: a healthy stable server with `over` changed. */
const status = (over: Record<string, unknown> = {}) => (): Record<string, unknown> => ({
  current: "0.4.2", channel: "stable", staged: null, last_check: NOW - 120, last_error: null, applied: null, mode: "auto", reason: null, quiet_minutes: 5, rollback: null, ...over,
});

describe("what the server's state means in the window", () => {
  test("off says why; a staged release is ready; an undone switch says so until the next check; a clean check is current", () => {
    expect(stateOf({ mode: "off", reason: "Not root." }, undefined)).toEqual({ kind: "off", reason: "Not root." });
    expect(stateOf({ staged: "0.5.0", last_check: 5 }, undefined)).toEqual({ kind: "ready", version: "0.5.0" });
    expect(stateOf({ current: "0.4.2", last_check: 5, applied: { version: "0.5.0", outcome: "undone", reason: "It failed its health check.", at: 9 } }, undefined))
      .toMatchObject({ kind: "rolled-back", version: "0.5.0" });
    expect(stateOf({ last_check: 10, applied: { version: "0.5.0", outcome: "undone", at: 9 } }, undefined)).toEqual({ kind: "current" });
    expect(stateOf({ last_check: null }, undefined)).toEqual({ kind: "never" });
    expect(stateOf({ last_check: 5, last_error: "The release server did not answer." }, undefined)).toEqual({ kind: "failed", reason: "The release server did not answer." });
    expect(stateOf({ last_check: 5 }, "checking")).toEqual({ kind: "checking" });
  });

  test("history keeps what was installed, undone or failed, newest first, and drops staging noise", () => {
    const rows = historyOf([
      { at: 30, kind: "applied", version: "0.5.0", detail: null },
      { at: 20, kind: "staged", version: "0.5.0", detail: null },
      { at: 10, kind: "rolled_back", version: "0.4.0", detail: "It failed." },
    ]);
    expect(rows.map((r) => [r.version, r.outcome, r.at])).toEqual([["0.5.0", "applied", 30_000], ["0.4.0", "rolled-back", 10_000]]);
    expect(rows[1]!.reason).toBe("It failed.");
  });
});

describe("the live source", () => {
  test("reads status and history, and offers Roll back only inside 24 hours of the copy", async () => {
    const fresh = link({ "release.update.status": status({ rollback: { to: "0.4.1", copy_id: "copy-a", copy_taken_at: Math.floor(Date.now() / 1000) - 3600 } }), "release.update.history": () => ({ entries: [] }) });
    const a = await connectUpdates(fresh.l);
    expect(a.facts()).toMatchObject({ running: "0.4.2", channel: "stable", quietMinutes: 5, rollback: { available: true, to: "0.4.1" } });
    const old = link({ "release.update.status": status({ rollback: { to: "0.4.1", copy_id: "copy-a", copy_taken_at: Math.floor(Date.now() / 1000) - 25 * 3600 } }), "release.update.history": () => ({ entries: [] }) });
    expect((await connectUpdates(old.l)).facts().rollback).toEqual({ available: false });
  });

  test("a refused status rejects, so the product registers nothing for a person who is not the owner", async () => {
    const l = link({}, ["release.update.status"]);
    await expect(connectUpdates(l.l)).rejects.toThrow();
  });

  test("a topic event repaints; a call that needs renewed proof asks for the passkey once and tries again", async () => {
    let state = status()();
    const l = link({ "release.update.status": () => state, "release.update.history": () => ({ entries: [] }), "release.update.settings": () => state }, ["release.update.settings"]);
    const source = await connectUpdates(l.l);
    let repaints = 0;
    source.onChange(() => repaints++);
    state = { ...state, staged: "0.5.0" };
    l.push(state);
    expect(source.facts().state).toEqual({ kind: "ready", version: "0.5.0" });
    expect(repaints).toBeGreaterThan(0);
    await source.setQuietMinutes(30);
    expect(l.confirmed()).toBe(1);
    expect(l.calls.filter(([id]) => id === "release.update.settings")).toEqual([["release.update.settings", { quiet_minutes: 30 }], ["release.update.settings", { quiet_minutes: 30 }]]);
  });

  test("a second proof refusal ends the retry and clears the local apply state", async () => {
    const l = link({ "release.update.status": status({ staged: "0.5.0" }), "release.update.history": () => ({ entries: [] }) });
    const source = await connectUpdates({ ...l.l, call: async (id, input) => {
      if (id === "release.update.apply") throw renewal();
      return l.l.call(id, input);
    } });
    await expect(source.apply()).rejects.toThrow("confirm with your passkey again");
    expect(l.confirmed()).toBe(1);
    expect(source.facts().state).toEqual({ kind: "ready", version: "0.5.0" });
  });

  test.each([
    new ActionRefused(undefined, "not permitted"),
    new ActionRefused(undefined, "action unavailable"),
    new Error("connection closed"),
    new Error("confirm with your passkey again"),
  ])("a refusal or transport error without a server proof request does not prompt: %s", async (error) => {
    const l = link({ "release.update.status": status(), "release.update.history": () => ({ entries: [] }) });
    const source = await connectUpdates({ ...l.l, call: async (id, input) => {
      if (id === "release.update.settings") throw error;
      return l.l.call(id, input);
    } });
    await expect(source.setQuietMinutes(30)).rejects.toThrow(error instanceof ActionRefused ? error.reason : error.message);
    expect(l.confirmed()).toBe(0);
  });

  test("automatic updates are on unless the server says off; the switch sends the settings action and reads the state again", async () => {
    let state = status()();
    const l = link({ "release.update.status": () => state, "release.update.history": () => ({ entries: [] }), "release.update.settings": () => { state = { ...state, automatic: false }; return state; } });
    const source = await connectUpdates(l.l);
    expect(source.facts().automatic).toBe(true);
    await source.setAutomatic(false);
    expect(source.facts().automatic).toBe(false);
    expect(l.calls.filter(([id]) => id === "release.update.settings")).toEqual([["release.update.settings", { automatic: false }]]);
    expect(l.confirmed()).toBe(0);
  });

  test("a check outside the admin window asks for the passkey once and checks again (D410)", async () => {
    const l = link({ "release.update.status": status(), "release.update.history": () => ({ entries: [] }), "release.update.check": () => ({}) }, ["release.update.check"]);
    const source = await connectUpdates(l.l);
    await source.check();
    expect(l.confirmed()).toBe(1);
    expect(l.calls.filter(([id]) => id === "release.update.check").length).toBe(2);
  });

  test("a confirmation sends the reviewed database copy even when the plan changed", async () => {
    const when = Math.floor(Date.now() / 1000) - 60;
    const l = link({
      "release.update.status": status({ rollback: { to: "0.4.1", copy_id: "copy-a", copy_taken_at: when } }),
      "release.update.history": () => ({ entries: [] }),
      "release.update.rollback": () => { throw new ActionRefused(undefined, "the database copy changed; review the roll back again"); },
    });
    const source = await connectUpdates(l.l);
    const reviewed = source.facts().rollback;
    if (!reviewed.available) throw new Error("fixture has no rollback");
    l.push(status({ rollback: { to: "0.4.1", copy_id: "copy-b", copy_taken_at: when } })());
    await expect(source.rollback(reviewed)).rejects.toThrow("the database copy changed; review the roll back again");
    expect(l.calls.at(-1)).toEqual(["release.update.rollback", { version: "0.4.1", copy_id: "copy-a" }]);
    expect(l.confirmed()).toBe(0);
  });

  test("Edge is sent confirmed (the person confirmed it in the window); Stable is not", async () => {
    const l = link({ "release.update.status": status(), "release.update.history": () => ({ entries: [] }), "release.channel.set": () => ({}) });
    const source = await connectUpdates(l.l);
    await source.setChannel("edge");
    await source.setChannel("stable");
    expect(l.calls.filter(([id]) => id === "release.channel.set").map(([, i]) => i)).toEqual([{ channel: "edge", confirmed: true }, { channel: "stable" }]);
  });
});
