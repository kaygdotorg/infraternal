// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Silent roster genesis tests (#801 U5, D449, G6): the owner's new account page signs the server's
 * offer with the person's seed only when the server says a genesis is needed and this browser and
 * account trust no roster yet (checked before the server is asked), keeps the anchor as pending
 * before the finish leaves, checks the answer against its own signature, and keeps (and seals) the
 * anchor from that signature. A lost finish answer leaves the anchor pending; the next sign-in
 * adopts it only when the server's roster verifies from it. The WASM signer and the roster check
 * are replaced by stand-ins.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { installFakeIndexedDb } from "../test/fake-indexeddb";
import type { GenesisSigner } from "./roster-genesis.on-demand";

/** The admin account that signs the genesis. */
const USER = "0b6c6f86-6a1e-4c8b-9f1e-3f0b8d1c2a11";

/** Requests sent to the fake server, in order (the session check is not recorded). */
const posted: Array<{ action: string; body: Record<string, unknown> }> = [];
/** Answers of the fake server by action. */
let answers: Record<string, unknown> = {};
/** Runs when the finish request arrives, before it is answered; throwing loses the answer. */
let onFinish: (() => Promise<void>) | undefined;
/** The real fetch, put back after the suite. */
const realFetch = globalThis.fetch;

beforeAll(() => {
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const action = String(url).replace("/auth/", "");
    const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });
    if (action === "session") return json({ user_id: USER });
    posted.push({ action, body: JSON.parse(String(init?.body)) });
    if (action === "roster-genesis-finish" && onFinish) await onFinish();
    return json(answers[action] ?? { ok: true });
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; });

/** base64url without padding. */
function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

/** The anchor the stand-in signer returns: roster bytes `id`, floor 0. */
function anchor(id: number): Uint8Array {
  const out = new Uint8Array(108);
  out.set([0x49, 0x52, 0x50, 0x31]);
  out.fill(id, 4, 100);
  return out;
}

/** What the stand-in signer saw. */
const signed: Array<{ seed: Uint8Array; offer: Uint8Array; account: Uint8Array }> = [];

/** A stand-in for the WASM signer that records its input and signs as `bytes` [5, 6, 7]. */
async function standIn(seed: Uint8Array): Promise<GenesisSigner> {
  return {
    sign_genesis(offer: Uint8Array, account: Uint8Array) {
      signed.push({ seed: seed.slice(), offer: offer.slice(), account: account.slice() });
      return { bytes: () => new Uint8Array([5, 6, 7]), anchor: () => anchor(1), set_aside: () => 0, free() {} };
    },
    free() {},
  };
}

/** A fresh copy of both modules over an empty database. */
async function load() {
  installFakeIndexedDb();
  posted.length = 0;
  signed.length = 0;
  answers = {};
  onFinish = undefined;
  const fresh = Math.random();
  const roster = await import(`./roster-anchor.on-demand?fresh=${fresh}`);
  const genesis = await import(`./roster-genesis.on-demand?fresh=${fresh}`);
  return { roster, genesis };
}

/** The person's 64-byte seed the stand-in signer receives. */
const seed = new Uint8Array(64).fill(3);

describe("silent roster genesis (#801 U5)", () => {
  beforeEach(() => { installFakeIndexedDb(); });

  test("nothing is signed when the deployment has a roster or no keeper", async () => {
    const { roster, genesis } = await load();
    for (const state of ["exists", "unavailable"] as const) {
      answers["roster-genesis-start"] = { state };
      expect(await genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster })).toBe(state);
    }
    expect(signed).toHaveLength(0);
    expect(posted.map((p) => p.action)).toEqual(["roster-genesis-start", "roster-genesis-start"]);
  });

  test("a busy start waits its retry_after once, then asks again", async () => {
    const { roster, genesis } = await load();
    const waited: number[] = [];
    const wait = async (ms: number) => {
      waited.push(ms);
      answers["roster-genesis-start"] = { state: "exists" };
    };
    answers["roster-genesis-start"] = { state: "busy", retry_after: 42 };
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster, wait })).toBe("exists");
    expect(waited).toEqual([42_000]);

    posted.length = 0;
    waited.length = 0;
    const stillBusy = async (ms: number) => { waited.push(ms); };
    answers["roster-genesis-start"] = { state: "busy", retry_after: 1e9 };
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster, wait: stillBusy })).toBe("busy");
    expect(waited).toEqual([180_000]);
    expect(posted.map((p) => p.action)).toEqual(["roster-genesis-start", "roster-genesis-start"]);
    expect(signed).toHaveLength(0);
  });

  test("a needed genesis is signed, kept pending, sent, checked, kept and sealed for the account", async () => {
    const { roster, genesis } = await load();
    const offer = new Uint8Array([1, 2, 3, 4]);
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(offer) };
    answers["roster-genesis-finish"] = { deployment: b64url(anchor(1).slice(4, 36)), digest: b64url(anchor(1).slice(36, 100)) };
    let pendingAtFinish: Uint8Array | undefined;
    onFinish = async () => { pendingAtFinish = await roster.pendingGenesis(); };
    const ordered: string[] = [];
    const order = async <T>(step: () => Promise<T>): Promise<T> => { ordered.push("adopt"); return step(); };
    const base = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(7), "HKDF", false, ["deriveKey"]);
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, base, makeSigner: standIn, store: roster, ordered: order })).toBe("made");
    // The anchor was pending before the finish left, and only the adoption was ordered.
    expect(pendingAtFinish).toEqual(anchor(1));
    expect(await roster.pendingGenesis()).toBeUndefined();
    expect(ordered).toEqual(["adopt"]);
    expect(signed).toHaveLength(1);
    expect(signed[0]?.seed).toEqual(seed);
    expect(signed[0]?.offer).toEqual(offer);
    expect(Array.from(signed[0]?.account ?? [])).toEqual(Array.from(USER.replaceAll("-", "").match(/../g) ?? [], (hex) => parseInt(hex, 16)));
    expect(posted[1]).toEqual({ action: "roster-genesis-finish", body: { signed: b64url(new Uint8Array([5, 6, 7])) } });
    expect(await roster.localAnchor()).toEqual(anchor(1));
    await roster.sealingSettled();
    expect(posted.map((p) => p.action)).toContain("roster-anchor-save");
  });

  test("a browser or account that already trusts a roster never asks the server or signs", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(new Uint8Array([1])) };
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, sealed: "c2VhbGVk", makeSigner: standIn, store: roster })).toBe("held");
    await roster.adoptAnchor(anchor(2));
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster })).toBe("held");
    expect(signed).toHaveLength(0);
    // No start was asked for, so no offer is left pending to block another admin.
    expect(posted).toHaveLength(0);
  });

  test("a lost finish answer keeps the anchor pending, untrusted, for the next sign-in", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(new Uint8Array([1])) };
    onFinish = async () => { throw new Error("the network went away"); };
    await expect(genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster })).rejects.toThrow();
    expect(await roster.pendingGenesis()).toEqual(anchor(1));
    expect(await roster.localAnchor()).toBeUndefined();

    // The next sign-in on this browser adopts it once the server's roster verifies from it.
    const checked: Uint8Array[] = [];
    const verify = async (pending: Uint8Array) => { checked.push(pending); };
    expect(await genesis.resumePendingGenesis({ store: roster, verify })).toBe("adopted");
    expect(checked).toEqual([anchor(1)]);
    expect(await roster.localAnchor()).toEqual(anchor(1));
    expect(await roster.pendingGenesis()).toBeUndefined();
    expect(await genesis.resumePendingGenesis({ store: roster, verify })).toBe("none");
  });

  test("a pending anchor the server's roster does not verify from is dropped; an unreachable check keeps it", async () => {
    const { roster, genesis } = await load();
    await roster.keepPendingGenesis(anchor(1));
    const unreachable = async () => { throw new Error("offline"); };
    expect(await genesis.resumePendingGenesis({ store: roster, verify: unreachable })).toBe("kept");
    expect(await roster.pendingGenesis()).toEqual(anchor(1));
    const refused = async () => { throw Object.assign(new Error("Roster refused (tampered)"), { name: "RosterRefusedError" }); };
    expect(await genesis.resumePendingGenesis({ store: roster, verify: refused })).toBe("dropped");
    expect(await roster.pendingGenesis()).toBeUndefined();
    expect(await roster.localAnchor()).toBeUndefined();
    expect(posted).toHaveLength(0);
  });

  test("the owner's page resumes its own pending anchor instead of starting a second genesis", async () => {
    const { roster, genesis } = await load();
    await roster.keepPendingGenesis(anchor(1));
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(new Uint8Array([1])) };
    const verify = async () => undefined;
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster, verify })).toBe("made");
    expect(signed).toHaveLength(0);
    expect(posted).toHaveLength(0);
    expect(await roster.localAnchor()).toEqual(anchor(1));
  });

  test("a finish answer that names another roster is refused as a mismatch and nothing is kept", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(new Uint8Array([1])) };
    answers["roster-genesis-finish"] = { deployment: b64url(anchor(9).slice(4, 36)), digest: b64url(anchor(1).slice(36, 100)) };
    // A final answer (review P3-3): the setup does not retry it and flags the D498 question.
    await expect(genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster })).rejects.toMatchObject({ name: "RosterMismatchError" });
    expect(await roster.localAnchor()).toBeUndefined();
    expect(await roster.pendingGenesis()).toBeUndefined();
  });
});

describe("an attempt's time limit (review P3-4)", () => {
  test("an aborted attempt sends no further request", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "busy", retry_after: 1 };
    const stop = new AbortController();
    // The time limit passes during the busy wait: the second start is never sent.
    const made = genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster, signal: stop.signal, wait: async () => { stop.abort(); } });
    await expect(made).rejects.toThrow();
    expect(posted.map(({ action }) => action)).toEqual(["roster-genesis-start"]);
  });

  test("the busy wait ends as soon as the attempt aborts, not after its retry_after (r4 review P3-1)", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "busy", retry_after: 180 };
    const stop = new AbortController();
    let waiting = false;
    // A wait that never ends by itself: only the abort may end the attempt.
    const made = genesis.makeRosterGenesis({
      userId: USER, seed, makeSigner: standIn, store: roster, signal: stop.signal,
      wait: () => { waiting = true; return new Promise<void>(() => {}); },
    });
    while (!waiting) await new Promise((done) => setTimeout(done, 0));
    stop.abort();
    await expect(made).rejects.toThrow();
    expect(posted.map(({ action }) => action)).toEqual(["roster-genesis-start"]);
  });

  test("a signer whose module loads after the abort is freed without signing (r5 re-check P3-D)", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "needed", offer: "AQI" };
    const stop = new AbortController();
    let freed = 0;
    let signedHere = 0;
    // The module arrives only after the attempt's window ended.
    const late = async (): Promise<GenesisSigner> => {
      stop.abort();
      return {
        sign_genesis() { signedHere += 1; throw new Error("must not sign"); },
        free() { freed += 1; },
      };
    };
    await expect(genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: late, store: roster, signal: stop.signal })).rejects.toThrow();
    expect(signedHere).toBe(0);
    expect(freed).toBe(1);
    expect(posted.map(({ action }) => action)).toEqual(["roster-genesis-start"]);
  });

  test("a pending anchor's roster check gets the attempt's signal (r4 review P3-1)", async () => {
    const { roster, genesis } = await load();
    await roster.keepPendingGenesis(anchor(1));
    const stop = new AbortController();
    const given: (AbortSignal | undefined)[] = [];
    const verify = async (_anchor: Uint8Array, signal?: AbortSignal) => { given.push(signal); throw new Error("could not check now"); };
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster, signal: stop.signal, verify })).toBe("pending");
    expect(given).toEqual([stop.signal]);
  });
});
