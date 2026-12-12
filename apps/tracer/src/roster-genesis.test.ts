// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Silent roster genesis tests (#801 U5, D449, G6): the tab signs the server's offer with the
 * person's seed only when the server says a genesis is needed and this browser and account trust
 * no roster yet, sends the signed bytes, checks the answer against its own signature, and keeps
 * (and seals) the anchor from that signature. The WASM signer is replaced by a stand-in.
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
/** The real fetch, put back after the suite. */
const realFetch = globalThis.fetch;

beforeAll(() => {
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const action = String(url).replace("/auth/", "");
    const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });
    if (action === "session") return json({ user_id: USER });
    posted.push({ action, body: JSON.parse(String(init?.body)) });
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

  test("a needed genesis is signed, sent, checked, kept and sealed for the account", async () => {
    const { roster, genesis } = await load();
    const offer = new Uint8Array([1, 2, 3, 4]);
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(offer) };
    answers["roster-genesis-finish"] = { deployment: b64url(anchor(1).slice(4, 36)), digest: b64url(anchor(1).slice(36, 100)) };
    const base = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(7), "HKDF", false, ["deriveKey"]);
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, base, makeSigner: standIn, store: roster })).toBe("made");
    expect(signed).toHaveLength(1);
    expect(signed[0]?.seed).toEqual(seed);
    expect(signed[0]?.offer).toEqual(offer);
    expect(Array.from(signed[0]?.account ?? [])).toEqual(Array.from(USER.replaceAll("-", "").match(/../g) ?? [], (hex) => parseInt(hex, 16)));
    expect(posted[1]).toEqual({ action: "roster-genesis-finish", body: { signed: b64url(new Uint8Array([5, 6, 7])) } });
    expect(await roster.localAnchor()).toEqual(anchor(1));
    await roster.sealingSettled();
    expect(posted.map((p) => p.action)).toContain("roster-anchor-save");
  });

  test("a browser or account that already trusts a roster never signs a second genesis", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(new Uint8Array([1])) };
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, sealed: "c2VhbGVk", makeSigner: standIn, store: roster })).toBe("held");
    await roster.adoptAnchor(anchor(2));
    expect(await genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster })).toBe("held");
    expect(signed).toHaveLength(0);
    expect(posted.map((p) => p.action)).not.toContain("roster-genesis-finish");
  });

  test("a finish answer that names another roster is refused and nothing is kept", async () => {
    const { roster, genesis } = await load();
    answers["roster-genesis-start"] = { state: "needed", offer: b64url(new Uint8Array([1])) };
    answers["roster-genesis-finish"] = { deployment: b64url(anchor(9).slice(4, 36)), digest: b64url(anchor(1).slice(36, 100)) };
    await expect(genesis.makeRosterGenesis({ userId: USER, seed, makeSigner: standIn, store: roster })).rejects.toThrow();
    expect(await roster.localAnchor()).toBeUndefined();
  });
});
