// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unfinished-setup tests (#801 U5, D498; orch GO 2026-12-12 on review P2-B): the owner's page
 * runs the real genesis attempt (`makeRosterGenesis`, with a stand-in signer and a fake server)
 * again on the capped backoff while it does not finish, shows the line the whole time, offers
 * Retry once it gives up, and clears the line once a roster exists. A later sign-in shows the line
 * without an action while the server has no roster. Time is a fake clock stepped by each wait.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { installFakeIndexedDb } from "../test/fake-indexeddb";
import type { GenesisSigner } from "./roster-genesis.on-demand";
import {
  endRosterSetup, finishRosterSetup, genesisOutcome, noteUnfinishedSetup, recheckRosterSetup, retryRosterSetup,
  rosterSetupPhase, rosterSetupSettled, SETUP_BACKOFF_MS, SETUP_GIVE_UP_MS, type SetupPhase, useSetupClock, watchRosterSetup,
} from "./roster-setup";

/** The owner account. */
const USER = "0b6c6f86-6a1e-4c8b-9f1e-3f0b8d1c2a11";
/** The owner's 64-byte seed. */
const seed = new Uint8Array(64).fill(3);

/** Actions sent to the fake server, in order (the session check is not recorded). */
const posted: string[] = [];
/** Answers of the fake server by action; a number answers that HTTP status with no body. */
let answers: Record<string, unknown> = {};
/** The real fetch, put back after the suite. */
const realFetch = globalThis.fetch;

beforeAll(() => {
  globalThis.fetch = (async (url: string) => {
    const action = String(url).replace("/auth/", "");
    if (action === "session") return Response.json({ user_id: USER });
    posted.push(action);
    const answer = answers[action];
    if (typeof answer === "number") return new Response(null, { status: answer });
    return Response.json(answer ?? { ok: true });
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; useSetupClock(); });

/** base64url without padding. */
function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

/** The anchor the stand-in signer returns. */
function anchor(): Uint8Array {
  const out = new Uint8Array(108);
  out.set([0x49, 0x52, 0x50, 0x31]);
  out.fill(1, 4, 100);
  return out;
}

/** A start answer that needs a genesis, and the finish answer that agrees with the stand-in. */
function serverNeedsGenesis(): void {
  answers["roster-genesis-start"] = { state: "needed", offer: b64url(new Uint8Array([1, 2])) };
  answers["roster-genesis-finish"] = { deployment: b64url(anchor().slice(4, 36)), digest: b64url(anchor().slice(36, 100)) };
}

/** A stand-in for the WASM signer: `loads` says whether its module arrives. */
function signer(loads: () => boolean): (seed: Uint8Array) => Promise<GenesisSigner> {
  return async () => {
    if (!loads()) throw new Error("the signer module did not load");
    return {
      sign_genesis: () => ({ bytes: () => new Uint8Array([5]), anchor, set_aside: () => 0, free() {} }),
      free() {},
    };
  };
}

/**
 * A fake clock: each wait is recorded, moves time on, and then runs `onWait` with how many waits
 * there were, so a test changes the server between attempts.
 */
function fakeClock(onWait: (count: number) => void = () => {}) {
  let now = 0;
  const waits: number[] = [];
  useSetupClock({ now: () => now, wait: async (ms) => { waits.push(ms); now += ms; onWait(waits.length); } });
  return waits;
}

/** A fresh genesis module over an empty database, and the owner page's attempt through it. */
async function ownerAttempt(loads: () => boolean = () => true) {
  installFakeIndexedDb();
  const fresh = Math.random();
  const store = await import(`./roster-anchor.on-demand?fresh=${fresh}`);
  const genesis = await import(`./roster-genesis.on-demand?fresh=${fresh}`);
  const innerWaits: number[] = [];
  return {
    store,
    innerWaits,
    attempt: async () => genesisOutcome(await genesis.makeRosterGenesis({
      userId: USER, seed, store, makeSigner: signer(loads), wait: async (ms: number) => { innerWaits.push(ms); },
    })),
  };
}

/** Every phase the line went through, starting with the one at subscription. */
function phases(): SetupPhase[] {
  const seen: SetupPhase[] = [];
  watchRosterSetup((phase) => { seen.push(phase); });
  return seen;
}

describe("unfinished server setup (#801 U5, review P2-B)", () => {
  beforeEach(() => { endRosterSetup(); posted.length = 0; answers = {}; });

  test("start answers unavailable: the line stays while the attempts go on, and success clears it", async () => {
    const { attempt, store } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "unavailable" };
    const waits = fakeClock((count) => { if (count === 3) serverNeedsGenesis(); });
    const seen = phases();
    await finishRosterSetup(attempt);
    expect(waits).toEqual([2_000, 4_000, 8_000]);
    expect(posted.filter((action) => action === "roster-genesis-start")).toHaveLength(4);
    expect(seen).toEqual(["none", "finishing", "none"]);
    expect(await store.localAnchor()).toEqual(anchor());
  });

  test("still busy after its one retry: the next backoff step asks again", async () => {
    const { attempt, innerWaits } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "busy", retry_after: 30 };
    const waits = fakeClock(() => { answers["roster-genesis-start"] = { state: "exists" }; });
    await finishRosterSetup(attempt);
    // One attempt: start, its one busy wait, start again (still busy); then one backoff step.
    expect(innerWaits).toEqual([30_000]);
    expect(waits).toEqual([2_000]);
    expect(posted).toEqual(["roster-genesis-start", "roster-genesis-start", "roster-genesis-start"]);
    expect(rosterSetupPhase()).toBe("none");
  });

  test("the server's own host is not answering yet (K1): the refusal is retried", async () => {
    const { attempt } = await ownerAttempt();
    answers["roster-genesis-start"] = 503;
    const waits = fakeClock((count) => { if (count === 2) serverNeedsGenesis(); });
    await finishRosterSetup(attempt);
    expect(waits).toEqual([2_000, 4_000]);
    expect(posted.at(-1)).toBe("roster-genesis-finish");
    expect(rosterSetupPhase()).toBe("none");
  });

  test("the signer module does not load: the next attempt tries again and finishes", async () => {
    let loads = false;
    const { attempt, store } = await ownerAttempt(() => loads);
    serverNeedsGenesis();
    const waits = fakeClock(() => { loads = true; });
    await finishRosterSetup(attempt);
    expect(waits).toEqual([2_000]);
    expect(posted).toEqual(["roster-genesis-start", "roster-genesis-start", "roster-genesis-finish"]);
    expect(await store.localAnchor()).toEqual(anchor());
  });

  test("the attempts give up after ten minutes and offer Retry, which starts them again", async () => {
    const { attempt } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "unavailable" };
    const waits = fakeClock();
    const seen = phases();
    await finishRosterSetup(attempt);
    expect(seen).toEqual(["none", "finishing", "stopped"]);
    expect(waits.slice(0, SETUP_BACKOFF_MS.length)).toEqual([...SETUP_BACKOFF_MS]);
    expect(waits.slice(SETUP_BACKOFF_MS.length).every((ms) => ms === 30_000)).toBe(true);
    const total = waits.reduce((sum, ms) => sum + ms, 0);
    expect(total).toBeLessThanOrEqual(SETUP_GIVE_UP_MS);
    expect(total + 30_000).toBeGreaterThan(SETUP_GIVE_UP_MS);

    // Retry: a fresh backoff from the first step, and this time the server finishes.
    waits.length = 0;
    serverNeedsGenesis();
    await retryRosterSetup();
    expect(waits).toEqual([]);
    expect(seen).toEqual(["none", "finishing", "stopped", "finishing", "none"]);
  });

  test("Retry does nothing while the attempts still run or once the line is gone", async () => {
    const { attempt } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "exists" };
    fakeClock();
    await finishRosterSetup(attempt);
    posted.length = 0;
    await retryRosterSetup();
    expect(posted).toEqual([]);
  });

  test("signing out stops the attempts and takes the line down", async () => {
    const { attempt } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "unavailable" };
    fakeClock((count) => { if (count === 1) endRosterSetup(); });
    await finishRosterSetup(attempt);
    expect(posted).toEqual(["roster-genesis-start"]);
    expect(rosterSetupPhase()).toBe("none");
    expect(await finishRosterSetup(async () => "stop")).toBeUndefined();
    expect(rosterSetupPhase()).toBe("none");
  });

  test("a later sign-in shows the line without Retry while the server has no roster", async () => {
    let exists = false;
    await noteUnfinishedSetup(async () => exists);
    expect(rosterSetupPhase()).toBe("unfinished");
    // Nothing to retry from a later sign-in: it may not sign (review P2-3).
    await retryRosterSetup();
    expect(rosterSetupPhase()).toBe("unfinished");
    exists = true;
    await recheckRosterSetup();
    expect(rosterSetupPhase()).toBe("none");
    // A failed check shows nothing.
    await noteUnfinishedSetup(async () => { throw new Error("offline"); });
    expect(rosterSetupPhase()).toBe("none");
    await rosterSetupSettled();
  });
});
