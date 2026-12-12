// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unfinished-setup tests (#801 U5, D498; orch GO 2026-12-12 on review P2-B, Q1, Q2, review P3-4):
 * a setup window runs the real genesis attempt (`makeRosterGenesis`, with a stand-in signer and a
 * fake server) again on the capped backoff while it does not finish, shows the line the whole time,
 * releases (wipes) its seed exactly once however it ends, offers "Finish setup" to the owner once
 * it gives up, and clears the line once a roster exists. "Finish setup" runs a new ceremony (a fresh
 * authenticate) and a fresh window. A later sign-in offers it to the owner only. An attempt that
 * never answers is cut off at its time limit. Time is a fake clock stepped by each wait.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { installFakeIndexedDb } from "../test/fake-indexeddb";
import type { GenesisSigner } from "./roster-genesis.on-demand";
import {
  endRosterSetup, finishRosterSetup, genesisOutcome, noteUnfinishedSetup, offerContinueStep, offerSetupContinue, recheckRosterSetup,
  rosterSetupPhase, rosterSetupSettled, runSetupCeremony, SETUP_CONTINUE, SETUP_CONTINUE_PROMPT_MS, SETUP_ATTEMPT_FLOOR_MS, SETUP_ATTEMPT_LIMIT_MS, SETUP_BACKOFF_MS, SETUP_FINISH,
  SETUP_GIVE_UP_MS, setupAction, type SetupCeremony, type SetupOutcome, type SetupPhase, type SetupRun, stopForPageHide,
  useSetupClock, watchRosterSetup,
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

/** A window around `attempt` whose `release` is counted in `released.count`. */
function windowOf(attempt: () => Promise<SetupOutcome>): SetupRun & { released: { count: number } } {
  const released = { count: 0 };
  return { attempt, release: () => { released.count += 1; }, released };
}

/** A ceremony that is never expected to run (the window under test has its own seed). */
const unused: SetupCeremony = async () => { throw new Error("no ceremony expected"); };

describe("unfinished server setup (#801 U5, review P2-B)", () => {
  beforeEach(() => { endRosterSetup(); posted.length = 0; answers = {}; useSetupClock(); });

  test("start answers unavailable: the line stays while the attempts go on, and success clears it and wipes the seed", async () => {
    const { attempt, store } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "unavailable" };
    const waits = fakeClock((count) => { if (count === 3) serverNeedsGenesis(); });
    const seen = phases();
    const run = windowOf(attempt);
    await finishRosterSetup(run, unused);
    expect(waits).toEqual([2_000, 4_000, 8_000]);
    expect(posted.filter((action) => action === "roster-genesis-start")).toHaveLength(4);
    expect(seen).toEqual(["none", "finishing", "none"]);
    expect(await store.localAnchor()).toEqual(anchor());
    expect(run.released.count).toBe(1);
  });

  test("still busy after its one retry: the next backoff step asks again", async () => {
    const { attempt, innerWaits } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "busy", retry_after: 30 };
    const waits = fakeClock(() => { answers["roster-genesis-start"] = { state: "exists" }; });
    await finishRosterSetup(windowOf(attempt), unused);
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
    await finishRosterSetup(windowOf(attempt), unused);
    expect(waits).toEqual([2_000, 4_000]);
    expect(posted.at(-1)).toBe("roster-genesis-finish");
    expect(rosterSetupPhase()).toBe("none");
  });

  test("the signer module does not load: the next attempt tries again and finishes", async () => {
    let loads = false;
    const { attempt, store } = await ownerAttempt(() => loads);
    serverNeedsGenesis();
    const waits = fakeClock(() => { loads = true; });
    await finishRosterSetup(windowOf(attempt), unused);
    expect(waits).toEqual([2_000]);
    expect(posted).toEqual(["roster-genesis-start", "roster-genesis-start", "roster-genesis-finish"]);
    expect(await store.localAnchor()).toEqual(anchor());
  });

  test("the attempts give up after ten minutes, wipe the seed, and Finish setup authenticates again for a fresh window", async () => {
    const { attempt } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "unavailable" };
    const waits = fakeClock();
    const seen = phases();
    const first = windowOf(attempt);
    let ceremonies = 0;
    const second = windowOf(attempt);
    const ceremony: SetupCeremony = async () => { ceremonies += 1; return second; };
    await finishRosterSetup(first, ceremony);
    expect(seen).toEqual(["none", "finishing", "stopped"]);
    // Q1: the window's seed is gone once it gives up; the action asks for a fresh authenticate.
    expect(first.released.count).toBe(1);
    expect(setupAction()).toBe(SETUP_FINISH);
    expect(waits.slice(0, SETUP_BACKOFF_MS.length)).toEqual([...SETUP_BACKOFF_MS]);
    expect(waits.slice(SETUP_BACKOFF_MS.length).every((ms) => ms === 30_000)).toBe(true);
    const total = waits.reduce((sum, ms) => sum + ms, 0);
    expect(total).toBeLessThanOrEqual(SETUP_GIVE_UP_MS);
    expect(total + 30_000).toBeGreaterThan(SETUP_GIVE_UP_MS);

    // Finish setup: one ceremony, then a fresh window from the first step, and this time the server finishes.
    waits.length = 0;
    serverNeedsGenesis();
    await runSetupCeremony();
    expect(ceremonies).toBe(1);
    expect(waits).toEqual([]);
    expect(seen).toEqual(["none", "finishing", "stopped", "authenticating", "finishing", "none"]);
    expect(second.released.count).toBe(1);
    expect(first.released.count).toBe(1);
  });

  test("a cancelled authenticate puts Finish setup back, and nothing runs", async () => {
    answers["roster-genesis-start"] = { state: "unavailable" };
    const { attempt } = await ownerAttempt();
    fakeClock();
    await finishRosterSetup(windowOf(attempt), async () => undefined);
    const seen = phases();
    posted.length = 0;
    await runSetupCeremony();
    expect(seen).toEqual(["stopped", "authenticating", "stopped"]);
    expect(posted).toEqual([]);
    expect(setupAction()).toBe(SETUP_FINISH);
  });

  test("Finish setup does nothing while the attempts still run or once the line is gone", async () => {
    const { attempt } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "exists" };
    fakeClock();
    let ceremonies = 0;
    await finishRosterSetup(windowOf(attempt), async () => { ceremonies += 1; return undefined; });
    posted.length = 0;
    await runSetupCeremony();
    expect(posted).toEqual([]);
    expect(ceremonies).toBe(0);
  });

  test("signing out stops the attempts, takes the line down and wipes the seed once", async () => {
    const { attempt } = await ownerAttempt();
    answers["roster-genesis-start"] = { state: "unavailable" };
    fakeClock((count) => { if (count === 1) endRosterSetup(); });
    const run = windowOf(attempt);
    await finishRosterSetup(run, unused);
    expect(posted).toEqual(["roster-genesis-start"]);
    expect(rosterSetupPhase()).toBe("none");
    expect(run.released.count).toBe(1);
    const stopped = windowOf(async () => "stop");
    expect(await finishRosterSetup(stopped, unused)).toBeUndefined();
    expect(rosterSetupPhase()).toBe("none");
    expect(stopped.released.count).toBe(1);
  });

  test("the page going away wipes the seed and stops the window; the owner can finish it later", async () => {
    let resolve: (outcome: SetupOutcome) => void = () => {};
    const run = windowOf(() => new Promise<SetupOutcome>((done) => { resolve = done; }));
    const running = finishRosterSetup(run, async () => undefined);
    await Promise.resolve();
    stopForPageHide();
    expect(run.released.count).toBe(1);
    expect(rosterSetupPhase()).toBe("stopped");
    expect(setupAction()).toBe(SETUP_FINISH);
    resolve("done");
    await running;
    // The superseded window's answer changes nothing, and its seed is not wiped twice.
    expect(rosterSetupPhase()).toBe("stopped");
    expect(run.released.count).toBe(1);
  });

  test("signing out or the page going away aborts the attempt in flight at once (r4 review P3-1)", async () => {
    for (const end of [endRosterSetup, stopForPageHide]) {
      endRosterSetup();
      const signals: AbortSignal[] = [];
      // An attempt that would never answer by itself: only its abort ends it.
      const run = windowOf(() => new Promise<SetupOutcome>(() => {}));
      const hung: SetupRun = { attempt: (signal) => { signals.push(signal); return run.attempt(signal); }, release: run.release };
      const running = finishRosterSetup(hung, unused);
      await Promise.resolve();
      expect(signals).toHaveLength(1);
      expect(signals[0]!.aborted).toBe(false);
      end();
      // Aborted before the window's seed is gone, so the attempt drops its copy with it.
      expect(signals[0]!.aborted).toBe(true);
      expect(run.released.count).toBe(1);
      await running;
      expect(signals).toHaveLength(1);
      expect(run.released.count).toBe(1);
    }
  });

  test("a step waiting for Continue is dropped once at sign-out and when the page goes away (r4 review P3-2)", async () => {
    useSetupClock({ now: () => 0, wait: async () => {}, expire: () => new Promise<void>(() => {}) });
    for (const end of [endRosterSetup, stopForPageHide]) {
      endRosterSetup();
      let ran = 0;
      let dropped = 0;
      offerContinueStep(async () => { ran += 1; }, () => { dropped += 1; });
      expect(rosterSetupPhase()).toBe("continue");
      expect(setupAction()).toBe(SETUP_CONTINUE);
      end();
      expect(dropped).toBe(1);
      expect(rosterSetupPhase()).toBe("none");
      // Nothing is left to press.
      await runSetupCeremony();
      expect(ran).toBe(0);
      expect(dropped).toBe(1);
    }
  });

  test("Continue runs its step once from the press, drops it once after, and a cancelled press asks nothing more (r4 review P3-2)", async () => {
    useSetupClock({ now: () => 0, wait: async () => {}, expire: () => new Promise<void>(() => {}) });
    let ran = 0;
    let dropped = 0;
    offerContinueStep(async () => { ran += 1; }, () => { dropped += 1; });
    const pressed = runSetupCeremony();
    // The step started from the press itself, before any await.
    expect(ran).toBe(1);
    expect(rosterSetupPhase()).toBe("authenticating");
    await pressed;
    expect(dropped).toBe(1);
    expect(rosterSetupPhase()).toBe("none");
    await runSetupCeremony();
    expect(ran).toBe(1);
  });

  test("a pressed step is aborted, and what it holds wiped at once, at sign-out, on page hide and at its time limit (r5 re-check P3-C)", async () => {
    for (const end of ["sign-out", "page hide", "time limit"] as const) {
      endRosterSetup();
      const timers = new Map<number, () => void>();
      useSetupClock({ now: () => 0, wait: async () => {}, expire: (ms) => new Promise<void>((done) => { timers.set(ms, done); }) });
      const signals: AbortSignal[] = [];
      let dropped = 0;
      // A prompt that never settles by itself.
      offerContinueStep((signal) => { signals.push(signal); return new Promise<void>(() => {}); }, () => { dropped += 1; });
      const pressed = runSetupCeremony();
      expect(signals).toHaveLength(1);
      expect(dropped).toBe(0);
      if (end === "sign-out") endRosterSetup();
      if (end === "page hide") stopForPageHide();
      if (end === "time limit") timers.get(SETUP_CONTINUE_PROMPT_MS)!();
      await Promise.resolve();
      expect(signals[0]!.aborted).toBe(true);
      expect(dropped).toBe(1);
      await pressed;
      expect(dropped).toBe(1);
      expect(rosterSetupPhase()).not.toBe("authenticating");
    }
  });

  test("the owner's Continue runs the setup ceremony, and a cancelled one puts Continue back (r4 review P3-2)", async () => {
    let ceremonies = 0;
    offerSetupContinue(async () => { ceremonies += 1; return undefined; });
    expect(rosterSetupPhase()).toBe("continue");
    expect(setupAction()).toBe(SETUP_CONTINUE);
    await runSetupCeremony();
    expect(ceremonies).toBe(1);
    expect(rosterSetupPhase()).toBe("continue");
    expect(setupAction()).toBe(SETUP_CONTINUE);
  });

  test("an attempt that never answers is cut off at its time limit, so the window still gives up", async () => {
    const limits: number[] = [];
    let now = 0;
    useSetupClock({
      now: () => now,
      wait: async (ms) => { now += ms; },
      // Every attempt runs out its whole limit at once.
      expire: async (ms) => { limits.push(ms); now += ms; },
    });
    const aborted: number[] = [];
    const run = windowOf(() => new Promise<SetupOutcome>(() => {}));
    const never: SetupRun = {
      attempt: (signal) => { signal.addEventListener("abort", () => { aborted.push(1); }); return run.attempt(signal); },
      release: run.release,
    };
    await finishRosterSetup(never, unused);
    expect(rosterSetupPhase()).toBe("stopped");
    expect(limits[0]).toBe(SETUP_ATTEMPT_LIMIT_MS);
    expect(limits.every((ms) => ms >= SETUP_ATTEMPT_FLOOR_MS && ms <= SETUP_ATTEMPT_LIMIT_MS)).toBe(true);
    expect(aborted).toHaveLength(limits.length);
    expect(now).toBeLessThanOrEqual(SETUP_GIVE_UP_MS + SETUP_ATTEMPT_FLOOR_MS);
    expect(run.released.count).toBe(1);
  });

  test("a later sign-in offers Finish setup to the owner only, and the line goes once a roster exists", async () => {
    let exists = false;
    await noteUnfinishedSetup(async () => exists);
    expect(rosterSetupPhase()).toBe("unfinished");
    // Anyone but the owner has no ceremony, so no action and nothing to run (review P2-3).
    expect(setupAction()).toBeUndefined();
    await runSetupCeremony();
    expect(rosterSetupPhase()).toBe("unfinished");
    exists = true;
    await recheckRosterSetup();
    expect(rosterSetupPhase()).toBe("none");

    exists = false;
    await noteUnfinishedSetup(async () => exists, async () => undefined);
    expect(setupAction()).toBe(SETUP_FINISH);
    // A failed check leaves what is shown as it is.
    await noteUnfinishedSetup(async () => { throw new Error("offline"); });
    expect(rosterSetupPhase()).toBe("unfinished");
    endRosterSetup();
    await noteUnfinishedSetup(async () => { throw new Error("offline"); });
    expect(rosterSetupPhase()).toBe("none");
    await rosterSetupSettled();
  });
});
