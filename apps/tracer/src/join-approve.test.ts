// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The tab's join-link answer loop (`join-approve.ts`, D533, #801 L1 b): what it sends for each answer, how it follows a
 * moved roster at most MAX_RESIGNS times, how each server outcome ends, that nothing the server says counts as done
 * until this tab's own roster shows the device, and that the secret and the key never outlive the request, even when a
 * tap or a roster read never answers. The signer's own checks are tested in crates/infraternal-browser-signer.
 */
import { expect, test } from "bun:test";
import { AuthError } from "./auth";
import { MAX_RESIGNS, anchorRefusedText, approveJoinLink, commandAddress, linkTransport, readStatus, untilAborted, type ApprovedOperation, type JoinApproveResult, type LinkTransport } from "./join-approve";
import { JoinEngineError, headWithin, pagesBefore, rosterReadFailure, unlockInOrder, type JoinAnswer, type JoinEngine, type JoinRoster, type JoinSigner } from "./join-engine";

/** The request's user code. */
const CODE = "AbCdEfGhIjKlMnOp";
/** The server's link fields; the fake engine never parses them. */
const FIELDS = { offer: new Uint8Array([1, 2]), identityKey: new Uint8Array([3]), tagMachine: new Uint8Array([4]) };
/** The link's 32-byte secret, as numbers so a test can compare what the engine saw. */
const SECRET = Array.from({ length: 32 }, (_, index) => index + 1);

/** What the fake engine and server saw. */
interface World {
  engine: JoinEngine;
  transport: LinkTransport;
  unlocked: string[];
  /** Every signing call, the confirmation reads ("anchor" after a commit) included. */
  answered: Array<{ secret: number[]; generation: number; origin: string; operation: string }>;
  /** The copies the signer was handed; each must be zero once the call returned. */
  secretsAfter: Uint8Array[];
  proposals: Array<Record<string, string>>;
  statusReads: number;
  released: number;
  /** How many heads were kept ({@link JoinRoster.publish}). */
  published: number;
  freed: number;
}

/**
 * An engine whose roster generation grows per read, and a server that answers `link-propose` from `proposes` and
 * `link-status` from `statuses` (raw JSON, as the server sends it). `live: false` keeps the device out of the roster
 * after its commit or its anchor: every confirming "anchor" answer is refused as `changed`.
 */
function world(options: { proposes: unknown[]; statuses?: unknown[]; anchor?: boolean; answerFails?: JoinEngineError; live?: boolean }): World {
  let generation = 0;
  const proposes = [...options.proposes];
  const statuses = [...(options.statuses ?? [])];
  const w: World = {
    unlocked: [], answered: [], secretsAfter: [], proposals: [], statusReads: 0, released: 0, published: 0, freed: 0,
    engine: {
      open: () => { throw new Error("not used"); },
      roster: async () => ({ generation: ++generation, publish: async () => { w.published += 1; }, release: () => { w.released += 1; } }),
      unlock: async (code) => {
        w.unlocked.push(code);
        return {
          answer: (secret: Uint8Array, _fields, roster: JoinRoster, origin: string, operation): JoinAnswer => {
            w.answered.push({ secret: [...secret], generation: roster.generation, origin, operation });
            w.secretsAfter.push(secret);
            if (options.answerFails) throw options.answerFails;
            const confirming = w.proposals.length > 0 && operation === "anchor";
            if (confirming && options.live === false) throw new JoinEngineError("changed", "changed: not live yet");
            return {
              proposal: operation === "anchor" ? undefined : new Uint8Array([0xfb, roster.generation]),
              tag: new Uint8Array([0xff, 0xfe]),
              pin: new Uint8Array([roster.generation]),
              genesisDigest: new Uint8Array([9]),
            };
          },
          free: () => { w.freed += 1; },
        };
      },
    },
    transport: {
      propose: async (body) => { w.proposals.push(body); return proposes.length ? proposes.shift() : { state: "ended" }; },
      status: async () => { w.statusReads += 1; return statuses.length ? statuses.shift() : { state: "ended" }; },
    },
  };
  return w;
}

/** One approval of `operation` with a fresh secret; returns the result and the screen's secret array. */
async function approve(w: World, operation: "add" | "replace" | "anchor" = "add", signal = new AbortController().signal) {
  const secret = new Uint8Array(SECRET);
  let sent = 0;
  const result = await approveJoinLink(w.engine, w.transport, {
    // `anchor` is passed as a caller that ignores the type would, to check the runtime refusal.
    code: CODE, secret, fields: FIELDS, operation: operation as ApprovedOperation, origin: "https://infra.example", onSent: () => { sent += 1; }, signal,
    deadline: Date.now() + 60_000,
  });
  return { result, secret, sent };
}

/** True when every copy the signer was handed is zero now. */
const copiesWiped = (w: World): boolean => w.secretsAfter.every((copy) => copy.every((byte) => byte === 0));

test("an add sends the proposal with tag_approver on the verified head, and is done once this tab sees the device", async () => {
  const w = world({ proposes: [{ state: "waiting_host" }], statuses: [{ state: "waiting_host" }, { state: "committed" }] });
  const { result, secret, sent } = await approve(w);
  expect(result).toEqual({ done: true, operation: "add" });
  expect(w.unlocked).toEqual([CODE]);
  // The add on the first head, then the confirmation on a fresh one: the device is live with exactly its offer.
  expect(w.answered).toEqual([
    { secret: SECRET, generation: 1, origin: "https://infra.example", operation: "add" },
    { secret: SECRET, generation: 2, origin: "https://infra.example", operation: "anchor" },
  ]);
  // Unpadded base64url of each byte field; an add carries the approver tag, never the anchor tag.
  expect(w.proposals).toEqual([{ code: CODE, pin: "AQ", genesis_digest: "CQ", proposal: "-wE", tag_approver: "__4" }]);
  expect(w.statusReads).toBe(2);
  expect(sent).toBe(1);
  // No copy outlives its signing call, the key is freed, every head is released. The screen's own copy is the
  // screen's to wipe; the loop leaves it as it was.
  expect(copiesWiped(w)).toBe(true);
  expect([...secret]).toEqual(SECRET);
  expect(w.freed).toBe(1);
  expect(w.released).toBe(2);
});

test("an anchor is never answered from here: refused before any tap, signing or request", async () => {
  const w = world({ anchor: true, proposes: [{ state: "anchored" }] });
  const { result, sent } = await approve(w, "anchor");
  expect(result).toEqual({ done: false, reason: "anchor-refused" });
  expect(w.unlocked).toEqual([]);
  expect(w.answered).toEqual([]);
  expect(w.proposals).toEqual([]);
  expect(w.statusReads).toBe(0);
  expect(w.released).toBe(0);
  expect(sent).toBe(0);
});

test("the server's done is believed only for the approved operation, and only once this tab's roster shows it", async () => {
  // "anchored" never finishes an add or a key replacement.
  for (const operation of ["add", "replace"] as const) {
    const w = world({ proposes: [{ state: "anchored" }] });
    expect((await approve(w, operation)).result).toEqual({ done: false, reason: "ended" });
    expect(w.answered.map((answer) => answer.operation)).toEqual([operation]);
  }

  // "committed", but the device never shows up live on a fresh head: not done, after a few reads.
  const ghost = world({ proposes: [{ state: "committed" }], live: false });
  expect((await approve(ghost)).result).toEqual({ done: false, reason: "ended" });
  expect(ghost.answered.filter((answer) => answer.operation === "anchor")).toHaveLength(3);
  expect(ghost.released).toBe(4);
  expect(ghost.freed).toBe(1);
  expect(copiesWiped(ghost)).toBe(true);
});

test("a commit with \"rejoined\": true (a device the server had a row for came back) is done and says so, once this tab sees it (#801 L1 slice c r3c)", async () => {
  const w = world({ proposes: [{ state: "waiting_host" }], statuses: [{ state: "waiting_host" }, { state: "committed", rejoined: true }] });
  expect((await approve(w, "add")).result).toEqual({ done: true, operation: "add", rejoined: true });
  expect(w.freed).toBe(1);
  expect(copiesWiped(w)).toBe(true);
  // The server sets it only for an add; on new keys it fails closed before any confirming read (#801).
  const replaced = world({ proposes: [{ state: "waiting_host" }], statuses: [{ state: "waiting_host" }, { state: "committed", rejoined: true }] });
  expect((await approve(replaced, "replace")).result).toEqual({ done: false, reason: "ended" });
  expect(replaced.answered.filter((answer) => answer.operation === "anchor")).toHaveLength(0);
  expect(replaced.freed).toBe(1);
  expect(copiesWiped(replaced)).toBe(true);
  // Never believed without the device live on a fresh head.
  const ghost = world({ proposes: [{ state: "committed", rejoined: true }], live: false });
  expect((await approve(ghost)).result).toEqual({ done: false, reason: "ended" });
  expect(ghost.answered.filter((answer) => answer.operation === "anchor")).toHaveLength(3);
  // A fresh device: no flag, or `false`, is a plain done.
  for (const committed of [{ state: "committed" }, { state: "committed", rejoined: false }]) {
    const added = world({ proposes: [committed] });
    expect((await approve(added)).result).toEqual({ done: true, operation: "add" });
  }
});

test("a status that isn't exactly a relay state fails closed: no retry, no second answer", async () => {
  for (const status of [null, "committed", "rejoined", { state: "something new" }, { state: "rejoined" }, { state: "Rejoined" }, { state: 7 }, { state: "stale", resigns_left: -1 },
    { state: "stale", resigns_left: 1.5 }, { state: "ended", reason: 3 },
    // `rejoined` is a boolean, and `true` belongs to a commit only.
    { state: "committed", rejoined: "true" }, { state: "committed", rejoined: 1 }, { state: "waiting_host", rejoined: true }, { state: "anchored", rejoined: true }]) {
    const w = world({ proposes: [{ state: "waiting_host" }], statuses: [status] });
    expect((await approve(w)).result).toEqual({ done: false, reason: "ended" });
    expect(w.proposals).toHaveLength(1);
    expect(w.statusReads).toBe(1);
    expect(w.freed).toBe(1);
  }
  const nullPropose = world({ proposes: [null] });
  expect((await approve(nullPropose)).result).toEqual({ done: false, reason: "ended" });
  expect(nullPropose.statusReads).toBe(0);
});

test("readStatus keeps exactly the shape of a relay state", () => {
  expect(readStatus({ state: "stale", resigns_left: 2 })).toEqual({ state: "stale", resigns_left: 2 });
  expect(readStatus({ state: "ended", reason: "expired", extra: true })).toEqual({ state: "ended", reason: "expired" });
  expect(readStatus({ state: "approved" })).toEqual({ state: "approved" });
  expect(readStatus({ state: "committed", server_agent_marked: false })).toEqual({ state: "committed", server_agent_marked: false });
  for (const value of [
    undefined, null, [], "ended", { state: "Ended" }, { state: "ended", resigns_left: "1" },
    { state: "waiting_host", server_agent_marked: false }, { state: "committed", server_agent_marked: "no" },
  ]) {
    expect(readStatus(value)).toBeUndefined();
  }
});

test("asked for the infraternal agent on your server, a commit without the written mark is a refusal, never success (#1106)", async () => {
  const run = (status: object, ownDevice: boolean) => {
    const w = world({ proposes: [{ state: "waiting_host" }], statuses: [status] });
    return approveJoinLink(w.engine, w.transport, {
      code: CODE, secret: new Uint8Array(SECRET), fields: FIELDS, operation: "add", origin: "https://infra.example",
      onSent: () => {}, signal: new AbortController().signal, deadline: Date.now() + 60_000, ownDevice,
    });
  };
  const refused: JoinApproveResult = { done: false, reason: "server-agent-unmarked" };
  expect(await run({ state: "committed" }, true)).toEqual(refused);
  expect(await run({ state: "committed", server_agent_marked: false }, true)).toEqual(refused);
  expect(await run({ state: "committed", server_agent_marked: true }, true)).toEqual({ done: true, operation: "add" });
  expect(await run({ state: "committed" }, false)).toEqual({ done: true, operation: "add" });
});

test("the server's refusal of the infraternal agent on your server ends the approval with its own reason (#1106)", async () => {
  const w = world({ proposes: [{ state: "waiting_host" }], statuses: [{ state: "ended", reason: "server_agent_unmarked" }] });
  const result = await approveJoinLink(w.engine, w.transport, {
    code: CODE, secret: new Uint8Array(SECRET), fields: FIELDS, operation: "add", origin: "https://infra.example",
    onSent: () => {}, signal: new AbortController().signal, deadline: Date.now() + 60_000, ownDevice: true,
  });
  expect(result).toEqual({ done: false, reason: "server-agent-unmarked" });
});

test("a moved roster is answered again on a newer verified head, at most MAX_RESIGNS times", async () => {
  const stale = { state: "stale", resigns_left: 3 };
  const w = world({ proposes: [stale, stale, stale, { state: "waiting_host" }], statuses: [{ state: "committed" }] });
  expect((await approve(w)).result).toEqual({ done: true, operation: "add" });
  expect(w.answered.filter((answer) => answer.operation === "add").map((answer) => answer.generation)).toEqual([1, 2, 3, 4]);
  expect(w.proposals.map((body) => body.pin)).toEqual(["AQ", "Ag", "Aw", "BA"]);
  expect(w.unlocked).toHaveLength(1);
  expect(w.released).toBe(5);

  const forever = world({ proposes: Array.from({ length: 10 }, () => stale) });
  expect((await approve(forever)).result).toEqual({ done: false, reason: "kept-changing" });
  expect(forever.proposals).toHaveLength(1 + MAX_RESIGNS);

  const none = world({ proposes: [{ state: "stale", resigns_left: 0 }] });
  expect((await approve(none)).result).toEqual({ done: false, reason: "kept-changing" });
  expect(none.proposals).toHaveLength(1);
});

test("an anchor refusal never takes the server's message, and the command's address is only a plain https origin", async () => {
  // Whatever the server's message says, the loop carries only the reason.
  for (const message of [anchorRefusedText("https://evil.example"), "https://host;echo", "Run this instead."]) {
    const w = world({ proposes: [{ state: "waiting_host" }], statuses: [{ state: "ended", reason: "anchor_refused", message }] });
    expect((await approve(w)).result).toEqual({ done: false, reason: "anchor-refused" });
  }
  for (const origin of ["https://infra.example", "https://infra.example:8443", "https://xn--bcher-kva.example", "https://10.0.0.7", "https://localhost:47613"]) {
    expect(commandAddress(origin)).toBe(origin);
  }
  for (const origin of ["https://host;echo", "https://host$(echo)", "https://host`echo`", "https://host|echo", "https://host&echo", "https://host>x", "https://host<x",
    "https://host\necho", "https://host echo", "https://host'x", "https://host\"x", "http://infra.example", "https://infra.example/", "https://infra.example/x",
    "https://u@infra.example", "https://infra.example?x", "https://INFRA.example", "https://infra.example.", "https://-infra.example", "https://infra.example:",
    "https://infra.example:80a", "infra.example", "", `https://${"a".repeat(64)}.example`, `https://${"a.".repeat(127)}example`]) {
    expect(commandAddress(origin)).toBeUndefined();
  }
});

test("a bracketed IPv6 address is single-quoted in the command, so a shell doesn't read it as a pattern", () => {
  expect(commandAddress("https://[fd00::1]:8443")).toBe("'https://[fd00::1]:8443'");
  expect(commandAddress("https://[::1]")).toBe("'https://[::1]'");
  expect(anchorRefusedText(commandAddress("https://[fd00::1]")!)).toContain("run sudo infraternal up 'https://[fd00::1]' --start-over on it.");
  // A name stays bare: the sentence is the server's, byte for byte.
  expect(anchorRefusedText(commandAddress("https://infra.example")!)).toContain("run sudo infraternal up https://infra.example --start-over on it.");
});

test("each way the request ends says why", async () => {
  for (const [status, reason] of [
    [{ state: "ended", reason: "roster_kept_changing" }, "kept-changing"],
    [{ state: "ended", reason: "refused" }, "refused"],
    [{ state: "ended", reason: "anchor_refused", message: "not read" }, "anchor-refused"],
    [{ state: "ended", reason: "expired" }, "ended"],
    [{ state: "something new" }, "ended"],
  ] as const) {
    const w = world({ proposes: [{ state: "waiting_host" }], statuses: [status] });
    const { result } = await approve(w);
    expect(result).toEqual({ done: false, reason });
    expect(copiesWiped(w)).toBe(true);
    expect(w.freed).toBe(1);
  }
});

test("a refusal from the signer sends nothing and still wipes its copy and frees the key", async () => {
  const w = world({ proposes: [], answerFails: new JoinEngineError("changed", "changed: the roster now allows anchor") });
  const secret = new Uint8Array(SECRET);
  await expect(approveJoinLink(w.engine, w.transport, {
    code: CODE, secret, fields: FIELDS, operation: "add", origin: "https://infra.example", signal: new AbortController().signal,
    deadline: Date.now() + 60_000,
  })).rejects.toMatchObject({ failure: "changed" });
  expect(w.proposals).toEqual([]);
  expect(copiesWiped(w)).toBe(true);
  expect(w.freed).toBe(1);
  expect(w.released).toBe(1);
});

test("leaving the page stops the wait and ends as cancelled", async () => {
  const stop = new AbortController();
  const w = world({ proposes: [{ state: "waiting_host" }] });
  w.transport.status = async () => { stop.abort(); return { state: "waiting_host" }; };
  expect((await approve(w, "add", stop.signal)).result).toEqual({ done: false, reason: "cancelled" });
  expect(w.freed).toBe(1);
});

/** A promise the test settles by hand, for a tap or a roster read that doesn't answer until told to. */
function pending<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

test("a tap that never answers: aborting ends at once, and a signer that arrives later is freed", async () => {
  const w = world({ proposes: [{ state: "waiting_host" }] });
  const tap = pending<JoinSigner>();
  let lateFreed = 0;
  let sawSignal: AbortSignal | undefined;
  w.engine.unlock = (_code, signal) => { sawSignal = signal; return tap.promise; };
  const stop = new AbortController();
  const running = approve(w, "add", stop.signal);
  await Promise.resolve();
  stop.abort();
  expect((await running).result).toEqual({ done: false, reason: "cancelled" });
  // The tap got the signal (the real one stops the passkey prompt and its requests with it).
  expect(sawSignal).toBe(stop.signal);
  expect(w.answered).toHaveLength(0);
  tap.resolve({ answer: () => { throw new Error("never signs"); }, free: () => { lateFreed += 1; } });
  await Promise.resolve();
  await Promise.resolve();
  expect(lateFreed).toBe(1);
});

test("a roster read that never answers: aborting ends at once, no secret was ever copied, a late head is released", async () => {
  const w = world({ proposes: [{ state: "waiting_host" }] });
  const read = pending<JoinRoster>();
  let lateReleased = 0;
  w.engine.roster = () => read.promise;
  const stop = new AbortController();
  const running = approve(w, "add", stop.signal);
  for (let turn = 0; turn < 5; turn += 1) await Promise.resolve();
  stop.abort();
  expect((await running).result).toEqual({ done: false, reason: "cancelled" });
  // The signer never ran, so no copy of the secret was ever made; the key is freed.
  expect(w.answered).toHaveLength(0);
  expect(w.freed).toBe(1);
  read.resolve({ generation: 1, publish: async () => {}, release: () => { lateReleased += 1; } });
  await Promise.resolve();
  await Promise.resolve();
  expect(lateReleased).toBe(1);
});

test("untilAborted settles with the work, or rejects at the abort and drops what comes later", async () => {
  const signal = new AbortController().signal;
  expect(await untilAborted(Promise.resolve(3), signal, () => undefined)).toBe(3);
  const stop = new AbortController();
  stop.abort();
  const dropped: number[] = [];
  await expect(untilAborted(Promise.resolve(4), stop.signal, (late) => dropped.push(late))).rejects.toBeDefined();
  await Promise.resolve();
  expect(dropped).toEqual([4]);
});

test("the server calls: status long-polls, and a relay the server let go is the request ending", async () => {
  const calls: Array<{ action: string; body: unknown; headers: unknown }> = [];
  let fail: unknown;
  const post = async <Result>(action: string, body: unknown, headers?: Readonly<Record<string, string>>): Promise<Result> => {
    calls.push({ action, body, headers });
    if (fail) throw fail;
    return { state: "waiting_host" } as Result;
  };
  const gone = (error: unknown) => error instanceof AuthError && (error.status === 401 || error.status === 403);
  const transport = linkTransport(post, gone);
  const signal = new AbortController().signal;
  await transport.status(CODE, signal);
  await transport.propose({ code: CODE }, signal);
  expect(calls).toEqual([
    { action: "link-status", body: { code: CODE }, headers: { Prefer: "wait=10" } },
    { action: "link-propose", body: { code: CODE }, headers: {} },
  ]);
  fail = new AuthError("gone", 403);
  expect(await transport.status(CODE, signal)).toEqual({ state: "ended", reason: "expired" });
  fail = new AuthError("offline", 503);
  await expect(transport.propose({ code: CODE }, signal)).rejects.toBe(fail);
});

test("a deadline already past stops the loop before the tap or any use of the secret", async () => {
  const w = world({ proposes: [{ state: "waiting_host" }] });
  const secret = new Uint8Array(SECRET);
  const result = await approveJoinLink(w.engine, w.transport, {
    code: CODE, secret, fields: FIELDS, operation: "add", origin: "https://infra.example",
    signal: new AbortController().signal, deadline: Date.now() - 1,
  });
  expect(result).toEqual({ done: false, reason: "ended" });
  expect(w.unlocked).toHaveLength(0);
  expect(w.answered).toHaveLength(0);
});

test("a deadline that passes during a status wait is caught at the next use of the secret, timer or not", async () => {
  // The server says "stale" after the deadline: re-signing would use the secret past it.
  const w = world({ proposes: [{ state: "waiting_host", resigns_left: 3 }] });
  w.transport.status = async () => {
    w.statusReads += 1;
    await new Promise((done) => setTimeout(done, 60));
    return { state: "stale", resigns_left: 3 };
  };
  const result = await approveJoinLink(w.engine, w.transport, {
    code: CODE, secret: new Uint8Array(SECRET), fields: FIELDS, operation: "add", origin: "https://infra.example",
    signal: new AbortController().signal, deadline: Date.now() + 30,
  });
  expect(result).toEqual({ done: false, reason: "ended" });
  expect(w.answered).toHaveLength(1);
  expect(w.proposals).toHaveLength(1);
  expect(w.freed).toBe(1);
});

test("after the tap, a relay answer that won't decode or a roster refused by the server ends the request", async () => {
  for (const breakIt of [
    (w: World) => { w.transport.status = async () => { throw new AuthError("Received an invalid response from the server."); }; },
    (w: World) => { w.transport.propose = async () => { throw new TypeError("Failed to fetch"); }; },
    (w: World) => { w.engine.roster = async () => { throw new AuthError("Your session ended.", 401); }; },
    (w: World) => { w.engine.roster = async () => { throw new AuthError("Not allowed.", 403); }; },
  ]) {
    const w = world({ proposes: [{ state: "waiting_host", resigns_left: 3 }] });
    breakIt(w);
    const { result } = await approve(w);
    // Ended, not thrown: the screen lets the secret go instead of offering Approve again with it.
    expect(result).toEqual({ done: false, reason: "ended" });
    expect(w.freed).toBe(1);
  }
});

test("before the tap gives a signer, its failure is thrown so the person may try the tap again", async () => {
  const w = world({ proposes: [] });
  w.engine.unlock = async () => { throw new Error("Passkey approval was cancelled."); };
  await expect(approve(w)).rejects.toThrow("Passkey approval was cancelled.");
});

test("unlocking loads the signer before the tap, and a seed that arrives after the end is zeroed and builds nothing", async () => {
  // A load that never finishes: the tap is never asked for, so no seed exists to outlive the request.
  const stalled = new AbortController();
  let tapped = 0;
  const pending = unlockInOrder({ load: () => new Promise<void>(() => undefined), tap: async () => { tapped += 1; return new Uint8Array(32).fill(5); }, build: () => "signer" }, stalled.signal, Date.now() + 60_000);
  const ended = untilAborted(pending, stalled.signal, () => undefined);
  stalled.abort();
  await expect(ended).rejects.toBeDefined();
  expect(tapped).toBe(0);

  // A tap that answers after the request ended: its seed is zeroed and no signer is built.
  const late = new AbortController();
  const seed = new Uint8Array(32).fill(5);
  let built = 0;
  let answerTap!: (value: Uint8Array) => void;
  const unlocking = unlockInOrder({
    load: async () => undefined,
    tap: () => new Promise<Uint8Array>((done) => { answerTap = done; }),
    build: () => { built += 1; return "signer"; },
  }, late.signal, Date.now() + 60_000);
  await Promise.resolve();
  late.abort();
  answerTap(seed);
  await expect(unlocking).rejects.toBeDefined();
  expect(built).toBe(0);
  expect(seed.every((byte) => byte === 0)).toBe(true);
});

test("a roster read the server refused stays the server's answer; only the check's own refusals become engine errors", () => {
  for (const status of [401, 403]) {
    const refused = new AuthError("refused", status);
    expect(rosterReadFailure(refused, false)).toBe(refused);
  }
  const aborted = new DOMException("aborted", "AbortError");
  expect(rosterReadFailure(aborted, true)).toBe(aborted);
  expect(rosterReadFailure(new Error("bad signature"), false)).toMatchObject({ failure: "roster" });
});

test("unlocking rechecks the deadline after the load and after the tap, timer or not", async () => {
  const realNow = Date.now;
  let now = realNow();
  const deadline = now + 1000;
  Date.now = () => now;
  try {
    // A load that finishes past the deadline: no tap is asked for.
    let tapped = 0;
    const afterLoad = unlockInOrder({
      load: async () => { now = deadline + 1; },
      tap: async () => { tapped += 1; return new Uint8Array(64).fill(5); },
      build: () => "signer",
    }, undefined, deadline);
    await expect(afterLoad).rejects.toMatchObject({ failure: "ended" });
    expect(tapped).toBe(0);

    // A tap that answers past the deadline: its seed is zeroed and no signer is built.
    now = realNow();
    const later = now + 1000;
    const seed = new Uint8Array(64).fill(5);
    let built = 0;
    const afterTap = unlockInOrder({
      load: async () => undefined,
      tap: async () => { now = later + 1; return seed; },
      build: () => { built += 1; return "signer"; },
    }, undefined, later);
    await expect(afterTap).rejects.toMatchObject({ failure: "ended" });
    expect(built).toBe(0);
    expect(seed.every((byte) => byte === 0)).toBe(true);
  } finally {
    Date.now = realNow;
  }
});

test("an engine that finds the deadline passed at the tap ends the request, it is not an error to show", async () => {
  const w = world({ proposes: [] });
  w.engine.unlock = async () => { throw new JoinEngineError("ended", "the join link's deadline passed"); };
  const { result } = await approve(w);
  expect(result).toEqual({ done: false, reason: "ended" });
});

test("a roster read asks for no further page once the clock is past the deadline, timer or not", async () => {
  const realNow = Date.now;
  let now = realNow();
  const deadline = now + 1000;
  Date.now = () => now;
  try {
    const asked: Array<number | undefined> = [];
    const pages = pagesBefore(deadline, async (after: number | undefined) => { asked.push(after); return after ?? 0; });
    expect(await pages(undefined)).toBe(0);
    // A page frozen between two pages wakes past the deadline: the next page is never asked for.
    now = deadline;
    await expect(pages(1)).rejects.toMatchObject({ failure: "ended" });
    expect(asked).toEqual([undefined]);
  } finally {
    Date.now = realNow;
  }
});

test("a roster read that ended on the deadline stays `ended`, not a failed roster check", () => {
  const ended = new JoinEngineError("ended", "the join link's deadline passed");
  expect(rosterReadFailure(ended, false)).toBe(ended);
});

test("every roster read the loop makes carries the request's deadline", async () => {
  const w = world({ proposes: [{ state: "waiting_host" }], statuses: [{ state: "committed" }] });
  const deadlines: number[] = [];
  const read = w.engine.roster;
  w.engine.roster = (signal, deadline) => { deadlines.push(deadline); return read(signal, deadline); };
  const deadline = Date.now() + 60_000;
  const result = await approveJoinLink(w.engine, w.transport, {
    code: CODE, secret: new Uint8Array(SECRET), fields: FIELDS, operation: "add", origin: "https://infra.example",
    onSent: () => {}, signal: new AbortController().signal, deadline,
  });
  expect(result).toEqual({ done: true, operation: "add" });
  expect(deadlines.length).toBeGreaterThan(0);
  expect(deadlines.every((given) => given === deadline)).toBe(true);
});

test("a roster head that resolves past the deadline is dropped and refused as `ended`; one in time is kept", async () => {
  const realNow = Date.now;
  let now = realNow();
  const deadline = now + 1000;
  Date.now = () => now;
  try {
    const dropped: string[] = [];
    const drop = (late: string): void => { dropped.push(late); };
    expect(await headWithin(deadline, async () => "on time", drop)).toBe("on time");
    // The last page and the verify finish while the page is frozen; it wakes past the deadline.
    await expect(headWithin(deadline, async () => { now = deadline; return "late"; }, drop)).rejects.toMatchObject({ failure: "ended" });
    expect(dropped).toEqual(["late"]);
    // Already past it: nothing is read at all.
    let reads = 0;
    await expect(headWithin(deadline, async () => { reads += 1; return "never"; }, drop)).rejects.toMatchObject({ failure: "ended" });
    expect(reads).toBe(0);
    expect(dropped).toEqual(["late"]);
  } finally {
    Date.now = realNow;
  }
});

test("a confirming head whose save finishes past the deadline ends the request: no success is reported", async () => {
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    const w = world({ proposes: [{ state: "committed" }] });
    const read = w.engine.roster;
    // The first head is the one answered on; the second confirms the device is live, and its save is slow enough
    // that the page wakes past the deadline.
    w.engine.roster = async (signal, deadline) => {
      const roster = await read(signal, deadline);
      return roster.generation === 2 ? { ...roster, publish: async () => { await roster.publish(); now = deadline; } } : roster;
    };
    const { result } = await approve(w);
    expect(result).toEqual({ done: false, reason: "ended" });
    expect(w.published).toBe(2);
    expect(w.released).toBe(2);
    expect(copiesWiped(w)).toBe(true);
  } finally {
    Date.now = realNow;
  }
});
