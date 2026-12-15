// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The join engine's roster read frees each verified head exactly once, also when reads overlap and one ends late
 * (#801 L1 b).
 *
 * Two reads can both start from the cached head. When the second verifies a newer head, the cache moves on; the first
 * still holds the old one as its starting point. If the first then resolves past the deadline with the old head
 * unchanged, its late cleanup must not free a head it only borrowed: the shipped verifier throws on a second free,
 * which would hide the `ended` refusal. These tests drive `rosterReader` with stand-ins for the WebAssembly verifier
 * and the server, and count every release.
 */
import { expect, test } from "bun:test";
import type { SavedRoster, VerifiedRoster, VerifyRosterOptions } from "../../../packages/browser-peer/src/roster";
import { rosterReader } from "./join-engine";

/** An anchor in the `IRP1` form the cache compares (`sameRoster`): marker, then a fixed genesis digest. */
const ANCHOR = (() => {
  const anchor = new Uint8Array(108);
  anchor.set([0x49, 0x52, 0x50, 0x31]);
  return anchor;
})();

/** A stand-in verified head of `generation` that counts its releases. */
function head(generation: number): VerifiedRoster & { releases: number } {
  const saved: SavedRoster = { anchor: ANCHOR, checkpoint: new Uint8Array([generation]), pin: new Uint8Array([generation]), generation };
  const verified = {
    generation,
    saved,
    releases: 0,
    nodeIdentity: () => undefined,
    verifier: () => { throw new Error("not used"); },
    release: () => { verified.releases += 1; },
  };
  return verified as unknown as VerifiedRoster & { releases: number };
}

/** A verify call the test answers by hand, with what it was given. */
interface PendingVerify {
  options: VerifyRosterOptions;
  answer(head: VerifiedRoster): void;
}

/** A reader over stand-ins whose verify calls wait for the test, and the list of those calls. */
function reader(stored?: SavedRoster, save?: (saved: SavedRoster) => Promise<void>) {
  const pending: PendingVerify[] = [];
  const kept: SavedRoster[] = [];
  const read = rosterReader({
    load: async () => {},
    trustedAnchor: async () => ANCHOR,
    savedRoster: async () => stored,
    verify: (options) => new Promise((resolve) => { pending.push({ options, answer: resolve }); }),
    keep: async (saved) => { await save?.(saved); kept.push(saved); },
    fetchPage: async () => ({ available: false }),
  });
  return { read, pending, kept };
}

/** A save the test finishes (or fails) by hand. */
interface PendingSave {
  saved: SavedRoster;
  finish(): void;
  fail(error: Error): void;
}

/** A `keep` whose saves wait for the test, and the list of those saves. */
function slowSaves(): { saves: PendingSave[]; save: (saved: SavedRoster) => Promise<void> } {
  const saves: PendingSave[] = [];
  return { saves, save: (saved) => new Promise((finish, fail) => { saves.push({ saved, finish: () => finish(), fail }); }) };
}

/** Let every queued promise continuation run. */
const settle = (): Promise<void> => new Promise((done) => setTimeout(done, 0));

test("overlapping reads, one ending late on a head the other replaced, free that head exactly once and refuse as `ended`", async () => {
  const realNow = Date.now;
  let now = realNow();
  const deadline = now + 60_000;
  Date.now = () => now;
  try {
    const { read, pending } = reader();
    // A first read caches head H.
    const H = head(1);
    const first = read(undefined, deadline);
    await settle();
    pending.shift()!.answer(H);
    const firstHandle = await first;
    await firstHandle.publish();
    firstHandle.release();
    expect(H.releases).toBe(0);

    // Read A starts from H and waits on the server.
    const a = read(undefined, deadline);
    await settle();
    const aVerify = pending.shift()!;
    expect(aVerify.options.current).toBe(H);

    // Read B also starts from H, verifies a newer head H2, and moves the cache on.
    const b = read(undefined, deadline);
    await settle();
    const H2 = head(2);
    pending.shift()!.answer(H2);
    const bHandle = await b;
    await bHandle.publish();
    // A still holds H: it is not freed under A.
    expect(H.releases).toBe(0);

    // A's server answers only after the deadline, with H unchanged.
    now = deadline + 1;
    aVerify.answer(H);
    await expect(a).rejects.toMatchObject({ failure: "ended" });
    // H is freed once, by A giving its hold back; the late cleanup did not free it again.
    expect(H.releases).toBe(1);

    // H2 is the cache: releasing B's handle keeps it.
    bHandle.release();
    expect(H2.releases).toBe(0);
  } finally {
    Date.now = realNow;
  }
});

test("a read that ends late on a head it made itself frees that head, once", async () => {
  const realNow = Date.now;
  let now = realNow();
  const deadline = now + 60_000;
  Date.now = () => now;
  try {
    const { read, pending } = reader();
    const late = read(undefined, deadline);
    await settle();
    const fresh = head(3);
    now = deadline;
    pending.shift()!.answer(fresh);
    await expect(late).rejects.toMatchObject({ failure: "ended" });
    expect(fresh.releases).toBe(1);
  } finally {
    Date.now = realNow;
  }
});

test("a handle released twice gives its hold back once", async () => {
  const { read, pending } = reader();
  const H = head(1);
  const first = read(undefined, Date.now() + 60_000);
  await settle();
  pending.shift()!.answer(H);
  const handle = await first;
  await handle.publish();
  const second = read(undefined, Date.now() + 60_000);
  await settle();
  const H2 = head(2);
  pending.shift()!.answer(H2);
  const secondHandle = await second;
  await secondHandle.publish();
  secondHandle.release();
  // The cache moved on to H2; H is still held by the first handle.
  expect(H.releases).toBe(0);
  handle.release();
  handle.release();
  expect(H.releases).toBe(1);
});

test("a head read but never published changes nothing kept: the stored checkpoint and the cache stay, and the head is freed", async () => {
  // This browser's stored checkpoint is behind the server's; the device in the link is live and equal on the newer head.
  const stored = head(1).saved;
  const { read, pending, kept } = reader(stored);
  const looked = read(undefined, Date.now() + 60_000);
  await settle();
  expect(pending[0]!.options.saved).toBe(stored);
  const newer = head(2);
  pending.shift()!.answer(newer);
  // The page finds the operation is an anchor and refuses: it releases without publishing.
  (await looked).release();
  expect(kept).toEqual([]);
  expect(newer.releases).toBe(1);
  // The next read starts again from the stored checkpoint, with no cached head.
  const next = read(undefined, Date.now() + 60_000);
  await settle();
  expect(pending[0]!.options.saved).toBe(stored);
  expect(pending[0]!.options.current).toBeUndefined();
  const again = head(2);
  pending.shift()!.answer(again);
  const used = await next;
  // A head the page goes on to use is published: saved once, and cached for the next read.
  await used.publish();
  await used.publish();
  expect(kept).toEqual([again.saved]);
  used.release();
  expect(again.releases).toBe(0);
  const third = read(undefined, Date.now() + 60_000);
  await settle();
  expect(pending[0]!.options.current).toBe(again);
});

test("publishing a head older than the kept one neither saves nor caches it", async () => {
  const { read, pending, kept } = reader();
  const older = read(undefined, Date.now() + 60_000);
  const newer = read(undefined, Date.now() + 60_000);
  await settle();
  const H1 = head(1);
  const H2 = head(2);
  pending.shift()!.answer(H1);
  pending.shift()!.answer(H2);
  const [oldHandle, newHandle] = [await older, await newer];
  await newHandle.publish();
  await oldHandle.publish();
  expect(kept).toEqual([H2.saved]);
  oldHandle.release();
  expect(H1.releases).toBe(1);
  newHandle.release();
  expect(H2.releases).toBe(0);
});

test("overlapping publications run in order, so an older head's slow save never puts it back in the cache", async () => {
  const { saves, save } = slowSaves();
  const { read, pending, kept } = reader(undefined, save);
  const one = read(undefined, Date.now() + 60_000);
  const two = read(undefined, Date.now() + 60_000);
  await settle();
  const H1 = head(1);
  const H2 = head(2);
  pending.shift()!.answer(H1);
  pending.shift()!.answer(H2);
  const [first, second] = [await one, await two];
  const published = Promise.all([first.publish(), second.publish()]);
  // Finish the newest save first each time, as a slow store might.
  for (let round = 0; round < 4 && kept.length < 2; round += 1) {
    await settle();
    while (saves.length) saves.pop()!.finish();
  }
  await published;
  // Both were saved, in order, and the cache is the newer head.
  expect(kept).toEqual([H1.saved, H2.saved]);
  first.release();
  second.release();
  expect(H1.releases).toBe(1);
  expect(H2.releases).toBe(0);
  const next = read(undefined, Date.now() + 60_000);
  await settle();
  expect(pending[0]!.options.current).toBe(H2);
});

test("a head released while its publication is pending is never freed under the save, and is cached alive", async () => {
  const { saves, save } = slowSaves();
  const { read, pending, kept } = reader(undefined, save);
  const one = read(undefined, Date.now() + 60_000);
  await settle();
  const H1 = head(1);
  pending.shift()!.answer(H1);
  const handle = await one;
  const published = handle.publish();
  await settle();
  // The screen lets go while the save is still running: the publication's own hold keeps the head alive.
  handle.release();
  expect(H1.releases).toBe(0);
  saves.shift()!.finish();
  await published;
  expect(kept).toEqual([H1.saved]);
  // It is the cache now, still alive, and the next read starts from it.
  expect(H1.releases).toBe(0);
  read(undefined, Date.now() + 60_000);
  await settle();
  expect(pending[0]!.options.current).toBe(H1);
});

test("a second publish of the same head waits for the first and shares its failure", async () => {
  const { saves, save } = slowSaves();
  const { read, pending, kept } = reader(undefined, save);
  const one = read(undefined, Date.now() + 60_000);
  await settle();
  const H1 = head(1);
  pending.shift()!.answer(H1);
  const handle = await one;
  const outcomes: string[] = [];
  const first = handle.publish().then(() => outcomes.push("first ok"), () => outcomes.push("first failed"));
  const second = handle.publish().then(() => outcomes.push("second ok"), () => outcomes.push("second failed"));
  await settle();
  // Neither caller is told the head is published while its save is still running.
  expect(outcomes).toEqual([]);
  saves.shift()!.fail(new Error("storage full"));
  await Promise.all([first, second]);
  expect(outcomes.sort()).toEqual(["first failed", "second failed"]);
  expect(kept).toEqual([]);
  // Nothing was cached, so the screen's release frees the head, once.
  handle.release();
  expect(H1.releases).toBe(1);
});

test("publishing again after release refuses as `ended`, even when the earlier publication succeeded", async () => {
  const { read, pending, kept } = reader();
  const one = read(undefined, Date.now() + 60_000);
  await settle();
  const H1 = head(1);
  pending.shift()!.answer(H1);
  const handle = await one;
  await handle.publish();
  handle.release();
  await expect(handle.publish()).rejects.toMatchObject({ failure: "ended" });
  // Nothing more was saved, and the cached head is still alive.
  expect(kept).toEqual([H1.saved]);
  expect(H1.releases).toBe(0);
});
