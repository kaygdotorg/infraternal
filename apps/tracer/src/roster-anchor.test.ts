// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Roster anchor storage and sealing tests (#580 JPIN, D449): the sealed copy opens only for its
 * account, anchors for another roster never replace the trusted one, floors only rise, and a
 * sign-in adopts the account's sealed anchor and re-seals a higher local floor.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { RosterRefusedError } from "../../../packages/browser-peer/src/anchor";
import { installFakeIndexedDb } from "../test/fake-indexeddb";

/**
 * The global IndexedDB as this file found it, put back when the file ends. In the gate every test file shares one process,
 * and a double left installed here would be the one a later file's sign-in opens and keeps (#830).
 */
const originalIndexedDb = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
afterAll(() => {
  if (originalIndexedDb) Object.defineProperty(globalThis, "indexedDB", originalIndexedDb);
  else delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
});

/** Requests the module sent to the server, in order. */
const posted: Array<{ action: string; body: unknown }> = [];
/** The real `fetch`, put back after these tests. */
const realFetch = globalThis.fetch;
/** The account the fake server's session belongs to. */
let sessionUser = "alice";

beforeAll(() => {
  // `post` calls `fetch("/auth/<action>")`. The session check answers `sessionUser` and is not
  // recorded; every other call is recorded and answered with `{ok: true}`.
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const action = String(url).replace("/auth/", "");
    const json = (value: unknown) => new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });
    if (action === "session") return json({ user_id: sessionUser });
    posted.push({ action, body: JSON.parse(String(init?.body)) });
    return json({ ok: true });
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; });

/** An anchor for roster `id` (first byte after the marker) with `floor`. */
function anchor(id: number, floor: number): Uint8Array {
  const out = new Uint8Array(108);
  out.set([0x49, 0x52, 0x50, 0x31]);
  out.fill(id, 4, 100);
  new DataView(out.buffer).setBigUint64(100, BigInt(floor));
  return out;
}

/** A well-formed roster checkpoint pin ("IFR2" marker, 172 bytes) whose other bytes are `fill`. */
function pin(fill: number): Uint8Array {
  const out = new Uint8Array(172).fill(fill);
  out.set([0x49, 0x46, 0x52, 0x32]);
  return out;
}

/** An HKDF base from a fixed 32-byte account key, as sign-in makes it. */
function base(byte = 7): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", new Uint8Array(32).fill(byte), "HKDF", false, ["deriveKey"]);
}

/** A fresh copy of the module with an empty database for each test. */
/** Wipes the current fake database, as a site-data clear would. */
let wipe: () => void = () => {};

/** A fresh fake IndexedDB, then the anchor module on it. */
async function load(): Promise<typeof import("./roster-anchor.on-demand")> {
  ({ wipe } = installFakeIndexedDb());
  posted.length = 0;
  sessionUser = "alice";
  return import(`./roster-anchor.on-demand?fresh=${Math.random()}`);
}

describe("roster anchor (#580 JPIN)", () => {
  let roster: typeof import("./roster-anchor.on-demand");
  beforeEach(async () => { roster = await load(); });

  test("a sealed anchor opens only with the same account key and account", async () => {
    const key = await roster.deriveSealKey(await base(), "alice");
    const sealed = await roster.sealAnchor(key, "alice", anchor(1, 5));
    // Base64url without padding, the alphabet the server's auth API decodes: 136 bytes would
    // need "==" in standard base64, which the server refuses.
    expect(sealed).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Buffer.from(sealed, "base64url")).toHaveLength(136);
    // A copy an earlier build stored in standard base64 still opens.
    expect(await roster.unsealAnchor(key, "alice", Buffer.from(sealed, "base64url").toString("base64"))).toEqual(anchor(1, 5));
    expect(await roster.unsealAnchor(key, "alice", sealed)).toEqual(anchor(1, 5));
    await expect(roster.unsealAnchor(key, "bob", sealed)).rejects.toThrow();
    const otherKey = await roster.deriveSealKey(await base(8), "alice");
    await expect(roster.unsealAnchor(otherKey, "alice", sealed)).rejects.toThrow();
  });

  test("floors only rise, and an anchor for another roster never replaces the trusted one", async () => {
    expect(await roster.trustedAnchor()).toBeUndefined();
    expect(await roster.adoptAnchor(anchor(1, 4))).toBe(true);
    expect(await roster.adoptAnchor(anchor(1, 2))).toBe(true);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 4));
    expect(await roster.adoptAnchor(anchor(1, 9))).toBe(true);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 9));
    expect(await roster.adoptAnchor(anchor(2, 50))).toBe(false);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 9));
  });

  test("a pin code from a trusted device becomes the anchor of a browser without one", async () => {
    const other = await load();
    await other.adoptAnchor(anchor(3, 6));
    const code = await other.anchorCode();
    expect(code?.startsWith("irp1:")).toBe(true);
    roster = await load();
    expect(await roster.adoptAnchorCode(code!)).toBe(true);
    expect(await roster.trustedAnchor()).toEqual(anchor(3, 6));
  });

  test("sign-in adopts the account's sealed anchor on a new browser, with no extra step", async () => {
    const key = await roster.deriveSealKey(await base(), "alice");
    const sealed = await roster.sealAnchor(key, "alice", anchor(1, 3));
    await roster.rememberRosterKey(await base(), "alice", sealed);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 3));
    await roster.sealingSettled();
    expect(posted).toEqual([]); // the account already holds this floor
  });

  test("sign-in re-seals a higher local floor, and a verified roster seals its new floor once", async () => {
    await roster.adoptAnchor(anchor(1, 8));
    const key = await roster.deriveSealKey(await base(), "alice");
    await roster.rememberRosterKey(await base(), "alice", await roster.sealAnchor(key, "alice", anchor(1, 3)));
    await roster.sealingSettled();
    expect(posted.map((p) => p.action)).toEqual(["roster-anchor-save"]);
    const sent = (posted[0]!.body as { sealed: string }).sealed;
    expect(await roster.unsealAnchor(key, "alice", sent)).toEqual(anchor(1, 8));

    const saved = { anchor: anchor(1, 10), checkpoint: new Uint8Array([1]), pin: new Uint8Array([2]), generation: 10 };
    await roster.keepVerifiedRoster(saved);
    await roster.keepVerifiedRoster(saved);
    // The barrier: both seals started by the two checks have finished (no fixed wait, #580 review P3.9).
    await roster.sealingSettled();
    expect(posted.map((p) => p.action)).toEqual(["roster-anchor-save", "roster-anchor-save"]);
    expect(await roster.savedRoster()).toEqual(saved);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 10));
  });

  test("a sealed anchor for another roster is neither adopted nor overwritten", async () => {
    await roster.adoptAnchor(anchor(1, 8));
    const key = await roster.deriveSealKey(await base(), "alice");
    await roster.rememberRosterKey(await base(), "alice", await roster.sealAnchor(key, "alice", anchor(2, 3)));
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 8));
    await roster.sealingSettled();
    expect(posted).toEqual([]);
  });

  test("concurrent raises keep the highest floor whatever order they land in (#580 review P2.6)", async () => {
    const results = await Promise.all([roster.adoptAnchor(anchor(1, 9)), roster.adoptAnchor(anchor(1, 4)), roster.adoptAnchor(anchor(1, 7))]);
    expect(results).toEqual([true, true, true]);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 9));
  });

  test("a check that verified an older generation never replaces a newer saved copy (#580 review P2.6)", async () => {
    const newer = { anchor: anchor(1, 10), checkpoint: new Uint8Array([10]), pin: new Uint8Array([10]), generation: 10 };
    const older = { anchor: anchor(1, 7), checkpoint: new Uint8Array([7]), pin: new Uint8Array([7]), generation: 7 };
    await Promise.all([roster.keepVerifiedRoster(newer), roster.keepVerifiedRoster(older)]);
    expect(await roster.savedRoster()).toEqual(newer);
    await roster.keepVerifiedRoster(older);
    expect(await roster.savedRoster()).toEqual(newer);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 10));
  });

  test("a copy saved under older roster rules is not the starting point, but its head binds the replay until a save (#951)", async () => {
    const { createKvStore } = await import("./kv-store");
    const db = createKvStore("infraternal-roster", "roster storage");
    const old = { anchor: anchor(1, 5), checkpoint: new Uint8Array([5]), pin: pin(55), generation: 5 };
    await roster.adoptAnchor(anchor(1, 5));
    await db.write("saved", old);
    // Not the saved copy: the next check replays from genesis under the anchor, whose floor stays 5 ...
    expect(await roster.savedRoster()).toBeUndefined();
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 5));
    // ... and must reach the head the old copy's pin names. Reading it twice keeps it: only a save deletes it.
    expect(await roster.rosterStart(anchor(1, 5))).toEqual({ seen: pin(55) });
    expect(await roster.rosterStart(anchor(1, 5))).toEqual({ seen: pin(55) });
    // An old copy of another roster binds nothing for this one.
    expect(await roster.rosterStart(anchor(2, 5))).toEqual({});
    const replayed = { anchor: anchor(1, 6), checkpoint: new Uint8Array([6]), pin: pin(6), generation: 6 };
    await roster.keepVerifiedRoster(replayed);
    expect(await roster.savedRoster()).toEqual(replayed);
    expect(await db.read("saved")).toBeUndefined();
    expect(await roster.rosterStart(anchor(1, 6))).toEqual({ saved: replayed });
  });

  test("another tab's migration never falls between the two copies' reads: a check starts from one or the other (#951)", async () => {
    const { createKvStore } = await import("./kv-store");
    // Tab B saves the current copy (and deletes the old one) after `delay` turns of the event loop, while tab A reads
    // what its check starts from. Each delay is one interleaving; together they cover every point of A's read.
    for (let delay = 0; delay <= 12; delay += 1) {
      roster = await load();
      const db = createKvStore("infraternal-roster", "roster storage");
      await roster.adoptAnchor(anchor(1, 5));
      await db.write("saved", { anchor: anchor(1, 5), checkpoint: new Uint8Array([5]), pin: pin(55), generation: 5 });
      const migrated = { anchor: anchor(1, 6), checkpoint: new Uint8Array([6]), pin: pin(6), generation: 6 };
      const tabA = roster.rosterStart(anchor(1, 5));
      const tabB = (async () => {
        for (let turn = 0; turn < delay; turn += 1) await new Promise((resolve) => setTimeout(resolve, 0));
        await roster.keepVerifiedRoster(migrated);
      })();
      const [start] = await Promise.all([tabA, tabB]);
      // Never neither: a start with no copy and no seen head would replay on the floor alone, and accept another
      // history of the same length that leaves out a change this browser verified.
      const seenOld = start.seen !== undefined && start.saved === undefined;
      const sawNew = start.saved !== undefined && start.seen === undefined;
      expect({ delay, seenOld, sawNew, either: seenOld || sawNew }).toEqual({ delay, seenOld, sawNew, either: true });
      if (seenOld) expect(start.seen).toEqual(pin(55));
      if (sawNew) expect(start.saved).toEqual(migrated);
    }
  });

  test("a damaged copy from older roster rules is refused, never read as no head (#951)", async () => {
    const { createKvStore } = await import("./kv-store");
    const db = createKvStore("infraternal-roster", "roster storage");
    await roster.adoptAnchor(anchor(1, 5));
    const good = { anchor: anchor(1, 5), checkpoint: new Uint8Array([5]), pin: pin(55), generation: 5 };
    const wrongMarker = pin(55);
    wrongMarker[0] = 0;
    const damaged: unknown[] = [
      { ...good, pin: undefined },
      { ...good, pin: new Uint8Array(12) },
      { ...good, pin: pin(55).slice(1) },
      { ...good, pin: wrongMarker },
      { ...good, pin: Array.from(pin(55)) },
      { ...good, anchor: undefined },
      { ...good, anchor: new Uint8Array(3) },
      "saved",
      null,
    ];
    for (const copy of damaged) {
      await db.write("saved", copy);
      const error = await roster.rosterStart(anchor(1, 5)).catch((e) => e);
      expect(error).toBeInstanceOf(RosterRefusedError);
      expect((error as RosterRefusedError).kind).toBe("malformed");
    }
    // Only a truly absent old copy starts from the floor alone.
    await db.write("saved", good);
    expect(await roster.rosterStart(anchor(1, 5))).toEqual({ seen: pin(55) });
    const { readModifyWrite } = db;
    await readModifyWrite<void>((store) => { store.delete("saved"); });
    expect(await roster.rosterStart(anchor(1, 5))).toEqual({});
  });

  test("a verified copy of another roster than the trusted one is not saved", async () => {
    await roster.adoptAnchor(anchor(1, 3));
    await roster.keepVerifiedRoster({ anchor: anchor(2, 9), checkpoint: new Uint8Array([1]), pin: new Uint8Array([2]), generation: 9 });
    expect(await roster.savedRoster()).toBeUndefined();
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 3));
  });

  test("sign-out forgets the sealing key: nothing is sealed afterwards, and the anchor stays (#580 review P2.5)", async () => {
    await roster.rememberRosterKey(await base(), "alice", undefined);
    await roster.adoptAnchor(anchor(1, 2));
    await roster.forgetRosterKey();
    posted.length = 0;
    await roster.keepVerifiedRoster({ anchor: anchor(1, 6), checkpoint: new Uint8Array([1]), pin: new Uint8Array([2]), generation: 6 });
    await roster.sealingSettled();
    expect(posted).toEqual([]);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 6));
  });

  test("a key left from another account never seals into the signed-in account (#580 review P2.5)", async () => {
    await roster.rememberRosterKey(await base(), "alice", undefined);
    await roster.sealingSettled();
    posted.length = 0;
    sessionUser = "bob";
    await roster.keepVerifiedRoster({ anchor: anchor(1, 6), checkpoint: new Uint8Array([1]), pin: new Uint8Array([2]), generation: 6 });
    await roster.sealingSettled();
    expect(posted).toEqual([]);
  });

  test("anchor lost after full origin wipe: the cached handle is dropped and the anchor reads as missing (#893)", async () => {
    expect(await roster.adoptAnchor(anchor(1, 4))).toBe(true);
    expect(await roster.trustedAnchor()).toEqual(anchor(1, 4));
    wipe();
    expect(await roster.trustedAnchor()).toBeUndefined();
  });

  test("gaining or raising the anchor tells listeners; an unchanged or foreign one does not (#893)", async () => {
    let told = 0;
    const off = roster.onAnchorChanged(() => { told += 1; });
    await roster.adoptAnchor(anchor(1, 4));
    expect(told).toBe(1);
    await roster.adoptAnchor(anchor(1, 4));
    await roster.adoptAnchor(anchor(2, 9));
    expect(told).toBe(1);
    await roster.adoptAnchor(anchor(1, 6));
    expect(told).toBe(2);
    off();
    await roster.adoptAnchor(anchor(1, 8));
    expect(told).toBe(2);
  });
});
