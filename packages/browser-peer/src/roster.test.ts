// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Tab roster pin tests against the real WASM build and a signed vector written by
 * crates/infraternal-browser-peer/tests/roster_pin.rs (#580 JPIN, D449).
 */
import { beforeAll, describe, expect, test } from "bun:test";
import initWasm from "../vendor/infraternal_browser_peer";
import {
  ANCHOR_CODE_PREFIX,
  anchorFloor,
  decodeAnchorCode,
  encodeAnchorCode,
  higherAnchor,
  ROSTER_MAX_CHANGES,
  ROSTER_PAGE_CHANGES,
  RosterRefusedError,
  type RosterPage,
  verifyRoster,
} from "./roster";

/** The signed vector: chain 1 adds host A, 2 adds host B, 3 removes host A. */
interface Vector {
  anchor: string;
  genesis: string;
  changes: string[];
  forged_change: string;
  host_a: string;
  host_b: string;
  host_b_identity: string;
}

/**
 * A native checkpoint of the vector's head, pinned under the roster rules v2 and v1, written by
 * crates/infraternal-browser-peer/tests/roster_pin.rs (#951 A4″).
 */
interface CheckpointVector {
  anchor: string;
  generation: number;
  checkpoint: string;
  pin_v2: string;
  pin_v1: string;
}

/** Standard base64 to bytes. */
const bytes = (text: string): Uint8Array => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** The vector, read once before the tests. */
let vector: Vector;
/** The checkpoint vector, read once before the tests. */
let checkpoints: CheckpointVector;

beforeAll(async () => {
  const wasm = await Bun.file(new URL("../vendor/infraternal_browser_peer_bg.wasm", import.meta.url)).arrayBuffer();
  await initWasm({ module_or_path: wasm });
  vector = await Bun.file(new URL("../../../contracts/vectors/browser-roster/tab-roster-v1.json", import.meta.url)).json();
  checkpoints = await Bun.file(new URL("../../../contracts/vectors/browser-roster/tab-roster-checkpoint-v2.json", import.meta.url)).json();
});

/** A server that serves `changes` after the asked generation, with genesis on the first page. */
function server(changes: string[], available = true): (after: number | undefined) => Promise<RosterPage> {
  return async (after) =>
    available
      ? { available, genesis: after === undefined ? vector.genesis : null, changes: changes.slice(after ?? 0) }
      : { available: false };
}

/** The anchor bytes with `floor` written into the last 8 bytes. */
function withFloor(anchor: Uint8Array, floor: number): Uint8Array {
  const copy = anchor.slice();
  new DataView(copy.buffer).setBigUint64(100, BigInt(floor));
  return copy;
}

describe("tab roster pin (#580 JPIN)", () => {
  test("a fresh browser verifies genesis and changes and finds only rostered keys", async () => {
    const roster = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server(vector.changes) });
    expect(roster.generation).toBe(3);
    expect(roster.nodeIdentity(bytes(vector.host_b))).toEqual(bytes(vector.host_b_identity));
    expect(roster.nodeIdentity(bytes(vector.host_a))).toBeUndefined(); // removed at generation 3
    expect(anchorFloor(roster.saved.anchor)).toBe(3);
    roster.release();
  });

  test("a saved copy catches up with an empty page and keeps its generation", async () => {
    const first = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server(vector.changes.slice(0, 2)) });
    expect(first.generation).toBe(2);
    const asked: Array<number | undefined> = [];
    const next = await verifyRoster({
      anchor: first.saved.anchor,
      saved: first.saved,
      fetchPage: async (after) => { asked.push(after); return server(vector.changes)(after); },
    });
    expect(asked).toEqual([2]);
    expect(next.generation).toBe(3);
    first.release();
    next.release();
  });

  test("native and WASM agree on checkpoints: a v2 copy from native opens, a v1 copy is tampered (#951 A4″ P2)", async () => {
    // The WASM build's own checkpoint of the same head is byte for byte the native one, under the same v2 pin.
    const fresh = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server(vector.changes) });
    expect(fresh.saved.checkpoint).toEqual(bytes(checkpoints.checkpoint));
    expect(fresh.saved.pin).toEqual(bytes(checkpoints.pin_v2));
    fresh.release();
    const saved = (pin: string) => ({
      anchor: bytes(checkpoints.anchor),
      checkpoint: bytes(checkpoints.checkpoint),
      pin: bytes(pin),
      generation: checkpoints.generation,
    });
    const opened = await verifyRoster({ anchor: bytes(checkpoints.anchor), saved: saved(checkpoints.pin_v2), fetchPage: server([], false) });
    expect(opened.generation).toBe(3);
    expect(opened.nodeIdentity(bytes(vector.host_b))).toEqual(bytes(vector.host_b_identity));
    opened.release();
    const error = await verifyRoster({ anchor: bytes(checkpoints.anchor), saved: saved(checkpoints.pin_v1), fetchPage: server([], false) }).catch((e) => e);
    expect(error).toBeInstanceOf(RosterRefusedError);
    expect((error as RosterRefusedError).kind).toBe("tampered");
    // The v1 pin still names the head: as `seen`, a replay from genesis reaches it and verifies (#951).
    const replayed = await verifyRoster({ anchor: bytes(vector.anchor), seen: bytes(checkpoints.pin_v1), fetchPage: server(vector.changes) });
    expect(replayed.generation).toBe(3);
    replayed.release();
  });

  test("forged: a change the admins did not sign is refused as tampering", async () => {
    const error = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server([vector.forged_change]) }).catch((e) => e);
    expect(error).toBeInstanceOf(RosterRefusedError);
    expect((error as RosterRefusedError).kind).toBe("tampered");
  });

  test("rollback: a server that withholds the removal is refused below the sealed floor", async () => {
    const sealed = withFloor(bytes(vector.anchor), 3);
    const error = await verifyRoster({ anchor: sealed, fetchPage: server(vector.changes.slice(0, 2)) }).catch((e) => e);
    expect((error as RosterRefusedError).kind).toBe("rollback");
  });

  test("a copy saved under older rules: the replay must reach its exact head, or it is tampering (#951)", async () => {
    const seenAt2 = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server(vector.changes.slice(0, 2)) });
    const seen = seenAt2.saved.pin;
    seenAt2.release();
    // The true history passes through the seen head and verifies past it.
    const replayed = await verifyRoster({ anchor: bytes(vector.anchor), seen, fetchPage: server(vector.changes) });
    expect(replayed.generation).toBe(3);
    replayed.release();
    // Another head at generation 2 (the pin's head digest starts at byte 44) is another history: refused.
    const other = seen.slice();
    other[44] ^= 1;
    const error = await verifyRoster({ anchor: bytes(vector.anchor), seen: other, fetchPage: server(vector.changes) }).catch((e) => e);
    expect(error).toBeInstanceOf(RosterRefusedError);
    expect((error as RosterRefusedError).kind).toBe("tampered");
    // Stopping short of the seen head is a rollback, whatever the anchor's floor.
    const short = await verifyRoster({ anchor: bytes(vector.anchor), seen, fetchPage: server(vector.changes.slice(0, 1)) }).catch((e) => e);
    expect((short as RosterRefusedError).kind).toBe("rollback");
    // A readable saved copy supersedes the old one, which is then not passed on.
    const first = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server(vector.changes) });
    const next = await verifyRoster({ anchor: first.saved.anchor, saved: first.saved, seen: other, fetchPage: server(vector.changes) });
    expect(next.generation).toBe(3);
    first.release();
    next.release();
  });

  test("missing: no saved copy and no roster on the server fails closed", async () => {
    const error = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server([], false) }).catch((e) => e);
    expect((error as RosterRefusedError).kind).toBe("missing");
  });

  test("a saved copy keeps working when the server stops serving the roster", async () => {
    const first = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server(vector.changes) });
    const offline = await verifyRoster({ anchor: first.saved.anchor, saved: first.saved, fetchPage: server([], false) });
    expect(offline.generation).toBe(3);
    expect(offline.nodeIdentity(bytes(vector.host_b))).toEqual(bytes(vector.host_b_identity));
    first.release();
    offline.release();
  });

  test("pin codes round-trip and anchors for another roster never combine", () => {
    const anchor = withFloor(bytes(vector.anchor), 7);
    const code = encodeAnchorCode(anchor);
    expect(code.startsWith(ANCHOR_CODE_PREFIX)).toBe(true);
    expect(decodeAnchorCode(` ${code}\n`)).toEqual(anchor);
    expect(() => decodeAnchorCode("irp1:short")).toThrow(RosterRefusedError);
    expect(higherAnchor(bytes(vector.anchor), anchor)).toEqual(anchor);
    const other = anchor.slice();
    other[10] ^= 1;
    expect(higherAnchor(anchor, other)).toBeUndefined();
  });

  test("a server that pages forever is refused at the change cap without reading more", async () => {
    let pages = 0;
    const endless = async (): Promise<RosterPage> => {
      pages += 1;
      return { available: true, genesis: vector.genesis, changes: Array(ROSTER_PAGE_CHANGES).fill("AA") };
    };
    const error = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: endless }).catch((e) => e);
    expect((error as RosterRefusedError).kind).toBe("malformed");
    expect(pages).toBe(ROSTER_MAX_CHANGES / ROSTER_PAGE_CHANGES + 1);
  });

  test("a page longer than one server page is refused", async () => {
    const long = Array(ROSTER_PAGE_CHANGES + 1).fill(vector.changes[0]);
    const error = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: async () => ({ available: true, genesis: vector.genesis, changes: long }) })
      .catch((e) => e);
    expect((error as RosterRefusedError).kind).toBe("malformed");
  });

  test("a roster past the byte cap is refused", async () => {
    const huge = btoa("x".repeat(3 * 1024 * 1024));
    const error = await verifyRoster({
      anchor: bytes(vector.anchor),
      fetchPage: async () => ({ available: true, genesis: vector.genesis, changes: Array(ROSTER_PAGE_CHANGES).fill(huge) }),
    }).catch((e) => e);
    expect((error as RosterRefusedError).kind).toBe("malformed");
  });

  test("bytes that are not base64 are a malformed refusal, not a stray exception", async () => {
    const error = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: async () => ({ available: true, genesis: "!!not base64!!", changes: [] }) })
      .catch((e) => e);
    expect(error).toBeInstanceOf(RosterRefusedError);
    expect((error as RosterRefusedError).kind).toBe("malformed");
  });

  test("pin codes are strict: one anchor has exactly one code", () => {
    const anchor = withFloor(bytes(vector.anchor), 7);
    const code = encodeAnchorCode(anchor);
    expect(code.length).toBe(149);
    const body = code.slice(ANCHOR_CODE_PREFIX.length);
    expect(() => decodeAnchorCode(`${code}=`)).toThrow(RosterRefusedError);
    expect(() => decodeAnchorCode(`${ANCHOR_CODE_PREFIX}+${body.slice(1)}`)).toThrow(RosterRefusedError);
    expect(() => decodeAnchorCode(`${code}A`)).toThrow(RosterRefusedError);
    const wrongMarker = anchor.slice();
    wrongMarker[0] = 0x58;
    expect(() => encodeAnchorCode(wrongMarker)).toThrow(RosterRefusedError);
    expect(() => anchorFloor(wrongMarker)).toThrow(RosterRefusedError);
    expect(higherAnchor(wrongMarker, wrongMarker)).toBeUndefined();
  });

  test("floors compare as exact 64-bit values, and an unsafe floor is malformed", () => {
    const anchor = bytes(vector.anchor);
    const low = anchor.slice();
    const high = anchor.slice();
    // 2^53 and 2^53 + 1 round to the same number; the exact comparison must still pick the higher.
    new DataView(low.buffer).setBigUint64(100, 2n ** 53n);
    new DataView(high.buffer).setBigUint64(100, 2n ** 53n + 1n);
    expect(higherAnchor(low, high)).toBe(high);
    expect(higherAnchor(high, low)).toBe(high);
    expect(() => anchorFloor(high)).toThrow(RosterRefusedError);
  });

  test("the tab's last roster is reused with no WASM work when nothing changed, and only new changes verify (#580 review P2.7)", async () => {
    const first = await verifyRoster({ anchor: bytes(vector.anchor), fetchPage: server(vector.changes.slice(0, 2)) });
    /** A verifier that must not be built: reuse means no WASM construction at all. */
    class Unused { constructor() { throw new Error("verifier built"); } }
    const asked: Array<number | undefined> = [];
    const same = await verifyRoster({
      anchor: bytes(vector.anchor),
      saved: first.saved,
      current: first,
      fetchPage: async (after) => { asked.push(after); return server(vector.changes.slice(0, 2))(after); },
      RosterPinImpl: Unused as unknown as NonNullable<Parameters<typeof verifyRoster>[0]["RosterPinImpl"]>,
    });
    expect(same).toBe(first);
    expect(asked).toEqual([2]);
    // A raised floor above the tab's roster is not answered from memory.
    const raised = await verifyRoster({ anchor: withFloor(bytes(vector.anchor), 3), saved: first.saved, current: first, fetchPage: server(vector.changes.slice(0, 2)) })
      .catch((e) => e);
    expect((raised as RosterRefusedError).kind).toBe("rollback");
    // A new change verifies on top of the tab's copy.
    const next = await verifyRoster({ anchor: bytes(vector.anchor), saved: first.saved, current: first, fetchPage: server(vector.changes) });
    expect(next).not.toBe(first);
    expect(next.generation).toBe(3);
    first.release();
    next.release();
  });
});
