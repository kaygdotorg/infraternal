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

/** Standard base64 to bytes. */
const bytes = (text: string): Uint8Array => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** The vector, read once before the tests. */
let vector: Vector;

beforeAll(async () => {
  const wasm = await Bun.file(new URL("../vendor/infraternal_browser_peer_bg.wasm", import.meta.url)).arrayBuffer();
  await initWasm({ module_or_path: wasm });
  vector = await Bun.file(new URL("../../../contracts/vectors/browser-roster/tab-roster-v1.json", import.meta.url)).json();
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
});
