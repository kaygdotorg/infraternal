// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for how a web terminal opens its private connection (#580, #893 S7): the roster-only rule, the order of
 * the roster check and the lease, the identity stops, and the per-terminal route labels in Connection Details.
 */
import { describe, expect, test } from "bun:test";
import {
  formatBrowserMeshReach,
  MeshIdentityStop,
  MeshRefused,
  openToHost,
  pinMode,
  type MeshOpenDeps,
  type RosterPinStatus,
} from "./browser-peer.on-demand";
import { NodeIdentityRefusedError, type MeshPeerSocket } from "../../../packages/browser-peer/src/index";
import { RosterRefusedError } from "../../../packages/browser-peer/src/roster";

describe("per-terminal route labels (#580)", () => {
  test("each terminal window says whether it is on the private tunnel, asleep, or not connected yet", () => {
    expect(formatBrowserMeshReach("mesh")).toBe("Mesh peer (WireGuard via relay)");
    expect(formatBrowserMeshReach("sleeping")).toBe("Mesh peer (sleeping while hidden)");
    expect(formatBrowserMeshReach("waiting")).toBe("Not connected privately yet");
    // No label names the server as a terminal path any more.
    for (const path of ["mesh", "sleeping", "waiting", undefined] as const) expect(formatBrowserMeshReach(path)).not.toMatch(/server/i);
  });
});

describe("the key rule (#893, plan r5 §4)", () => {
  test("pinMode is roster-only: a key the server names is never used", () => {
    // Choosing the owner's option (a) is this one constant; this test changes with it, never silently.
    expect(pinMode).toBe("roster-only");
  });
});

/** A device the stand-in roster lists. */
const HOST = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";
/** A device the stand-in roster does not list. */
const OTHER = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
/** The key the stand-in roster lists for {@link HOST}. */
const KEY = new Uint8Array([7, 7, 7]);

/** The 16 bytes of {@link HOST}, as the roster lookup receives them. */
const HOST_BYTES = Uint8Array.from(HOST.replaceAll("-", "").match(/../g)!, (pair) => Number.parseInt(pair, 16));

/** Dependencies that record what ran; `anchor: false` is a browser without an anchor. */
function deps(over: Partial<MeshOpenDeps> & { anchor?: boolean } = {}): MeshOpenDeps & { calls: string[]; status: RosterPinStatus } {
  const calls: string[] = [];
  const status: RosterPinStatus = { last: "off", generation: undefined, lastCheckMs: undefined, adoptCode: async () => false, code: async () => undefined };
  return {
    calls,
    status,
    trustedAnchor: over.trustedAnchor ?? (async () => (over.anchor === false ? undefined : new Uint8Array(108))),
    rosterKey: over.rosterKey ?? (async (_anchor, hostId) => {
      await null; // the roster request is in flight; the answer is recorded when it lands
      calls.push("roster");
      return { generation: 3, nodeIdentity: hostId.every((b, i) => b === HOST_BYTES[i]) ? KEY : undefined };
    }),
    firstPin: over.firstPin ?? (async () => { calls.push("first-pin"); return { nodeHostId: new Uint8Array(16), nodeIdentity: new Uint8Array([9]) }; }),
    // Like the real open: the lease goes out only with a pin in hand.
    open: over.open ?? (async (options) => {
      calls.push("lease");
      calls.push(`open:${[...(options.nodeIdentity ?? [])].join(",")}`);
      return {} as MeshPeerSocket;
    }),
  };
}

describe("roster mode fails closed (#580 JPIN review P1.1, P1.4, D491; #893 plan r6 §2)", () => {
  const signal = new AbortController().signal;

  test("a rostered device opens with the roster's key, checked before the lease, and the status says verified", async () => {
    const d = deps();
    await openToHost(HOST, undefined, signal, d);
    expect(d.calls).toEqual(["roster", "lease", "open:7,7,7"]);
    expect(d.status.last).toBe("verified");
    expect(d.status.lastCheckMs).toBeGreaterThanOrEqual(0);
  });

  test("a device missing from the roster stops with 0 lease calls", async () => {
    const d = deps();
    const error = await openToHost(OTHER, undefined, signal, d).catch((e) => e);
    expect(error).toBeInstanceOf(MeshIdentityStop);
    expect((error as MeshIdentityStop).reason).toBe("unlisted");
    expect(d.calls).toEqual(["roster"]);
    expect(d.status.last).not.toBe("verified");
  });

  test("a refused roster or a failed roster request stops with 0 lease calls", async () => {
    for (const failure of [new RosterRefusedError("tampered", "forged"), new RosterRefusedError("rollback", "older"), new Error("HTTP 500")]) {
      const d = deps({ rosterKey: async () => { throw failure; } });
      const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
      expect(error).toBeInstanceOf(MeshIdentityStop);
      expect((error as MeshIdentityStop).reason).toBe("refused");
      expect(d.calls).toEqual([]);
    }
  });

  test("a cancelled check is a cancellation, not a stop", async () => {
    const abort = new DOMException("hidden", "AbortError");
    const error = await openToHost(HOST, undefined, signal, deps({ rosterKey: async () => { throw abort; } })).catch((e) => e);
    expect(error).toBe(abort);
  });

  test("a device that cannot prove its rostered key stops", async () => {
    const d = deps({ open: async () => { throw new NodeIdentityRefusedError(); } });
    const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
    expect((error as MeshIdentityStop).reason).toBe("proof");
  });

  test("lease naming another device stops with identity refusal", async () => {
    // packages/browser-peer throws NodeIdentityRefusedError when the lease names another device (open-order.test.ts).
    const d = deps({ open: async () => { throw new NodeIdentityRefusedError(); } });
    const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
    expect(error).toBeInstanceOf(MeshIdentityStop);
    expect((error as MeshIdentityStop).reason).toBe("proof");
  });

  test("no anchor: unverified, no first-pin call, no lease call", async () => {
    const d = deps({ anchor: false });
    const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
    expect(error).toBeInstanceOf(MeshRefused);
    expect((error as MeshRefused).reason).toBe("unverified");
    expect(d.calls).toEqual([]);
    expect(d.status.last).toBe("unverified");
  });

  test("withheld sealed copy never falls back to first-pin and shows no \"not checked\" copy", async () => {
    // Sign-in found no `roster_anchor` in the account's wraps, so this fresh browser holds no anchor.
    const d = deps({ anchor: false });
    const error = await openToHost(HOST, "5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11", signal, d).catch((e) => e);
    expect((error as MeshRefused).reason).toBe("unverified");
    expect(d.calls).not.toContain("first-pin");
    expect(d.calls).not.toContain("lease");
    const { unverifiedRefusal } = await import("./terminal-refusal");
    expect(unverifiedRefusal("dev-box").message).not.toMatch(/not checked|check|verif|confirm/i);
  });

  test("anchor lost after full origin wipe refuses: 0 first-pin calls, 0 leases", async () => {
    let anchor: Uint8Array | undefined = new Uint8Array(108);
    const d = deps({ trustedAnchor: async () => anchor });
    await openToHost(HOST, undefined, signal, d);
    expect(d.calls).toEqual(["roster", "lease", "open:7,7,7"]);
    // Site data cleared: IndexedDB is empty and the cached handle is gone (roster-anchor.test.ts covers the store).
    anchor = undefined;
    const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
    expect((error as MeshRefused).reason).toBe("unverified");
    expect(d.calls).toEqual(["roster", "lease", "open:7,7,7"]);
  });

  test("the lease's session reaches the caller", async () => {
    const sessions: string[] = [];
    const d = deps({ open: async (options) => { options.onLeaseSession?.("5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11"); return {} as MeshPeerSocket; } });
    await openToHost(HOST, undefined, signal, d, (id) => sessions.push(id));
    expect(sessions).toEqual(["5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11"]);
  });
});
