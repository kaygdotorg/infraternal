// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for per-terminal browser mesh route labels in Connection Details, and for the roster-mode
 * stop rules of a mesh open (#580).
 */
import { describe, expect, test } from "bun:test";
import {
  formatBrowserMeshReach,
  MeshIdentityStop,
  openToHost,
  WakeAttemptGuard,
  type MeshOpenDeps,
  type RosterPinStatus,
} from "./browser-peer.on-demand";
import { NodeIdentityRefusedError, type MeshPeerSocket } from "../../../packages/browser-peer/src/index";
import { RosterRefusedError } from "../../../packages/browser-peer/src/roster";

describe("per-terminal browser mesh route labels and wake guard (#580)", () => {
  test("isolates mesh route label to the terminal window riding the mesh peer", () => {
    const routes: Record<string, "mesh" | "server" | "sleeping"> = {
      "win-mesh-1": "mesh",
      "win-sleep-2": "sleeping",
      "win-fallback-3": "server",
    };

    expect(formatBrowserMeshReach(routes["win-mesh-1"])).toBe("Mesh peer (WireGuard via relay)");
    expect(formatBrowserMeshReach(routes["win-sleep-2"])).toBe("Mesh peer (sleeping while hidden)");
    expect(formatBrowserMeshReach(routes["win-fallback-3"])).toBe("Through this server (mesh fallback)");
    // Another local terminal on /v1/ws is absent from the map and must never be mislabeled as mesh.
    expect(formatBrowserMeshReach(routes["win-local-4"])).toBe("Directly, over this connection");
  });

  test("late wake socket after fallback or hide closes immediately and leaves nothing parked", () => {
    const guard = new WakeAttemptGuard<{ close(code?: number, reason?: string): void }>();
    const attempt = guard.begin();
    expect(attempt.signal.aborted).toBe(false);

    // Fallback to `/v1/ws` (or hide / switch-off) invalidates the in-flight wake attempt.
    guard.invalidate();
    expect(attempt.signal.aborted).toBe(true);

    // Late socket arrives after invalidation -> must close immediately and be rejected.
    const closed: Array<{ code: number | undefined; reason: string | undefined }> = [];
    const lateSocket = {
      close(code?: number, reason?: string) {
        closed.push({ code, reason });
      },
    };
    const accepted = guard.acceptOrClose(attempt.gen, lateSocket, true, "stale wake socket retired");
    expect(accepted).toBe(false);
    expect(closed).toEqual([{ code: 1000, reason: "stale wake socket retired" }]);
  });
});

/** A host the stand-in roster lists. */
const HOST = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";
/** A host the stand-in roster does not list. */
const OTHER = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
/** The key the stand-in roster lists for {@link HOST}. */
const KEY = new Uint8Array([7, 7, 7]);

/** The 16 bytes of {@link HOST}, as the roster lookup receives them. */
const HOST_BYTES = Uint8Array.from(HOST.replaceAll("-", "").match(/../g)!, (pair) => Number.parseInt(pair, 16));

/** Dependencies that record what ran; `anchor: false` switches roster mode off. */
function deps(over: Partial<MeshOpenDeps> & { anchor?: boolean } = {}): MeshOpenDeps & { calls: string[]; status: RosterPinStatus } {
  const calls: string[] = [];
  const status: RosterPinStatus = { last: "off", generation: undefined, lastCheckMs: undefined, adoptCode: async () => false, code: async () => undefined };
  return {
    calls,
    status,
    trustedAnchor: async () => (over.anchor === false ? undefined : new Uint8Array(108)),
    rosterKey: over.rosterKey ?? (async (_anchor, hostId) => {
      await null; // the roster request is in flight; the answer is recorded when it lands
      calls.push("roster");
      return { generation: 3, nodeIdentity: hostId.every((b, i) => b === HOST_BYTES[i]) ? KEY : undefined };
    }),
    firstPin: over.firstPin ?? (async () => { calls.push("first-pin"); return { nodeHostId: new Uint8Array(16), nodeIdentity: new Uint8Array([9]) }; }),
    // Like the real open: the lease would run now, and the relay waits for the pin.
    open: over.open ?? (async (options) => {
      calls.push("lease");
      const pin = options.nodePin ? await options.nodePin : options;
      calls.push(`open:${[...(pin.nodeIdentity ?? [])].join(",")}`);
      return {} as MeshPeerSocket;
    }),
  };
}

describe("roster mode fails closed (#580 JPIN review P1.1, P1.4, D491)", () => {
  const signal = new AbortController().signal;

  test("a rostered host opens with the roster's key and the status says verified", async () => {
    const d = deps();
    await openToHost(HOST, undefined, signal, d);
    // The lease starts before the roster check answers: the check adds no round trip of its own.
    expect(d.calls).toEqual(["lease", "roster", "open:7,7,7"]);
    expect(d.status.last).toBe("verified");
    expect(d.status.lastCheckMs).toBeGreaterThanOrEqual(0);
  });

  test("with an anchor, a host missing from the roster stops without asking the server for a key", async () => {
    const d = deps();
    const error = await openToHost(OTHER, undefined, signal, d).catch((e) => e);
    expect(error).toBeInstanceOf(MeshIdentityStop);
    expect((error as MeshIdentityStop).reason).toBe("unlisted");
    expect(d.calls).toEqual(["lease", "roster"]);
    expect(d.status.last).not.toBe("verified");
  });

  test("a refused roster or a failed roster request stops before the relay; nothing opens with a key", async () => {
    for (const failure of [new RosterRefusedError("tampered", "forged"), new Error("HTTP 500")]) {
      const d = deps({ rosterKey: async () => { throw failure; } });
      const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
      expect(error).toBeInstanceOf(MeshIdentityStop);
      expect((error as MeshIdentityStop).reason).toBe("refused");
      expect(d.calls).toEqual(["lease"]);
    }
  });

  test("a cancelled check is a cancellation, not a stop", async () => {
    const abort = new DOMException("hidden", "AbortError");
    const error = await openToHost(HOST, undefined, signal, deps({ rosterKey: async () => { throw abort; } })).catch((e) => e);
    expect(error).toBe(abort);
  });

  test("a node that cannot prove its rostered key stops", async () => {
    const d = deps({ open: async () => { throw new NodeIdentityRefusedError(); } });
    const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
    expect((error as MeshIdentityStop).reason).toBe("proof");
  });

  test("without an anchor the first key is kept, the status stays off, and a proof failure is an ordinary failure", async () => {
    const refused = new NodeIdentityRefusedError();
    const d = deps({ anchor: false, open: async () => { throw refused; } });
    const error = await openToHost(HOST, undefined, signal, d).catch((e) => e);
    expect(error).toBe(refused);
    expect(d.calls).toEqual(["first-pin"]);
    expect(d.status.last).toBe("off");
    expect(d.status.lastCheckMs).toBeUndefined();
  });
});
