// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for per-terminal browser mesh route labels in Connection Details (#580).
 */
import { describe, expect, test } from "bun:test";
import { formatBrowserMeshReach, WakeAttemptGuard } from "./browser-peer.on-demand";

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
