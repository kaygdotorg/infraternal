// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for per-terminal browser mesh route labels in Connection Details (#580).
 */
import { describe, expect, test } from "bun:test";
import { formatBrowserMeshReach } from "./browser-peer.on-demand";

describe("per-terminal browser mesh route labels (#580)", () => {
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
});
