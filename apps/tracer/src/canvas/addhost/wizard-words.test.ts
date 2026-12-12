// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The add window's list speaks of devices, not hosts (D469 as amended 2026-12-11, #955): each discovered computer's status
 * line, as the person reads it beside the computer's name.
 */
import { expect, test } from "bun:test";
import type { DiscoveredHost } from "./service";

/** The page's own matchMedia, put back after the wizard module loads with a stand-in. */
const previous = globalThis.matchMedia;
globalThis.matchMedia = (() => ({ matches: false })) as unknown as typeof matchMedia;
const { statusOf } = await import("./wizard");
if (previous) globalThis.matchMedia = previous;
else Reflect.deleteProperty(globalThis, "matchMedia");

/** A discovered computer with the given reach. */
const found = (reach: DiscoveredHost["reach"]): DiscoveredHost => ({ id: "o2", address: "10.0.0.2", sources: [], ...(reach ? { reach } : {}) });

test("each status says device", () => {
  expect(statusOf(found("ready")).label).toBe("Reached the device");
  expect(statusOf(found("mesh-policy")).label).toBe("Your network rules block this device");
  expect(statusOf(found("unreachable")).label).toBe("This device isn't answering");
  for (const reach of ["ready", "mesh-policy", "unreachable"] as const) expect(statusOf(found(reach)).label).not.toMatch(/host/i);
});
