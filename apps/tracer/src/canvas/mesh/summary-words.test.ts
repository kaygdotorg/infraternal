// SPDX-License-Identifier: AGPL-3.0-only
/** Pins the mesh view's words: devices, not hosts (D469 as amended, #955). */
import { describe, expect, test } from "bun:test";
import { clusterDevicesText, deviceCount, meshCountText, meshSummaryRows } from "./summary-words";

describe("mesh summary words", () => {
  test("the summary card counts devices and access that goes through another device", () => {
    expect(meshSummaryRows(3, 2, 1)).toEqual([["Devices", "3"], ["Allowed access", "2"], ["Through another device", "1"]]);
  });

  test("the count beside the label says devices in the right number", () => {
    expect(meshCountText(1, 0)).toBe("1 device, 0 allowed");
    expect(meshCountText(4, 2)).toBe("4 devices, 2 allowed");
  });

  test("a cluster chip says no devices when empty", () => {
    expect(clusterDevicesText(0)).toBe("no devices");
    expect(clusterDevicesText(1)).toBe("1 device");
    expect(clusterDevicesText(5)).toBe("5 devices");
    expect(deviceCount(2)).toBe("2 devices");
  });

  test("no word says host", () => {
    const words = [...meshSummaryRows(2, 1, 1).flat(), meshCountText(2, 1), clusterDevicesText(0), clusterDevicesText(2)].join(" ");
    expect(words).not.toMatch(/\bhosts?\b/i);
  });
});
