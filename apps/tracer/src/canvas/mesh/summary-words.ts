// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The words the mesh view shows about itself: the rows of its summary card, the count beside its label, and the line under each cluster
 * chip. User-facing text calls each computer a "device" (D469 as amended, #955); the code keeps the name `host`.
 *
 * Kept apart from the view so tests can pin the words without building a mesh.
 */

/** "1 device", "3 devices": a count of devices with the noun in the right number. */
export function deviceCount(n: number): string {
  return `${n} device${n === 1 ? "" : "s"}`;
}

/**
 * The summary card's rows as `[label, value]` pairs: how many devices the view holds, how many access rules there are, and how many of
 * those rules reach through another device.
 */
export function meshSummaryRows(devices: number, allowed: number, through: number): [string, string][] {
  return [["Devices", String(devices)], ["Allowed access", String(allowed)], ["Through another device", String(through)]];
}

/** The short count beside the view's label, for example "3 devices, 2 allowed". */
export function meshCountText(devices: number, allowed: number): string {
  return `${deviceCount(devices)}, ${allowed} allowed`;
}

/** The first part of a cluster chip's line: "no devices" for an empty cluster, otherwise the count. */
export function clusterDevicesText(total: number): string {
  return total === 0 ? "no devices" : deviceCount(total);
}
