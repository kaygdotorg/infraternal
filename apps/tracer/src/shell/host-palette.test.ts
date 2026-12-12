// SPDX-License-Identifier: AGPL-3.0-only
/** Pins the words on the palette's device rows: "Remove device: <name>" and the "device, privileged access" hint (D469 as amended, #955). */
import { describe, expect, test } from "bun:test";
import { hostPaletteEntries } from "./host-palette";
import type { HostEntry } from "../canvas/sessions/adapter";
import { REMOVE_DEVICE_LABEL } from "../canvas/host-removal-confirm";

/** One rootless Linux host that is online, so it gets an "Allow full access" row. */
const box: HostEntry = { id: "h1", name: "box", mode: "rootless", online: true };

/** Builds the rows with the removal flow's own short name. */
function rows(label: string | undefined) {
  return hostPaletteEntries({
    sessions: { hosts: () => [box], devices: () => [{ id: "p1", name: "phone", device: true } as HostEntry] },
    removal: { label: () => label, remove: () => {} },
    openShell: () => {},
    openAccess: { canManage: () => true, open: () => {} },
  });
}

describe("host palette words", () => {
  test("the removal rows read Remove device for hosts and phones alike", () => {
    expect(REMOVE_DEVICE_LABEL).toBe("Remove device");
    const labels = rows(REMOVE_DEVICE_LABEL).map((r) => r.label);
    expect(labels).toContain("Remove device: box");
    expect(labels).toContain("Remove device: phone");
  });

  test("the full-access row sits under Devices and its hint never says host", () => {
    const access = rows(REMOVE_DEVICE_LABEL).find((r) => r.label === "Allow full access on box");
    expect(access?.group).toBe("Devices");
    expect(access?.hint).not.toMatch(/\bhosts?\b/i);
  });

  test("no row's group or hint says host", () => {
    for (const r of rows(REMOVE_DEVICE_LABEL)) expect(`${r.group} ${r.hint ?? ""}`).not.toMatch(/\bhosts?\b/i);
  });
});
