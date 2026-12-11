// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Console list's "New terminal" row is dimmed, with its reason, while the device has no private path this browser
 * can use (#893, D422, D491): "not yet" (the server's own device always) and `unverified`. A passing failure keeps it
 * enabled. Matches the iOS Console (jno-srv-term-apps 3798aca8ed).
 */
import { expect, test } from "bun:test";
import { newTerminalItem } from "./console-targets";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** The device whose row is checked. */
const HOST = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";

test("New terminal is dimmed with its reason for not-yet and unverified, and enabled otherwise", () => {
  expect(newTerminalItem({ id: HOST, name: "studio" })).toEqual({ id: `new:${HOST}`, title: "New terminal", icon: expect.any(String) });
  expect(newTerminalItem({ id: HOST, name: "studio", privatePath: "not-yet" })).toMatchObject({ disabled: true, detail: "Can't open private terminals yet" });
  expect(newTerminalItem({ id: HOST, name: "studio", privatePath: "unverified" })).toMatchObject({ disabled: true, detail: "Can't open terminals in this browser yet" });
});

test("the list draws a dimmed row with the shared disabled colour, and the server's own device is not yet outside a preview", () => {
  const list = readFileSync(join(import.meta.dir, "../../../../../packages/ui/src/grouped-list.ts"), "utf8");
  expect(list).toContain('if (item.disabled) leaf.setAttribute("aria-disabled", "true");');
  const css = readFileSync(join(import.meta.dir, "../../../../../packages/ui/shell.css"), "utf8");
  expect(css).toContain('.ui-grouped-leaf[aria-disabled="true"] { color: var(--ui-disabled-text); cursor: default; }');
  const live = readFileSync(join(import.meta.dir, "../../canvas/sessions/live.ts"), "utf8");
  expect(live).toContain('{ id: "embedded", name: host.name, ...(ownDevicePrivate ? {} : { privatePath: "not-yet" as const })');
  // Only a preview build against the test double clears it: the flag is assigned twice in the file, `false` where it is
  // declared and `true` inside the block behind the preview constant, which ends at the first line closing it.
  expect(live.match(/\bownDevicePrivate\s*=(?!=)/g)).toHaveLength(2);
  expect(live).toContain("let ownDevicePrivate = false;");
  const guard = live.indexOf("if (typeof __CLUSTERS_PREVIEW__ !== \"undefined\" && __CLUSTERS_PREVIEW__ && ownDeviceProbe) {");
  expect(guard).toBeGreaterThan(-1);
  const block = live.slice(guard, live.indexOf("\n  }\n", guard));
  expect(block).toContain("ownDevicePrivate = true;");
});
