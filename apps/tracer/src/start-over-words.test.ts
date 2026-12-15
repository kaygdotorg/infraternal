// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The way out for a device that can't join again as itself is start-over, never a step in Devices (#901 G -r23
 * 8d5d8651ae, #801 L1 slice c r3c, #1008). Nothing in Devices can remove such a device yet, so a sentence that sends
 * the person there is a way out that doesn't work (D545).
 *
 * The web app shows one of these states, the refused anchor, and it carries the server's sentence byte for byte. The
 * start_over and other_server states are printed by `up` and by server init, not drawn by any page here; this guard
 * keeps every page's source from naming Devices as a way out, so a view added for them later can't bring it back.
 */
import { expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { JOIN_ANCHOR_REFUSED_NO_ADDRESS, joinAnchorRefused } from "./device-approval.on-demand";

/** The server's `ANCHOR_REFUSED_TEXT` (#801) for a server at https://infra.example, which the page mirrors. */
const SERVER_ANCHOR_REFUSED = "This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run sudo infraternal up https://infra.example --start-over on it.";

/** Every TypeScript source file under `dir`, tests left out. */
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return name.endsWith(".ts") && !name.endsWith(".test.ts") ? [path] : [];
  });
}

test("the refused anchor says the server's sentence: start over as a new device, no step in Devices", () => {
  expect(joinAnchorRefused("https://infra.example")).toBe(SERVER_ANCHOR_REFUSED);
  expect(joinAnchorRefused("https://infra.example")).not.toContain("Devices");
  // An origin that couldn't stand in a command as it is gives the advice with no command in it (#801).
  for (const origin of ["https://host;echo", "https://host$(echo)", "https://host`echo`"]) {
    expect(joinAnchorRefused(origin)).toBe(JOIN_ANCHOR_REFUSED_NO_ADDRESS);
  }
  expect(JOIN_ANCHOR_REFUSED_NO_ADDRESS).not.toMatch(/sudo|Devices|[;$`|&<>]/);
});

test("no page's source sends the person to Devices to remove a device that can't join again", () => {
  const offenders = sources(import.meta.dir).filter((path) => /Remove it in (that server's )?Devices/.test(readFileSync(path, "utf8")));
  expect(offenders).toEqual([]);
});
