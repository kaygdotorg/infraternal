// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The words for an owner's approval of the infraternal agent on your server that the server refused (#1106). The
 * server adds the device together with that mark or not at all, so the page says the device wasn't added and how to
 * try again, and no page keeps the old "added, but not as the infraternal agent on your server" note.
 */
import { expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { approveFailureText } from "./device-approval.on-demand";

/** Every TypeScript source file under `dir`, tests left out. */
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return name.endsWith(".ts") && !name.endsWith(".test.ts") ? [path] : [];
  });
}

test("a refused infraternal agent on your server says the device wasn't added and how to try again", () => {
  expect(approveFailureText("server-agent-unmarked", "srv-01")).toBe(
    "srv-01 wasn't added, because it couldn't be made the infraternal agent on your server. Run infraternal up again on the device to try again.",
  );
});

test("no page keeps the note for a device added without the infraternal-agent-on-your-server mark", () => {
  const offenders = sources(import.meta.dir).filter((path) => /added, but not as the infraternal agent|serverAgentSkipped|server-agent-skipped/.test(readFileSync(path, "utf8")));
  expect(offenders).toEqual([]);
});
