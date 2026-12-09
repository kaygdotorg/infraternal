// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The owner journey must read what `infraternal up` prints today (#580). J1367b's live relay
 * journey found the shared helper waiting for "Machine key:" and "Service: active", while
 * the CLI prints "Machine key  ..." and "<name> joined the server.", so every Linux join
 * looked like a failure. Run with `bun test scripts/owner-journeys.d/fixtures.test.ts`.
 */
import { expect, test } from "bun:test";
import { JOIN_MACHINE_KEY, JOIN_READY } from "./fixtures";

test("the host key is read from the CLI column, in color, and from the older machine-key forms", () => {
  expect("Code         abcdefghijklmnop\r\nMachine key  G58R 7rfQ bUX9 7CaV\r\n".match(JOIN_MACHINE_KEY)?.[1]).toBe("G58R 7rfQ bUX9 7CaV");
  expect("Machine key: C+R8 qNae yqTD XWT/".match(JOIN_MACHINE_KEY)?.[1]).toBe("C+R8 qNae yqTD XWT/");
  expect("  Code      abcdefghijklmnop\r\n  Host key  G58R 7rfQ bUX9 7CaV\r\n".match(JOIN_MACHINE_KEY)?.[1]).toBe("G58R 7rfQ bUX9 7CaV");
  expect("  \x1b[2mHost key\x1b[0m  G58R 7rfQ bUX9 7CaV\r\n".match(JOIN_MACHINE_KEY)?.[1]).toBe("G58R 7rfQ bUX9 7CaV");
});

test("a finished join is recognised in the current and older wording", () => {
  expect(JOIN_READY.test("j1367-relay-a joined the server.")).toBe(true);
  expect(JOIN_READY.test("This Mac joined the server in user mode and its infraternal agent is running.")).toBe(true);
  expect(JOIN_READY.test("Service: active (infraternal-agent.service)")).toBe(true);
  expect(JOIN_READY.test("Waiting for approval.")).toBe(false);
});
