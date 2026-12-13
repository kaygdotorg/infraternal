// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Status row's words while typing holds an update back, and after the hold ran out (D251 as amended 2026-12-12, "Cap + notice",
 * #935). The server lets typing defer an automatic update for at most 30 minutes from the first deferral; these words tell the person
 * that it waits for them, for how long at most, and afterwards why it installed while they typed.
 */
import { expect, test } from "bun:test";
import { TYPING_CAP_MINUTES } from "./source";
import { statusLine } from "./words";

/** One minute in milliseconds, the unit the Status row counts in. */
const minute = 60_000;

test("a ready update held by typing says it waits for a pause, and the latest it installs", () => {
  const now = 1_800_000_000_000;
  const line = statusLine({ kind: "ready", version: "0.6.0", heldSince: now - 12 * minute }, 5, true, now);
  expect(line.value).toBe("Update waiting until you stop typing");
  expect(line.mark).toBe("warn");
  expect(line.detail).toBe("0.6.0 installs once nobody has typed for 5 min, or in 18 min at the latest.");
});

test("the minutes left round up and never reach zero", () => {
  const now = 1_800_000_000_000;
  const almost = statusLine({ kind: "ready", version: "0.6.0", heldSince: now - TYPING_CAP_MINUTES * minute + 10_000 }, 5, true, now);
  expect(almost.detail).toContain("or in 1 min at the latest.");
  const late = statusLine({ kind: "ready", version: "0.6.0", heldSince: now - 2 * TYPING_CAP_MINUTES * minute }, 5, true, now);
  expect(late.detail).toContain("or in 1 min at the latest.");
});

test("a held update with automatic updates off keeps the Update now line, since nothing installs by itself", () => {
  const line = statusLine({ kind: "ready", version: "0.6.0", heldSince: 0 }, 5, false, 1);
  expect(line.value).toBe("0.6.0 is ready");
  expect(line.detail).toBe("It installs when you choose Update now.");
});

test("a ready update nobody holds keeps its usual line", () => {
  const line = statusLine({ kind: "ready", version: "0.6.0" }, 5, true, 1);
  expect(line.value).toBe("0.6.0 is ready");
  expect(line.detail).toBe("It installs when nobody has typed for 5 min, or now if you choose.");
});

test("an update that installed while someone typed says why, once it runs", () => {
  const line = statusLine({ kind: "current", installedWhileTyping: "0.6.0" }, 5);
  expect(line.value).toBe("Up to date");
  expect(line.mark).toBe("ok");
  expect(line.detail).toBe("0.6.0 installed while someone was typing, after waiting 30 min for a pause.");
  expect(statusLine({ kind: "current" }, 5).detail).toBeUndefined();
});
