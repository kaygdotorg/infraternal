// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's database fails closed when another context blocks its open, and its handles give way to a newer
 * version (#830 Neon P3-1, docs/design/extension-auth.md Appendix C).
 */
import { afterEach, expect, jest, test } from "bun:test";
import { installFakeIndexedDb } from "../../tracer/test/fake-indexeddb";
import { OPEN_BLOCKED_MS, transaction } from "./extension-db";

afterEach(() => { jest.useRealTimers(); });

/** Lets pending timers of length 0 and their promise callbacks run under fake timers. */
async function turn(): Promise<void> {
  for (let step = 0; step < 5; step++) {
    jest.advanceTimersByTime(0);
    await Promise.resolve();
  }
}

test("an open blocked by an older version rejects after the deadline instead of hanging (#830 Neon P3-1)", async () => {
  jest.useFakeTimers();
  const db = installFakeIndexedDb();
  db.blockOpen(true);
  let outcome = "pending";
  void transaction("settings", "readonly", (store) => store.get("deployment"))
    .then(() => { outcome = "read"; }, (error: DOMException) => { outcome = error.name; });
  await turn();
  // Halfway, it is still waiting for the older version to close (the fake clock is not exact at the boundary).
  jest.advanceTimersByTime(OPEN_BLOCKED_MS / 2);
  await turn();
  expect(outcome).toBe("pending");
  jest.advanceTimersByTime(OPEN_BLOCKED_MS);
  await turn();
  expect(outcome).toBe("TimeoutError");
  // The open that finishes after the deadline is closed again, never used.
  const before = db.closes();
  db.blockOpen(false);
  await turn();
  expect(db.closes()).toBe(before + 1);
});

test("an open that unblocks in time succeeds and its deadline is cleared (#830 Neon P3-1)", async () => {
  jest.useFakeTimers();
  const db = installFakeIndexedDb();
  db.blockOpen(true);
  let outcome = "pending";
  void transaction("settings", "readonly", (store) => store.get("deployment"))
    .then(() => { outcome = "read"; }, (error: DOMException) => { outcome = error.name; });
  await turn();
  db.blockOpen(false);
  await turn();
  expect(outcome).toBe("read");
  jest.advanceTimersByTime(OPEN_BLOCKED_MS * 2);
  await turn();
  expect(outcome).toBe("read");
});

test("a handle closes itself when another context asks for a newer version (#830 Neon P3-1)", async () => {
  const db = installFakeIndexedDb();
  const reading = transaction("settings", "readonly", (store) => store.get("deployment"));
  // Wait until the open succeeded and the transaction is running, then another context upgrades.
  await new Promise((resolve) => setTimeout(resolve, 0));
  const before = db.closes();
  db.fireVersionChange();
  expect(db.closes()).toBe(before + 1);
  await reading;
});
