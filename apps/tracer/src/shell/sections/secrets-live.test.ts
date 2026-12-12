// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The production Secrets source starts the idle lock (#830, D503): `createLiveSecrets` hands each source it makes to the
 * idle-lock wire exactly once, with the activity target the page gave it, and stops the lock before the source's own dispose.
 *
 * The real source needs a page (`window`, for its `pagehide` lock) and an `indexedDB` for its pins; bun has neither, so this
 * file puts plain stand-ins in place for its own tests and restores the globals as it found them, by descriptor, so a
 * later file in the same process sees no trace (#904).
 */
import { afterAll, beforeAll, expect, test } from "bun:test";
import { createLiveSecrets } from "./secrets-live.on-demand";
import type { LiveVaultSource } from "./secrets-vault-source";

/** The globals this file replaces, as it found them. */
const saved = { window: Object.getOwnPropertyDescriptor(globalThis, "window"), indexedDB: Object.getOwnPropertyDescriptor(globalThis, "indexedDB") };

beforeAll(() => {
  // The source only listens for `pagehide` on the window, and the pins open their database on first use, which these tests
  // never reach.
  Object.defineProperty(globalThis, "window", { value: new EventTarget(), configurable: true, writable: true });
  Object.defineProperty(globalThis, "indexedDB", { value: {}, configurable: true, writable: true });
});

afterAll(() => {
  for (const [name, descriptor] of Object.entries(saved)) {
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else delete (globalThis as Record<string, unknown>)[name];
  }
});

test("createLiveSecrets starts the idle lock once on the source it returns, and dispose stops it first", () => {
  const activity = new EventTarget();
  const order: string[] = [];
  const wired: { source: LiveVaultSource; activity: unknown }[] = [];
  const live = createLiveSecrets({
    accountId: "account-1",
    // No host answers: the source settles on its own and never needs the vault module.
    call: () => Promise.reject(new Error("no host in this test")),
    hosts: () => [],
    activity,
    wire: (source, given) => {
      wired.push({ source, activity: given });
      return () => { order.push("idle lock stopped"); };
    },
  });
  expect(wired.length).toBe(1);
  expect(wired[0]!.source).toBe(live);
  expect(wired[0]!.activity).toBe(activity);
  live.onChange(() => { order.push(`source ${live.status()}`); });
  live.dispose();
  expect(order[0]).toBe("idle lock stopped");
  expect(order.filter((step) => step === "idle lock stopped").length).toBe(1);
});
