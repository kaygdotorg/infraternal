// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Screen sharing list keeps itself current, so it has no Refresh button (owner, 2026-12-09, #691: "refresh is anti-UX").
 * These tests pin how `Machines` decides to ask again: a failing Mac backs off (2, 4, 8, 16, then every 30 s), a Mac that
 * comes back online is asked at once whatever its backoff, and an answer resets the count.
 */
import { afterEach, beforeEach, expect, test } from "bun:test";
import type { HostEntry } from "../sessions/adapter";
import type { StreamConnection } from "./adapter";
import { Machines, POLL_MS, RETRY_MAX_MS, retryAfter } from "./machines";

/** The globals `Machines` reads (timers on `window`, `document.hidden`), restored after each test. */
const saved = { window: (globalThis as { window?: unknown }).window, document: (globalThis as { document?: unknown }).document };
beforeEach(() => {
  (globalThis as { window?: unknown }).window = globalThis;
  (globalThis as { document?: unknown }).document = { hidden: false, addEventListener() {}, removeEventListener() {} };
});
afterEach(() => {
  (globalThis as { window?: unknown }).window = saved.window;
  (globalThis as { document?: unknown }).document = saved.document;
});

test("retryAfter waits one poll, doubles per failure and stops at the ceiling", () => {
  expect(retryAfter(0)).toBe(0);
  expect([1, 2, 3, 4, 5, 6, 9].map(retryAfter)).toEqual([POLL_MS, 2 * POLL_MS, 4 * POLL_MS, 8 * POLL_MS, RETRY_MAX_MS, RETRY_MAX_MS, RETRY_MAX_MS]);
});

test("a failing Mac is not asked on every poll, and is asked at once when it comes back online", async () => {
  let asks = 0;
  let answer: "fail" | "ok" = "fail";
  const connection = {
    isWelcomed: true,
    onWelcome: () => () => undefined,
    call: (action: string) => {
      if (action !== "desktop.windows") return Promise.reject(new Error("unused"));
      asks++;
      return answer === "fail" ? Promise.reject(new Error("asleep")) : Promise.resolve({ windows: [], screens: [] });
    },
  } as unknown as StreamConnection;
  const mac = { id: "mac", name: "studio", os: "apple", online: true } as HostEntry;
  const hosts: HostEntry[] = [mac];
  const machines = new Machines(connection, () => hosts);
  const settle = (): Promise<void> => new Promise((done) => setTimeout(done, 0));

  machines.refreshAll();
  await settle();
  expect(asks).toBe(1);
  expect(machines.state("mac")).toMatchObject({ status: "error", failures: 1 });
  // A poll right after the failure waits for the backoff.
  machines.refreshAll(POLL_MS - 100);
  await settle();
  expect(asks).toBe(1);

  // Offline: not streamable, so not asked. Back online: asked at once, backoff or not.
  hosts[0] = { ...mac, online: false };
  machines.refreshAll(POLL_MS - 100);
  hosts[0] = mac;
  answer = "ok";
  machines.refreshAll(POLL_MS - 100);
  await settle();
  expect(asks).toBe(2);
  expect(machines.state("mac")).toMatchObject({ status: "ready", failures: 0 });
  machines.dispose();
});
