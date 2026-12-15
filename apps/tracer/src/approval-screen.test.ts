// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The owner of a host's join-link secret (`approval-screen.ts`): one synchronous take while it waits, and every way it
 * ends (deadline, page put away, session reset) zeroes the bytes and says why (#801).
 */
import { beforeAll, expect, test } from "bun:test";
import { endShowingApproval, holdApprovalScreen, leaveDeviceApproval, ownJoinLink, releaseApprovalScreen } from "./approval-screen";

beforeAll(() => {
  // The module listens on `window` and `document`; a bare event target stands in for the page's document.
  if (typeof (globalThis as { document?: unknown }).document === "undefined") {
    (globalThis as { document?: unknown }).document = new EventTarget();
  }
});

/** A fresh stand-in secret: 32 bytes, none zero. */
const secret = (): Uint8Array => new Uint8Array(32).fill(7);
/** True when every byte was zeroed. */
const zeroed = (bytes: Uint8Array): boolean => bytes.every((byte) => byte === 0);

test("a waiting link hands its secret over once, with its deadline, and then stops watching", () => {
  const bytes = secret();
  const deadline = Date.now() + 60_000;
  const owned = ownJoinLink("AbCdEfGhIjKlMnOp", bytes, deadline);
  const taken = owned.take();
  expect(taken).toEqual({ secret: bytes, deadline });
  expect(owned.take()).toBeUndefined();
  // Taken bytes belong to the taker: a later reset or pagehide no longer zeroes them here.
  leaveDeviceApproval();
  dispatchEvent(new Event("pagehide"));
  expect(zeroed(bytes)).toBe(false);
  expect(owned.ended).toBeUndefined();
});

test("a session reset ends every waiting link, zeroes it, and says so", () => {
  const first = secret(), second = secret();
  const a = ownJoinLink("AbCdEfGhIjKlMnOp", first, Date.now() + 60_000);
  const b = ownJoinLink("QrStUvWxYz012345", second, Date.now() + 60_000);
  const told: string[] = [];
  a.onEnd((why) => told.push(why));
  leaveDeviceApproval();
  expect(zeroed(first) && zeroed(second)).toBe(true);
  expect([a.ended, b.ended]).toEqual(["session", "session"]);
  expect(told).toEqual(["session"]);
  expect(a.take()).toBeUndefined();
});

test("the page put away ends a waiting link in the same task", () => {
  const bytes = secret();
  const owned = ownJoinLink("AbCdEfGhIjKlMnOp", bytes, Date.now() + 60_000);
  dispatchEvent(new Event("pagehide"));
  expect(owned.ended).toBe("pagehide");
  expect(zeroed(bytes)).toBe(true);
  expect(owned.take()).toBeUndefined();
});

test("a take past the deadline refuses even when no timer ran", () => {
  const bytes = secret();
  const owned = ownJoinLink("AbCdEfGhIjKlMnOp", bytes, Date.now() - 1);
  expect(owned.take()).toBeUndefined();
  expect(owned.ended).toBe("expired");
  expect(zeroed(bytes)).toBe(true);
});

test("a reset ends the showing screen quietly; a new screen ends only the screen", () => {
  let screens = 0;
  const quiet = (): void => { screens += 1; };
  holdApprovalScreen(quiet);
  const bytes = secret();
  const owned = ownJoinLink("AbCdEfGhIjKlMnOp", bytes, Date.now() + 60_000);
  endShowingApproval();
  expect(screens).toBe(1);
  expect(owned.ended).toBeUndefined();
  holdApprovalScreen(quiet);
  releaseApprovalScreen(quiet);
  leaveDeviceApproval();
  expect(screens).toBe(1);
  expect(owned.ended).toBe("session");
});
