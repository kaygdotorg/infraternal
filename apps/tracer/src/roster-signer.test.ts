// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Roster signer seed wrap tests (#801 U5, Q5 (c)): a wrap is 124 bytes, opens with the same
 * passkey's PRF output for the same account and passkey only, and the session copy is handed out
 * only to its own account and wiped at sign-out.
 */
import { describe, expect, test } from "bun:test";
import {
  forgetSignerSeed,
  heldSignerSeed,
  holdSignerSeed,
  newSignerSeed,
  openSignerSeed,
  SEALED_SIGNER_BYTES,
  sealSignerSeed,
} from "./roster-signer";

/** The account the wraps are bound to. */
const USER = "0b6c6f86-6a1e-4c8b-9f1e-3f0b8d1c2a11";
/** Another account, whose binding must not open the first account's wrap. */
const OTHER_USER = "5d9e8c7b-6a5f-4e3d-8c2b-1a0f9e8d7c6b";
/** The credential ID of the passkey the wrap is made for. */
const KEY = "Y3JlZGVudGlhbC1vbmU";
/** Another passkey's credential ID, which must not open that wrap. */
const OTHER_KEY = "Y3JlZGVudGlhbC10d28";

describe("roster signer seed wraps", () => {
  test("a wrap opens only for the same passkey output, account and passkey", async () => {
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const seed = newSignerSeed();
    expect(seed.length).toBe(64);
    const sealed = await sealSignerSeed(prf, seed, USER, KEY);
    expect(sealed.length).toBe(SEALED_SIGNER_BYTES);
    expect(SEALED_SIGNER_BYTES).toBe(124);
    expect(await openSignerSeed(prf, sealed, USER, KEY)).toEqual(seed);

    const otherPrf = crypto.getRandomValues(new Uint8Array(32));
    await expect(openSignerSeed(otherPrf, sealed, USER, KEY)).rejects.toThrow();
    await expect(openSignerSeed(prf, sealed, OTHER_USER, KEY)).rejects.toThrow();
    await expect(openSignerSeed(prf, sealed, USER, OTHER_KEY)).rejects.toThrow();
    const altered = sealed.slice();
    altered[5] = (altered[5] ?? 0) ^ 1;
    await expect(openSignerSeed(prf, altered, USER, KEY)).rejects.toThrow();
    await expect(openSignerSeed(prf, sealed.slice(1), USER, KEY)).rejects.toThrow();
  });

  test("two wraps of one seed differ, and a short seed is refused", async () => {
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const seed = newSignerSeed();
    const first = await sealSignerSeed(prf, seed, USER, KEY);
    const second = await sealSignerSeed(prf, seed, USER, KEY);
    expect(first).not.toEqual(second);
    await expect(sealSignerSeed(prf, seed.slice(1), USER, KEY)).rejects.toThrow();
  });

  test("the session copy goes only to its account and is wiped at sign-out", () => {
    const seed = newSignerSeed();
    holdSignerSeed(USER, seed);
    seed.fill(0);
    const copy = heldSignerSeed(USER);
    expect(copy?.length).toBe(64);
    expect(copy?.some((byte) => byte !== 0)).toBe(true);
    expect(heldSignerSeed(OTHER_USER)).toBeUndefined();
    forgetSignerSeed();
    expect(heldSignerSeed(USER)).toBeUndefined();
  });
});
