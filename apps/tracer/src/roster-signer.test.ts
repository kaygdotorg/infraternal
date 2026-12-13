// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Roster signer seed wrap tests (#801 U5, Q5 (c); #926 P2-1 and the orch's salt separation): a
 * wrap is 124 bytes and opens with the same passkey's signer PRF output for the same account and
 * passkey only; the signer PRF input has the documented encoding, is bound to the salt, account and
 * credential, and a wrap whose salt or input equals the passkey's vault input is caught.
 */
import { describe, expect, test } from "bun:test";
import {
  collidesWithVaultInput,
  newSignerSalt,
  newSignerSeed,
  openSignerSeed,
  SEALED_SIGNER_BYTES,
  sealSignerSeed,
  signerPrfInput,
  signerSaltOf,
} from "./roster-signer";

/** The account the wraps are bound to. */
const USER = "0b6c6f86-6a1e-4c8b-9f1e-3f0b8d1c2a11";
/** Another account, whose binding must not open the first account's wrap. */
const OTHER_USER = "5d9e8c7b-6a5f-4e3d-8c2b-1a0f9e8d7c6b";
/** The credential ID of the passkey the wrap is made for ("credential-one"). */
const KEY = "Y3JlZGVudGlhbC1vbmU";
/** Another passkey's credential ID, which must not open that wrap. */
const OTHER_KEY = "Y3JlZGVudGlhbC10d28";

/** Lowercase hex of `bytes`. */
function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

describe("roster signer seed wraps", () => {
  test("a wrap opens only for the same passkey output, account and passkey", async () => {
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const seed = newSignerSeed();
    expect(seed.length).toBe(64);
    const salt = newSignerSalt();
    const sealed = await sealSignerSeed(prf, seed, USER, KEY, salt);
    expect(sealed.length).toBe(SEALED_SIGNER_BYTES);
    expect(SEALED_SIGNER_BYTES).toBe(124);
    expect(signerSaltOf(sealed)).toEqual(salt);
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

  test("two wraps of one seed differ, and a short seed or salt is refused", async () => {
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const seed = newSignerSeed();
    const first = await sealSignerSeed(prf, seed, USER, KEY, newSignerSalt());
    const second = await sealSignerSeed(prf, seed, USER, KEY, newSignerSalt());
    expect(first).not.toEqual(second);
    await expect(sealSignerSeed(prf, seed.slice(1), USER, KEY, newSignerSalt())).rejects.toThrow();
    await expect(sealSignerSeed(prf, seed, USER, KEY, new Uint8Array(31))).rejects.toThrow();
  });

  test("the signer input is SHA-256(label | 0 | salt | account | credential), each part binding", async () => {
    // Computed independently: hashlib.sha256(b"infraternal/roster/signer-prf/v1" + b"\0" + bytes(range(32))
    //   + bytes.fromhex("0b6c6f866a1e4c8b9f1e3f0b8d1c2a11") + b"credential-one").
    const salt = Uint8Array.from({ length: 32 }, (_, index) => index);
    const input = await signerPrfInput(salt, USER, KEY);
    expect(hex(input)).toBe("b3ac669d4e1c015a5ff499adbd18cdb3d53f5402ea8774e98759eb644b6f5cbd");
    const otherSalt = salt.slice();
    otherSalt[0] = 1;
    expect(await signerPrfInput(otherSalt, USER, KEY)).not.toEqual(input);
    expect(await signerPrfInput(salt, OTHER_USER, KEY)).not.toEqual(input);
    expect(await signerPrfInput(salt, USER, OTHER_KEY)).not.toEqual(input);
    await expect(signerPrfInput(new Uint8Array(16), USER, KEY)).rejects.toThrow();
  });

  test("a salt or input equal to the passkey's vault input is caught, by value", async () => {
    const salt = newSignerSalt();
    const input = await signerPrfInput(salt, USER, KEY);
    const vault = crypto.getRandomValues(new Uint8Array(32));
    expect(collidesWithVaultInput(salt, input, [vault])).toBe(false);
    // A server that hands the vault input back as the salt, or asks the signer input as the vault input.
    expect(collidesWithVaultInput(vault.slice(), input, [vault])).toBe(true);
    expect(collidesWithVaultInput(salt, input, [vault, input.slice()])).toBe(true);
    expect(collidesWithVaultInput(salt, input, [])).toBe(false);
  });
});
