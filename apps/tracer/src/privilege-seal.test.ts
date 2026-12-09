// SPDX-License-Identifier: AGPL-3.0-only
/** The browser sealer matches the infraternal agent's pinned format (`privilege_seal.rs`, J415 B7) byte for byte. */
import { expect, spyOn, test } from "bun:test";
import { fromBase64, SealError, sealPassword, toBase64, uuidBytes } from "./privilege-seal";

/** Lowercase hex to bytes. */
const hex = (text: string): Uint8Array => Uint8Array.from({ length: text.length / 2 }, (_, i) => parseInt(text.slice(i * 2, i * 2 + 2), 16));
/** Bytes to lowercase hex. */
const toHex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

// The agent's FIXED_KEYS vector: RFC 7748 §6.1 Alice as the browser's key, Bob as the host's seal key, nonce 00..0b,
// "hunter2" sealed for host 11×16, attempt 22×16, method sudo.
/** RFC 7748 §6.1 Alice's private key, standing in for the browser's one-use key. */
const ALICE_PRIVATE = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
/** Alice's public key, the first 32 bytes after the version byte in the sealed output. */
const ALICE_PUBLIC = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
/** RFC 7748 §6.1 Bob's public key, standing in for the host's seal key. */
const BOB_PUBLIC = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
/** The exact bytes `privilege_seal.rs` produces for this vector (its FIXED_KEYS test). */
const SEALED = "018520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a000102030405060708090a0b7eb96ae140561fc0f6dc52d871df495040f7df36820183";
/** The host, attempt and method the vector is sealed to. */
const BINDING = { host: "11".repeat(16), attempt: "22".repeat(16), method: "sudo" } as const;

test("the fixed-key vector seals to the agent's bytes", async () => {
  const sealed = await sealPassword(toBase64(hex(BOB_PUBLIC)), BINDING, "hunter2", {
    privateKey: hex(ALICE_PRIVATE), publicKey: hex(ALICE_PUBLIC), nonce: hex("000102030405060708090a0b"),
  });
  expect(toHex(fromBase64(sealed))).toBe(SEALED);
});

test("a fresh seal has the version, a new key and nonce, and the agent's size", async () => {
  const one = fromBase64(await sealPassword(toBase64(hex(BOB_PUBLIC)), BINDING, "hunter2"));
  const two = fromBase64(await sealPassword(toBase64(hex(BOB_PUBLIC)), BINDING, "hunter2"));
  expect(one[0]).toBe(1);
  expect(one.length).toBe(1 + 32 + 12 + 7 + 16);
  expect(toHex(one.slice(1, 45))).not.toBe(toHex(two.slice(1, 45)));
});

test("the binding changes the ciphertext; bad input is refused", async () => {
  const fixture = { privateKey: hex(ALICE_PRIVATE), publicKey: hex(ALICE_PUBLIC), nonce: hex("000102030405060708090a0b") };
  const key = toBase64(hex(BOB_PUBLIC));
  const su = await sealPassword(key, { ...BINDING, method: "su" }, "hunter2", fixture);
  expect(toHex(fromBase64(su))).not.toBe(SEALED);
  await expect(sealPassword(key, BINDING, "", fixture)).rejects.toThrow();
  await expect(sealPassword(key, BINDING, "x".repeat(1025), fixture)).rejects.toThrow();
  await expect(sealPassword(toBase64(new Uint8Array(31)), BINDING, "hunter2")).rejects.toThrow();
  expect(() => uuidBytes("not-a-uuid")).toThrow();
  expect(uuidBytes("11111111-1111-1111-1111-111111111111")).toEqual(new Uint8Array(16).fill(0x11));
});

/** The kind of a refused seal, or "other" when something else was thrown. */
const kindOf = async (sealing: Promise<string>): Promise<string> => {
  try { await sealing; return "sealed"; } catch (error) { return error instanceof SealError ? error.kind : "other"; }
};

test("bad input is refused with a reason the caller can word", async () => {
  const key = toBase64(hex(BOB_PUBLIC));
  expect(await kindOf(sealPassword(key, BINDING, ""))).toBe("empty");
  expect(await kindOf(sealPassword(key, BINDING, "x".repeat(1025)))).toBe("too-long");
  expect(await kindOf(sealPassword(key, BINDING, "é".repeat(513)))).toBe("too-long");
  expect(await kindOf(sealPassword(toBase64(new Uint8Array(31)), BINDING, "hunter2"))).toBe("bad-key");
  expect(await kindOf(sealPassword("!!not base64!!", BINDING, "hunter2"))).toBe("bad-key");
  expect(await kindOf(sealPassword(key, { ...BINDING, attempt: "nope" }, "hunter2"))).toBe("bad-binding");
  expect(await kindOf(sealPassword(key, BINDING, "x".repeat(1024)))).toBe("sealed");
});

test("the shared X25519 secret is wiped even when a later WebCrypto step throws", async () => {
  // deriveBits hands back this buffer; the sealer views it in place, so a wipe shows here.
  const kept = new Uint8Array(32).fill(0xaa);
  const subtle = crypto.subtle;
  const realImport = subtle.importKey.bind(subtle);
  const derive = spyOn(subtle, "deriveBits").mockImplementation(async () => kept.buffer);
  const passThrough = realImport as (...args: unknown[]) => Promise<CryptoKey>;
  const importKey = spyOn(subtle, "importKey").mockImplementation(((...args: unknown[]) =>
    args[2] === "HKDF" ? Promise.reject(new Error("HKDF unavailable")) : passThrough(...args)) as typeof subtle.importKey);
  try {
    await expect(sealPassword(toBase64(hex(BOB_PUBLIC)), BINDING, "hunter2")).rejects.toThrow("HKDF unavailable");
    expect([...kept].every((byte) => byte === 0)).toBe(true);
  } finally {
    derive.mockRestore();
    importKey.mockRestore();
  }
});
