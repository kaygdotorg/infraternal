// SPDX-License-Identifier: AGPL-3.0-only
/** The one-time code of a Secrets field against the standard's own test vectors (RFC 6238 appendix B, SHA-1), and the Base32 reader. */
import { expect, test } from "bun:test";
import { base32Bytes, totpCode, totpFromKey, totpRemaining } from "./totp";

/** The RFC's SHA-1 key: the ASCII text "12345678901234567890". */
const RFC_KEY = new TextEncoder().encode("12345678901234567890");

test("codes match RFC 6238 appendix B for SHA-1, eight digits", async () => {
  const vectors: [number, string][] = [
    [59, "94287082"], [1111111109, "07081804"], [1111111111, "14050471"],
    [1234567890, "89005924"], [2000000000, "69279037"], [20000000000, "65353130"],
  ];
  for (const [seconds, code] of vectors) expect(await totpFromKey(RFC_KEY, seconds * 1000, 8)).toBe(code);
});

test("a Base32 setup key reads with any case, spaces, dashes and padding", async () => {
  // GEZDGNBVGY3TQOJQ... is the RFC key in Base32.
  const key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  expect(base32Bytes(key)).toEqual(RFC_KEY);
  expect(base32Bytes("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==")).toEqual(RFC_KEY);
  // Six digits are the last six of the eight-digit vector.
  expect(await totpCode(key, 59_000)).toBe("287082");
});

test("a key that is not Base32 makes no code", async () => {
  expect(base32Bytes("not base32!")).toBeUndefined();
  expect(base32Bytes("")).toBeUndefined();
  expect(await totpCode("0189", 0)).toBeUndefined();
});

test("a key RFC 4648 cannot produce makes no code: padding inside, an impossible length, or stray trailing bits (#830)", async () => {
  // "GE" is the one byte "1" with two zero bits left over; it reads, padded or not.
  expect(base32Bytes("GE")).toEqual(new TextEncoder().encode("1"));
  expect(base32Bytes("GE======")).toEqual(new TextEncoder().encode("1"));
  // "=" belongs only at the end.
  expect(base32Bytes("GEZD=GNBVGY3TQOJQ")).toBeUndefined();
  // 1, 3 or 6 characters past a full group of 8 is no whole number of bytes.
  for (const key of ["GEZDGNBVG", "GEZDGNBVGEZ", "GEZDGNBVGEZDGN"]) expect(base32Bytes(key)).toBeUndefined();
  // "GF" leaves the bits 01 unread: a mistyped key, not a short one.
  expect(base32Bytes("GF")).toBeUndefined();
  expect(await totpCode("GEZDGNBVGY3TQOJ=QGEZDGNBVGY3TQOJQ", 59_000)).toBeUndefined();
});

test("the time left counts down within one 30-second step", () => {
  expect(totpRemaining(0)).toBe(30_000);
  expect(totpRemaining(29_999)).toBe(1);
  expect(totpRemaining(30_000)).toBe(30_000);
});
