// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shape of the codes "Show as QR" draws (D455, D471): the smallest version that holds the text, about 1 KB at most, and
 * the fixed patterns a camera looks for. Whether a phone reads them was checked by decoding the pictures with an independent
 * decoder for every version band (P3 on #691); this test pins the parts that decide it.
 */
import { expect, test } from "bun:test";
import { encodeQr, QR_MAX_BYTES } from "./qr-code.on-demand";

/** The version of a code from its side: 21 modules for version 1, four more for each version after. */
const versionOf = (size: number): number => (size - 17) / 4;

test("the smallest level-L version holds the text", () => {
  // Level L byte capacities (ISO/IEC 18004 table 7): 17 bytes fit version 1, 18 need version 2; 1,091 fit version 23.
  expect(versionOf(encodeQr("a".repeat(17))!.size)).toBe(1);
  expect(versionOf(encodeQr("a".repeat(18))!.size)).toBe(2);
  expect(versionOf(encodeQr("a".repeat(271))!.size)).toBe(10);
  expect(versionOf(encodeQr("a".repeat(QR_MAX_BYTES))!.size)).toBe(23);
});

test("about 1 KB is the limit, and a longer text makes no code", () => {
  expect(QR_MAX_BYTES).toBe(1091);
  expect(encodeQr("a".repeat(QR_MAX_BYTES + 1))).toBeUndefined();
  // Bytes, not characters: four-byte characters fill the code four times as fast.
  expect(encodeQr("😀".repeat(273))).toBeUndefined();
});

test("the three finder squares sit in their corners", () => {
  const { size, dark } = encodeQr("otpauth://totp/Mail?secret=EXAMPLE&period=30&digits=6")!;
  const at = (x: number, y: number): boolean => dark[y * size + x]!;
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]] as const) {
    expect(at(cx, cy)).toBe(true); // the centre
    expect(at(cx + 2, cy)).toBe(false); // the light ring
    expect(at(cx + 3, cy)).toBe(true); // the dark edge
  }
});

test("the same text always makes the same code", () => {
  expect(encodeQr("example-wifi-passphrase")).toEqual(encodeQr("example-wifi-passphrase"));
});
