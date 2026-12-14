// SPDX-License-Identifier: AGPL-3.0-only
/** Which fonts the offline shell keeps, and when the page skips a font it cannot fetch offline (fonts.ts, #1005). */
import { expect, test } from "bun:test";
import { DEFAULT_FONT_ID, DEFAULT_TERMINAL_FONT_ID, FONTS, inOfflineShell, storedCopyMissing } from "./fonts";

test("the offline shell keeps exactly the page font and the default terminal font", () => {
  expect(FONTS.filter(inOfflineShell).map((font) => font.id).sort()).toEqual([DEFAULT_TERMINAL_FONT_ID, DEFAULT_FONT_ID].sort());
  // The page font is the one style.css declares; the rule follows the registry flag, not a second list.
  expect(FONTS.filter((font) => font.declared).map((font) => font.id)).toEqual([DEFAULT_FONT_ID]);
});

/** Absolute face URLs as the page builds them. */
const urls = ["https://infra.example/fonts/hack/roman-400.latin.woff2", "https://infra.example/fonts/hack/roman-700.latin.woff2"];

test("online, a font is always fetched and the cache is never consulted", async () => {
  let asked = 0;
  const match = (): Promise<unknown> => { asked += 1; return Promise.resolve(undefined); };
  expect(await storedCopyMissing(urls, { online: true, match })).toBe(false);
  expect(asked).toBe(0);
});

test("offline, a font is skipped unless every face has a stored copy", async () => {
  const stored = new Set([urls[0]!]);
  const match = (url: string): Promise<unknown> => Promise.resolve(stored.has(url) ? new Response("font") : undefined);
  expect(await storedCopyMissing(urls, { online: false, match })).toBe(true);
  stored.add(urls[1]!);
  expect(await storedCopyMissing(urls, { online: false, match })).toBe(false);
});

test("offline with no Cache Storage, or a lookup that throws, counts as missing", async () => {
  expect(await storedCopyMissing(urls, { online: false })).toBe(true);
  expect(await storedCopyMissing(urls, { online: false, match: () => Promise.reject(new Error("blocked")) })).toBe(true);
});
