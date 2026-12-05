// SPDX-License-Identifier: AGPL-3.0-only
/** The key list sorts keys into D370's fixed groups and words them plainly. */
import { expect, test } from "bun:test";
import type { ApiKeyRow } from "../../auth";
import { endsIn, filterChip, filterKeys, groupKeys, keyFacts, scopeWords } from "./keys";

/** A fixed "now" in Unix seconds, so every wording below is exact. */
const NOW = 1_800_000_000;
/** A server key row named `device <id>`, holding `scopes` and ending `left` seconds after `NOW`. */
const key = (id: string, scopes: string[], left: number): ApiKeyRow => ({ id, device: `device ${id}`, scopes, endsAt: NOW + left, hardEndsAt: undefined });

test("scopes read as plain words, and an unknown scope is shown as it is", () => {
  expect(scopeWords(["hosts:read", "terminal:connect"])).toBe("see hosts, open terminals");
  expect(scopeWords(["admin"])).toBe("everything");
  expect(scopeWords(["future:thing"])).toBe("future:thing");
  expect(scopeWords([])).toBe("nothing");
});

test("an end reads as hours, days, now or never", () => {
  expect(endsIn(NOW + 600, NOW)).toBe("in under an hour");
  expect(endsIn(NOW + 3 * 3600, NOW)).toBe("in 3 hours");
  expect(endsIn(NOW + 86_400, NOW)).toBe("in 1 day");
  expect(endsIn(NOW + 28 * 86_400, NOW)).toBe("in 28 days");
  expect(endsIn(NOW - 5, NOW)).toBe("now");
  expect(endsIn(NOW + 30 * 365 * 86_400, NOW)).toBe("never");
});

test("only groups with keys are drawn: Sign-in keys now, Join keys once a key holds hosts:join, never an empty Ended", () => {
  const today = groupKeys([key("a", ["hosts:read"], 86_400), key("b", ["keys:write"], 86_400)], NOW);
  expect(today.map((g) => g.title)).toEqual(["Sign-in keys"]);
  expect(today[0]!.rows.map((r) => r.id)).toEqual(["a", "b"]);
  const later = groupKeys([key("a", ["hosts:read"], 86_400), key("j", ["hosts:join", "hosts:read"], 86_400)], NOW);
  expect(later.map((g) => `${g.title}:${g.rows.map((r) => r.id)}`)).toEqual(["Join keys:j", "Sign-in keys:a"]);
  expect(groupKeys([], NOW)).toEqual([]);
});

test("a key made with no name still has one", () => {
  expect(groupKeys([{ ...key("a", [], 100), device: "" }], NOW)[0]!.rows[0]!.name).toBe("Unnamed key");
});

test("a key shows both its dates (D383): the hard end, and the unused end only when it comes first", () => {
  const forever = groupKeys([{ ...key("a", ["hosts:read"], 10 * 86_400), hardEndsAt: undefined }], NOW)[0]!.rows[0]!;
  expect(keyFacts(forever)).toBe("Access: see hosts\nEnds never\nStops if unused in 10 days");
  const hardFirst = groupKeys([{ ...key("b", ["hosts:read"], 2 * 86_400), hardEndsAt: NOW + 2 * 86_400 }], NOW)[0]!.rows[0]!;
  expect(keyFacts(hardFirst)).toBe("Access: see hosts\nEnds in 2 days");
  const idleFirst = groupKeys([{ ...key("c", ["hosts:read"], 3 * 86_400), hardEndsAt: NOW + 30 * 86_400 }], NOW)[0]!.rows[0]!;
  expect(keyFacts(idleFirst)).toBe("Access: see hosts\nEnds in 30 days\nStops if unused in 3 days");
});

test("the filter turns known words into chips and keeps matching rows only", () => {
  expect(filterChip(" Sign-in Keys ")).toBe("sign-in keys");
  expect(filterChip("laptop")).toBeUndefined();
  const groups = groupKeys([key("a", ["hosts:read"], 86_400), key("j", ["hosts:join"], 86_400), { ...key("t", ["terminal:connect"], 86_400), device: "Claude Code" }], NOW);
  expect(filterKeys(groups, [], "").flatMap((g) => g.rows.map((r) => r.id))).toEqual(["j", "a", "t"]);
  expect(filterKeys(groups, ["open terminals"], "").flatMap((g) => g.rows.map((r) => r.id))).toEqual(["t"]);
  expect(filterKeys(groups, ["join keys"], "").map((g) => g.id)).toEqual(["join"]);
  expect(filterKeys(groups, [], "claude").flatMap((g) => g.rows.map((r) => r.id))).toEqual(["t"]);
  expect(filterKeys(groups, [], "zzz")).toEqual([]);
});
