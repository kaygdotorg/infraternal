// SPDX-License-Identifier: AGPL-3.0-only
/** The join link parser against the contract vectors (contracts/vectors/join-link, D498, #801). */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { JOIN_LINK_INCOMPLETE, parseJoinLink, takeJoinLink } from "./join-link";

/** The contract vectors file, read once. */
const vectors = readFileSync(new URL("../../../contracts/vectors/join-link/vectors.txt", import.meta.url), "utf8");

/** The value of a top-level `key=value` line. */
const top = (key: string): string => {
  const line = vectors.split("\n").find((entry) => entry.startsWith(`${key}=`));
  if (line === undefined) throw new Error(`vector ${key}`);
  return line.slice(key.length + 1);
};

/** The `key=value` lines of one `[section]`. */
const section = (name: string): [string, string][] => {
  const lines = vectors.split("\n");
  const start = lines.indexOf(`[${name}]`);
  if (start < 0) throw new Error(`section ${name}`);
  const out: [string, string][] = [];
  for (const line of lines.slice(start + 1)) {
    if (line.startsWith("[")) break;
    if (line === "" || line.startsWith("#")) continue;
    const at = line.indexOf("=");
    out.push([line.slice(0, at), line.slice(at + 1)]);
  }
  return out;
};

/** Lowercase hex of `bytes`. */
const hex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

/** The vectors' server origin. */
const origin = top("origin");

test("the vector link parses to its user code and secret bytes", () => {
  const link = parseJoinLink(top("link"), origin);
  if ("error" in link) throw new Error(link.error);
  expect(link.userCode).toBe(top("user_code"));
  expect(link.secret).toBeInstanceOf(Uint8Array);
  expect(hex(link.secret)).toBe(top("secret"));
});

test("every refused link in the vectors is refused", () => {
  const refused = section("refused_links");
  expect(refused.length).toBe(22);
  for (const [key, link] of refused) {
    expect(key).toBe("refuse");
    expect(parseJoinLink(link, origin)).toEqual({ error: JOIN_LINK_INCOMPLETE });
  }
});

test("the link is taken from the address bar and the address becomes the origin", () => {
  const url = new URL(top("link"));
  const calls: string[] = [];
  const history = { state: { keep: 1 }, replaceState: (_state: unknown, _unused: string, to?: string | URL | null) => calls.push(String(to)) };
  const read = takeJoinLink(url, history);
  expect(read !== undefined && "secret" in read && hex(read.secret) === top("secret")).toBe(true);
  expect(calls).toEqual([`${origin}/`]);
});

test("a refused join fragment is still cleared, and a page without one is left alone", () => {
  const calls: string[] = [];
  const history = { state: null, replaceState: (_state: unknown, _unused: string, to?: string | URL | null) => calls.push(String(to)) };
  expect(takeJoinLink(new URL(`${origin}/#join=AbCdEfGhIjKlMnOp`), history)).toEqual({ error: JOIN_LINK_INCOMPLETE });
  expect(takeJoinLink(new URL(`${origin}/#K=abc`), history)).toEqual({ error: JOIN_LINK_INCOMPLETE });
  expect(calls).toEqual([`${origin}/`, `${origin}/`]);
  expect(takeJoinLink(new URL(`${origin}/?mock=1#top`), history)).toBeUndefined();
  expect(calls.length).toBe(2);
});
