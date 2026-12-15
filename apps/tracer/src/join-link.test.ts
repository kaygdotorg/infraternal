// SPDX-License-Identifier: AGPL-3.0-only
/** The join link parser against the contract vectors (contracts/vectors/join-link, D498, #801). */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { JOIN_LINK_INCOMPLETE, JOIN_LINK_NOT_CLEARED, joinFragmentKind, parseJoinLink, discardJoinFragment, takeJoinLink, takeStrictJoinFragment } from "./join-link";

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

test("a link the address bar won't give up is refused, and its secret is zeroed first (#901 G4 review P2-3)", () => {
  const history = { state: null, replaceState: () => { throw new DOMException("refused", "SecurityError"); } };
  // Catch the secret's bytes as the parser makes them, to see that they end as zeros.
  const made: Uint8Array[] = [];
  const Real = Uint8Array;
  const spy = class extends Real { constructor(...args: ConstructorParameters<typeof Uint8Array>) { super(...args); if (this.length === 32) made.push(this); } };
  globalThis.Uint8Array = spy as typeof Uint8Array;
  let read: ReturnType<typeof takeJoinLink>;
  try {
    read = takeJoinLink(new URL(top("link")), history);
  } finally {
    globalThis.Uint8Array = Real;
  }
  expect(read).toEqual({ error: JOIN_LINK_NOT_CLEARED });
  expect(made.length).toBeGreaterThan(0);
  for (const bytes of made) expect(bytes.every((byte) => byte === 0)).toBe(true);
});

test("a join link is taken only over https, whatever the page's own origin is (contract §3)", () => {
  const link = top("link");
  const plain = link.replace("https://", "http://");
  const plainOrigin = origin.replace("https://", "http://");
  // The same server over plain http: refused even when the page itself is served from that http origin.
  expect(parseJoinLink(plain, plainOrigin)).toEqual({ error: JOIN_LINK_INCOMPLETE });
  expect(parseJoinLink(link, plainOrigin)).toEqual({ error: JOIN_LINK_INCOMPLETE });
  expect(parseJoinLink(plain, origin)).toEqual({ error: JOIN_LINK_INCOMPLETE });
  expect("secret" in parseJoinLink(link, origin)).toBe(true);
});


test("only the exact older fragments reach the older reader; encoded or extra approval names are read strictly", () => {
  const code = "AbCdEfGhIjKlMnOp";
  const key = "S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tA";
  for (const hash of ["", "#", "#top", "#section=2&x=1", "#push=abc;x=1", "#top%zz", "#move-handoff=abc", "#note=50%2525", `#top=${"a".repeat(4090)}`, "#\uff54\uff4f\uff50"]) expect(joinFragmentKind(hash)).toBe("none");
  for (const hash of [`#join=${code}`, `#waiting=${key}`, `#join=${code}&join=${code}`, `#waiting=a&join=${code}`]) {
    expect(joinFragmentKind(hash)).toBe("legacy");
  }
  for (const hash of [
    `#join=${code}&k=${key}`,
    `#join=${code}&%6b=${key}`,
    `#join=${code}&%6B=${key}`,
    `#join=${code}&K=${key}`,
    `#%6aoin=${code}`,
    `#JOIN=${code}`,
    `#join=${code}&top`,
    `#top&join=${code}`,
    `#join=${code}%26k%3D${key}`,
    `#waiting=a&%6b=${key}`,
    `#join=${code}&%zz=1`,
    // A leading `?`, which a form decoder strips, or `+` and other non-letters around a name (#801).
    "#?join=abcdefghijklmnop&extra=x",
    `#?join=${code}`,
    `#?waiting=a`,
    `#join=${code}&?k=${key}`,
    `#join=${code}&+k=${key}`,
    `#%3Fjoin=${code}`,
    // Decoded twice, `;` as the separator, and full-width letters (#801).
    "#%256aoin=a&%256b=b",
    "#%25256b=b",
    "#x=y;join=a;k=b",
    "#\uff2a\uff2f\uff29\uff2e=a&\uff4b=b",
    "#%EF%BC%AA%EF%BC%AF%EF%BC%A9%EF%BC%AE=a&%EF%BD%8B=b",
    `#x%26k%3D${key}`,
    // Nested deeper than the decoder looks: counted as an approval, never as nothing.
    "#%252525256b=b",
    // A full-width `％` that NFKC turns into an escape, and an invalid byte beside a valid name (#801).
    `#\uff056aoin=abcdefghijklmnop&\uff056b=${key}`,
    `#%FF%EF%BD%8B=${key}`,
    "#x=%FF",
    // Longer than the classifier decodes: strict without a look inside.
    `#top=${"a".repeat(4096)}`,
  ]) {
    expect(joinFragmentKind(hash)).toBe("strict");
  }
});

test("every strict fragment leaves the address bar through one path, and a refused one is cleared too", () => {
  const code = "AbCdEfGhIjKlMnOp";
  const calls: string[] = [];
  const history = { state: null, replaceState: (_state: unknown, _unused: string, to?: string | URL | null) => calls.push(String(to)) };
  // Exact link: read, address cleared once.
  const exact = takeStrictJoinFragment(new URL(top("link")), history);
  expect(exact !== undefined && "secret" in exact && hex(exact.secret) === top("secret")).toBe(true);
  expect(calls).toEqual([`${origin}/`]);
  // Names takeJoinLink can't see (encoded, `?`-prefixed): refused, and still cleared.
  for (const hash of [`#%6aoin=${code}&%6b=abc`, "#?join=abcdefghijklmnop&extra=x", `#join=${code}&?k=abc`, "#%256aoin=a&%256b=b", "#x=y;join=a;k=b", "#%EF%BC%AA%EF%BC%AF%EF%BC%A9%EF%BC%AE=a&%EF%BD%8B=b", `#\uff056aoin=${code}&\uff056b=abc`, "#%FF%EF%BD%8B=abc", `#x=${"a".repeat(5000)}`]) {
    calls.length = 0;
    expect(takeStrictJoinFragment(new URL(`${origin}/${hash}`), history)).toEqual({ error: JOIN_LINK_INCOMPLETE });
    expect(calls).toEqual([`${origin}/`]);
  }
  // Not strict: nothing is read and the address is not touched.
  calls.length = 0;
  for (const hash of ["", "#top", `#join=${code}`, `#waiting=a`]) expect(takeStrictJoinFragment(new URL(`${origin}/${hash}`), history)).toBeUndefined();
  expect(calls).toEqual([]);
  // An address the browser won't change: the dead end, for the encoded form as for the exact one.
  const stuck = { state: null, replaceState: () => { throw new DOMException("refused", "SecurityError"); } };
  expect(takeStrictJoinFragment(new URL(`${origin}/#%6aoin=${code}&%6b=abc`), stuck)).toEqual({ error: JOIN_LINK_NOT_CLEARED });
  expect(takeStrictJoinFragment(new URL(top("link")), stuck)).toEqual({ error: JOIN_LINK_NOT_CLEARED });
});

test("a fragment nobody owns is discarded: strict and older ones cleared, a strict secret zeroed, others left", () => {
  const code = "AbCdEfGhIjKlMnOp";
  const calls: string[] = [];
  const history = { state: null, replaceState: (_state: unknown, _unused: string, to?: string | URL | null) => calls.push(String(to)) };
  const made: Uint8Array[] = [];
  const Real = Uint8Array;
  const spy = class extends Real { constructor(...args: ConstructorParameters<typeof Uint8Array>) { super(...args); if (this.length === 32) made.push(this); } };
  globalThis.Uint8Array = spy as typeof Uint8Array;
  try {
    discardJoinFragment(new URL(top("link")), history);
  } finally {
    globalThis.Uint8Array = Real;
  }
  expect(made.length).toBeGreaterThan(0);
  for (const bytes of made) expect(bytes.every((byte) => byte === 0)).toBe(true);
  for (const hash of [`#join=${code}`, "#x=y;join=a;k=b", `#waiting=a`]) discardJoinFragment(new URL(`${origin}/${hash}`), history);
  expect(calls).toEqual([`${origin}/`, `${origin}/`, `${origin}/`, `${origin}/`]);
  for (const hash of ["", "#top", "#push=abc"]) discardJoinFragment(new URL(`${origin}/${hash}`), history);
  expect(calls.length).toBe(4);
  // A browser that won't change the address: nothing throws, there is nothing more to do.
  const stuck = { state: null, replaceState: () => { throw new DOMException("refused", "SecurityError"); } };
  expect(() => discardJoinFragment(new URL(top("link")), stuck)).not.toThrow();
});

test("accented and full-width spellings of join and k are approval names, every one of them", () => {
  const key = "S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tA";
  // The review's two inputs: a combining acute that NFKC would compose into ń and ḱ, and a full-width `％` followed
  // by a combining dot that hid the escape it makes.
  expect(joinFragmentKind(`#jo%69n%CC%81=abcdefghijklmnop&%6b%CC%81=${key}`)).toBe("strict");
  expect(joinFragmentKind(`#join=abcdefghijklmnop&%EF%BC%856b%CC%87=${key}`)).toBe("strict");
  // Every combining mark U+0300..U+036F after every letter of `join` and of `k`, raw and percent-encoded, with a
  // value that is no key (so only the name can make it strict).
  const escape = (text: string): string => [...new TextEncoder().encode(text)].map((byte) => `%${byte.toString(16).padStart(2, "0")}`).join("");
  let checked = 0;
  for (let mark = 0x300; mark <= 0x36f; mark++) {
    const combining = String.fromCodePoint(mark);
    for (const name of ["join", "k"]) {
      for (let at = 1; at <= name.length; at++) {
        const marked = `${name.slice(0, at)}${combining}${name.slice(at)}`;
        for (const hash of [`#x=1&${marked}=v`, `#x=1&${escape(marked)}=v`, `#x=1&${escape(marked).replace("%", "%25")}=v`]) {
          expect([hash, joinFragmentKind(hash)]).toEqual([hash, "strict"]);
          checked += 1;
        }
      }
    }
  }
  expect(checked).toBe(112 * 5 * 3);
  // A mark inside an escape: `%`, mark, `6b`, and `%6`, mark, `b`. Only dropping the mark before the next round makes
  // the escape that names `k`; the mark arrives encoded, as an address carries it.
  for (let mark = 0x300; mark <= 0x36f; mark++) {
    const encoded = escape(String.fromCodePoint(mark));
    for (const hash of [`#x=1&%${encoded}6b=v`, `#x=1&%6${encoded}b=v`]) expect([hash, joinFragmentKind(hash)]).toEqual([hash, "strict"]);
  }
  // Full-width letters and percent signs, raw and encoded, alone or with a mark.
  const fullWidth = (text: string): string => [...text].map((char) => String.fromCodePoint(char.codePointAt(0)! + 0xfee0)).join("");
  for (const name of [fullWidth("join"), fullWidth("k"), fullWidth("JOIN"), `${fullWidth("k")}\u0301`, "\uff056b", "\uff056b\u0307"]) {
    for (const hash of [`#x=1&${name}=v`, `#x=1&${escape(name)}=v`]) expect([hash, joinFragmentKind(hash)]).toEqual([hash, "strict"]);
  }
});

test("a fragment of more than one part holding a key-shaped value is strict whatever its names; the page's one-part links are not", () => {
  const key = "S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tA";
  for (const hash of [`#a=abcdefghijklmnop&b=${key}`, `#x=1;\u0138=${key}`, `#a=1&%E1%B8%B1x=${key}`]) {
    expect([hash, joinFragmentKind(hash)]).toEqual([hash, "strict"]);
  }
  for (const hash of [`#move-handoff=${key}`, `#native-sign-in=${key}`, `#action-approval=${key}`, `#proxy-grant=${key}`, `#a=1&b=${key}x`, "#a=1&b=2"]) {
    expect([hash, joinFragmentKind(hash)]).toEqual([hash, "none"]);
  }
});
