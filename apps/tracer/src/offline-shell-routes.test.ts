/** Which cached file answers a request in the offline shell worker (offline-shell-routes.ts, #769 F1). */
import { expect, test } from "bun:test";
import { hashedName, keepable, olderReleaseKey, runtimeFontKey, shellKey } from "./offline-shell-routes";

/** The site the requests come from. */
const origin = "https://infra.example";
/** A small build list: the page, a script, a font, a docs page and the worker. */
const listed = new Set(["/", "/main.0123456789.js", "/fonts/a.woff2", "/docs/start/index.html", "/offline.worker.js"]);
/** A request as the worker sees it. */
const req = (path: string, mode = "cors", method = "GET", base = origin) => ({ url: `${base}${path}`, method, mode });

test("listed files answer themselves, and opening any app page answers with the cached page", () => {
  expect(shellKey(req("/main.0123456789.js"), origin, listed)).toBe("/main.0123456789.js");
  expect(shellKey(req("/fonts/a.woff2", "no-cors"), origin, listed)).toBe("/fonts/a.woff2");
  expect(shellKey(req("/", "navigate"), origin, listed)).toBe("/");
  expect(shellKey(req("/?mock=1&proto=product", "navigate"), origin, listed)).toBe("/");
  expect(shellKey(req("/console/work", "navigate"), origin, listed)).toBe("/");
  expect(shellKey(req("/docs/start/", "navigate"), origin, listed)).toBe("/docs/start/index.html");
});

test("the server's interfaces, other origins, writes, queries and unlisted files go to the network", () => {
  for (const path of ["/auth/session", "/v1/ws", "/remote/hosts/access-reports", "/health", "/__mock/reset"]) {
    expect(shellKey(req(path), origin, listed)).toBeUndefined();
    expect(shellKey(req(path, "navigate"), origin, listed)).toBeUndefined();
  }
  expect(shellKey(req("/main.0123456789.js", "cors", "GET", "https://other.example"), origin, listed)).toBeUndefined();
  expect(shellKey(req("/main.0123456789.js", "cors", "POST"), origin, listed)).toBeUndefined();
  expect(shellKey(req("/main.0123456789.js?v=2"), origin, listed)).toBeUndefined();
  expect(shellKey(req("/chunk-abcdefgh.js"), origin, listed)).toBeUndefined();
  // The page is only ever the answer to opening a page, never to a script asking for "/".
  expect(shellKey(req("/"), origin, listed)).toBeUndefined();
  // A docs page that was not listed, or a docs address without its closing slash, is the server's to answer.
  expect(shellKey(req("/docs/other/", "navigate"), origin, listed)).toBeUndefined();
  expect(shellKey(req("/docs/start", "navigate"), origin, listed)).toBeUndefined();
});

test("hashed names are the three shapes the server caches for good", () => {
  for (const path of ["/chunk-ab12CD34.js", "/ghostty-vt-q6298p4v.wasm", "/main.0123456789.js", "/fonts/maple/roman.0123abcdef.woff2", "/ui.3fa9c01b7e.css", "/secrets/infraternal_secrets_wasm_bg.0a1b2c3d4e.wasm"]) expect(hashedName(path)).toBe(true);
  for (const path of ["/account.css", "/offline.worker.js", "/chunk-short.js", "/main.0123456789.json", "/fonts/a.woff2", "/x/chunk-ab12CD34.js"]) expect(hashedName(path)).toBe(false);
});

test("an earlier release's hashed file is looked up in older caches; listed, unhashed and server paths are not", () => {
  expect(olderReleaseKey(req("/chunk-oldold12.js"), origin, listed)).toBe("/chunk-oldold12.js");
  expect(olderReleaseKey(req("/main.0123456789.js"), origin, listed)).toBeUndefined();
  expect(olderReleaseKey(req("/account.css"), origin, listed)).toBeUndefined();
  expect(olderReleaseKey(req("/chunk-oldold12.js?x=1"), origin, listed)).toBeUndefined();
  expect(olderReleaseKey(req("/chunk-oldold12.js", "cors", "POST"), origin, listed)).toBeUndefined();
  expect(olderReleaseKey(req("/chunk-oldold12.js", "cors", "GET", "https://other.example"), origin, listed)).toBeUndefined();
  expect(olderReleaseKey(req("/v1/main.0123456789.js"), origin, listed)).toBeUndefined();
});

/** The build's list of fonts kept on first use (#1005): another family's faces, never the shell's. */
const runtime = new Set(["/fonts/hack/roman-400.latin.woff2", "/fonts/hack/roman-700.latin.woff2"]);

test("a font kept on first use is routed to the font cache; the shell's own fonts are not", () => {
  // FontFace fetches in cors mode, a style sheet's @font-face in no-cors; both qualify.
  expect(runtimeFontKey(req("/fonts/hack/roman-400.latin.woff2"), origin, runtime)).toBe("/fonts/hack/roman-400.latin.woff2");
  expect(runtimeFontKey(req("/fonts/hack/roman-700.latin.woff2", "no-cors"), origin, runtime)).toBe("/fonts/hack/roman-700.latin.woff2");
  // A shell font stays with the shell, and a font file nobody listed is not kept either.
  expect(runtimeFontKey(req("/fonts/a.woff2"), origin, runtime)).toBeUndefined();
  expect(runtimeFontKey(req("/fonts/hack/italic-400.latin.woff2"), origin, runtime)).toBeUndefined();
  expect(shellKey(req("/fonts/hack/roman-400.latin.woff2"), origin, listed)).toBeUndefined();
});

test("only plain GETs from this origin enter the font cache", () => {
  expect(runtimeFontKey(req("/fonts/hack/roman-400.latin.woff2?v=2"), origin, runtime)).toBeUndefined();
  expect(runtimeFontKey(req("/fonts/hack/roman-400.latin.woff2", "cors", "POST"), origin, runtime)).toBeUndefined();
  expect(runtimeFontKey(req("/fonts/hack/roman-400.latin.woff2", "cors", "GET", "https://other.example"), origin, runtime)).toBeUndefined();
  expect(runtimeFontKey(req("/fonts/hack/roman-400.latin.woff2", "navigate"), origin, runtime)).toBeUndefined();
  expect(runtimeFontKey({ url: "not a url", method: "GET", mode: "cors" }, origin, runtime)).toBeUndefined();
});

test("only a complete, same-origin, unredirected answer is kept", () => {
  expect(keepable({ status: 200, type: "basic", redirected: false })).toBe(true);
  expect(keepable({ status: 206, type: "basic", redirected: false })).toBe(false);
  expect(keepable({ status: 404, type: "basic", redirected: false })).toBe(false);
  expect(keepable({ status: 200, type: "opaque", redirected: false })).toBe(false);
  expect(keepable({ status: 200, type: "basic", redirected: true })).toBe(false);
});
