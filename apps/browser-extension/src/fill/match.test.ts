// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The match policy's promises, one per way a page could pass itself off as a site it is not (#830 B2, #784).
 *
 * Each refusal case was written before the policy and failed against a stub that matched everything, so a case that
 * passes here passes because the policy refuses it, not because nothing ran.
 */
import { describe, expect, test } from "bun:test";
import { canonicalItemOrigin, matchItems, pageOrigin, type MatchableItem, type SiteRules } from "./match";
import { parseSuffixList, type SuffixList } from "./suffix-list";

/**
 * A small public suffix list in the list's own text format, enough to exercise each rule kind: plain suffixes, two-level
 * suffixes, a wildcard with its exception, and private hosting suffixes where every subdomain belongs to someone else.
 */
const SUFFIXES: SuffixList = parseSuffixList(`
// plain
com
org
net
uk
co.uk
// wildcard and its exception
*.ck
!www.ck
// private: each subdomain is a different owner
github.io
// punycode suffix
xn--p1ai
`);

/** The items of one test, each with the URLs stored in its URL fields. */
const items = (...list: [string, ...string[]][]): MatchableItem[] => list.map(([id, ...urls]) => ({ id, urls }));

/** The ids of the items that match `page`, in the order the policy returns them, and how each matched. */
function matched(page: string, list: MatchableItem[], rules: SiteRules = {}): string[] {
  const result = matchItems({ url: page, topLevel: true }, list, { suffixes: SUFFIXES, rules });
  return result.ok ? result.matches.map((match) => `${match.id}:${match.kind}`) : [`refused:${result.reason}`];
}

describe("exact origin", () => {
  test("the same HTTPS origin matches exactly", () => {
    expect(matched("https://example.com/login?next=/", items(["a", "https://example.com"]))).toEqual(["a:exact"]);
  });
  test("a stored address with no scheme is read as HTTPS", () => {
    expect(matched("https://example.com/", items(["a", "example.com/signin"]))).toEqual(["a:exact"]);
  });
  test("a stored plain HTTP address is upgraded and matches the HTTPS page", () => {
    expect(matched("https://example.com/", items(["a", "http://example.com"]))).toEqual(["a:exact"]);
  });
  test("case in the host does not change the origin", () => {
    expect(matched("https://EXAMPLE.com/", items(["a", "https://example.COM"]))).toEqual(["a:exact"]);
  });
  test("a stored address with a trailing dot reads as the same host, but a page whose host ends in a dot is refused", () => {
    // The browser keeps example.com. as its own origin, and everything downstream (the fill script's origin check, the shown host)
    // spells it without the dot, so the page is refused before any release (#830, D491).
    expect(matched("https://example.com/", items(["a", "https://example.com."]))).toEqual(["a:exact"]);
    expect(matched("https://example.com./", items(["a", "https://example.com"]))).toEqual(["refused:unsupported"]);
  });
  test("exact matches come before same-site ones", () => {
    expect(matched("https://login.example.com/", items(["site", "https://example.com"], ["exact", "https://login.example.com"])))
      .toEqual(["exact:exact", "site:site"]);
  });
});

describe("refused pages", () => {
  test("a plain HTTP page is never filled, even for an HTTP item", () => {
    expect(matched("http://example.com/", items(["a", "http://example.com"], ["b", "https://example.com"]))).toEqual(["refused:insecure"]);
  });
  test("a frame is refused in this slice", () => {
    const result = matchItems({ url: "https://example.com/", topLevel: false }, items(["a", "https://example.com"]), { suffixes: SUFFIXES });
    expect(result).toEqual({ ok: false, reason: "frame" });
  });
  for (const url of ["data:text/html,<form>", "blob:https://example.com/1", "about:blank", "file:///tmp/login.html", "javascript:void 0", "not a url"]) {
    test(`an opaque or local page is refused: ${url}`, () => {
      expect(matched(url, items(["a", "https://example.com"]))).toEqual([url.startsWith("http") ? "refused:insecure" : "refused:unsupported"]);
    });
  }
});

describe("lookalike and substring hosts never match", () => {
  const stored = items(["a", "https://example.com"]);
  for (const page of [
    "https://example.com.evil.com/",
    "https://evil-example.com/",
    "https://notexample.com/",
    "https://example.co/",
    "https://evil.com/example.com",
    "https://evil.com/?u=https://example.com",
    "https://xn--exmple-cua.com/", // "exämple.com"
    "https://exаmple.com/", // Cyrillic а
  ]) {
    test(page, () => expect(matched(page, stored)).toEqual([]));
  }
  test("a page address with user info is refused outright, whatever host the user info names", () => {
    expect(matched("https://example.com@evil.com/", stored)).toEqual(["refused:unsupported"]);
  });
  test("a stored lookalike never matches the real site", () => {
    expect(matched("https://example.com/", items(["a", "https://exаmple.com"]))).toEqual([]);
  });
});

describe("punycode", () => {
  test("a Unicode host and its ASCII spelling are the same origin", () => {
    expect(matched("https://xn--bcher-kva.example/", items(["a", "https://bücher.example"]))).toEqual(["a:exact"]);
  });
  test("a page with an encoded label is flagged so the menu shows its ASCII spelling", () => {
    const result = matchItems({ url: "https://xn--bcher-kva.com/", topLevel: true }, items(["a", "https://bücher.com"]), { suffixes: SUFFIXES });
    expect(result.ok && result.page.encoded).toBe(true);
    expect(result.ok && result.page.host).toBe("xn--bcher-kva.com");
  });
  test("an encoded public suffix still has a registrable domain", () => {
    expect(matched("https://login.xn--e1afmkfd.xn--p1ai/", items(["a", "https://xn--e1afmkfd.xn--p1ai"]))).toEqual(["a:site"]);
  });
});

describe("subdomains and the registrable domain", () => {
  test("a subdomain matches its registrable domain as a same-site match, never as exact", () => {
    expect(matched("https://accounts.example.com/", items(["a", "https://example.com"]))).toEqual(["a:site"]);
  });
  test("a sibling subdomain matches as same-site", () => {
    expect(matched("https://a.example.com/", items(["a", "https://b.example.com"]))).toEqual(["a:site"]);
  });
  test("a two-level public suffix is not a site", () => {
    expect(matched("https://evil.co.uk/", items(["a", "https://bank.co.uk"]))).toEqual([]);
    expect(matched("https://login.bank.co.uk/", items(["a", "https://bank.co.uk"]))).toEqual(["a:site"]);
  });
  test("private hosting suffixes keep each owner apart", () => {
    expect(matched("https://mallory.github.io/", items(["a", "https://alice.github.io"]))).toEqual([]);
    expect(matched("https://alice.github.io/", items(["a", "https://alice.github.io"]))).toEqual(["a:exact"]);
  });
  test("a wildcard suffix and its exception", () => {
    expect(matched("https://x.foo.ck/", items(["a", "https://y.foo.ck"]))).toEqual([]);
    expect(matched("https://a.www.ck/", items(["a", "https://www.ck"]))).toEqual(["a:site"]);
  });
  test("a stored public suffix never matches anything below it", () => {
    expect(matched("https://example.com/", items(["a", "https://com"]))).toEqual([]);
    expect(matched("https://alice.github.io/", items(["a", "https://github.io"]))).toEqual([]);
  });
  test("a host the suffix list does not know is matched exactly only", () => {
    expect(matched("https://a.corp.internal/", items(["a", "https://b.corp.internal"]))).toEqual([]);
    expect(matched("https://a.corp.internal/", items(["a", "https://a.corp.internal"]))).toEqual(["a:exact"]);
  });
  test("with no suffix list at all, only exact origins match", () => {
    const result = matchItems({ url: "https://accounts.example.com/", topLevel: true }, items(["a", "https://example.com"], ["b", "https://accounts.example.com"]), {});
    expect(result.ok && result.matches.map((match) => match.id)).toEqual(["b"]);
  });
});

describe("per-site rules", () => {
  test("a site set to exact matching refuses its subdomains", () => {
    const rules: SiteRules = { "example.com": { match: "exact" } };
    expect(matched("https://accounts.example.com/", items(["a", "https://example.com"]), rules)).toEqual([]);
    expect(matched("https://example.com/", items(["a", "https://example.com"]), rules)).toEqual(["a:exact"]);
  });
  test("a rule for one site leaves other sites alone", () => {
    const rules: SiteRules = { "other.com": { match: "exact" } };
    expect(matched("https://accounts.example.com/", items(["a", "https://example.com"]), rules)).toEqual(["a:site"]);
  });
  test("a rule written in Unicode applies to the site the browser spells in punycode", () => {
    // The page's host reaches the policy as the URL parser's ASCII form (xn--bcher-kva.com); the rule key must too.
    const rules: SiteRules = { "bücher.com": { match: "exact" } };
    expect(matched("https://sub.bücher.com/", items(["a", "https://bücher.com"]), rules)).toEqual([]);
    expect(matched("https://bücher.com/", items(["a", "https://bücher.com"]), rules)).toEqual(["a:exact"]);
  });
  test("a rule written with a different case or trailing dot still applies", () => {
    const rules: SiteRules = { "Example.COM.": { match: "exact" } };
    expect(matched("https://accounts.example.com/", items(["a", "https://example.com"]), rules)).toEqual([]);
  });
});

describe("ports", () => {
  test("the default port written out is the same origin", () => {
    expect(matched("https://example.com:443/", items(["a", "https://example.com"]))).toEqual(["a:exact"]);
  });
  test("another port is another origin", () => {
    expect(matched("https://example.com:8443/", items(["a", "https://example.com"]))).toEqual([]);
    expect(matched("https://example.com:8443/", items(["a", "https://example.com:8443"]))).toEqual(["a:exact"]);
  });
  test("a same-site match needs the same port", () => {
    expect(matched("https://login.example.com:8443/", items(["a", "https://example.com"]))).toEqual([]);
  });
  test("a stored HTTP address on port 80 is upgraded to 443, a stored custom HTTP port is kept", () => {
    expect(matched("https://example.com/", items(["a", "http://example.com:80"]))).toEqual(["a:exact"]);
    expect(matched("https://example.com/", items(["a", "http://example.com:8080"]))).toEqual([]);
  });
});

describe("IP and single-label hosts", () => {
  test("an IPv4 host matches only itself", () => {
    expect(matched("https://10.0.0.1/", items(["a", "https://10.0.0.1"]))).toEqual(["a:exact"]);
    expect(matched("https://10.0.0.2/", items(["a", "https://10.0.0.1"]))).toEqual([]);
  });
  test("an IPv4 host written in another form is the same address", () => {
    expect(matched("https://0x7f.1/", items(["a", "https://127.0.0.1"]))).toEqual(["a:exact"]);
  });
  test("IP hosts never share a site by their last octets", () => {
    expect(matched("https://1.0.0.1/", items(["a", "https://2.0.0.1"]))).toEqual([]);
  });
  test("an IPv6 host matches only itself", () => {
    expect(matched("https://[::1]/", items(["a", "https://[0:0::1]"]))).toEqual(["a:exact"]);
    expect(matched("https://[::2]/", items(["a", "https://[::1]"]))).toEqual([]);
  });
  test("localhost matches exactly only", () => {
    expect(matched("https://localhost/", items(["a", "https://localhost"]))).toEqual(["a:exact"]);
    expect(matched("https://a.localhost/", items(["a", "https://localhost"]))).toEqual([]);
  });
});

describe("stored addresses", () => {
  test("an item with no usable address never matches", () => {
    expect(matched("https://example.com/", items(["a", ""], ["b", "   "], ["c", "javascript:alert(1)"], ["d", "ftp://example.com"]))).toEqual([]);
  });
  test("an item with several addresses matches by its best one, once", () => {
    expect(matched("https://login.example.com/", items(["a", "https://example.com", "https://login.example.com"]))).toEqual(["a:exact"]);
  });
  test("canonicalItemOrigin refuses user info, so a stored address cannot hide its host", () => {
    expect(canonicalItemOrigin("https://example.com@evil.com")).toBeUndefined();
  });
  test("pageOrigin gives the exact origin the release is bound to", () => {
    expect(pageOrigin("https://Example.com:443/a?b#c")).toEqual({ ok: true, origin: "https://example.com", host: "example.com", port: 443, ip: false, encoded: false });
  });
});
