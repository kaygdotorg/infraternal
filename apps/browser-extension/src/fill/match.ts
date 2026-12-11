// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The fill match policy: which stored items may be offered on a page, and how sure the match is (#830 B2, #784).
 *
 * The policy is the one from the AutoFill plan's "Match and release" section (j1641): an exact origin, or the same
 * registrable domain shown with a warning, never a plain HTTP page, never a frame in this slice, never a substring.
 * It has no browser or vault dependency, so the extension and the unlocked infraternal tab (which holds the items, B3)
 * run the same code: the tab to list candidates, the extension again on the one released item before it fills.
 *
 * How a page and a stored address compare:
 * - Both are read with the URL parser, so the host is its ASCII (punycode) spelling in lower case, an IPv4 address in
 *   any spelling is its dotted form, and the port is the effective one (443 when none is written).
 * - A stored address with no scheme, or with `http:`, is read as HTTPS on the same host (port 80 becomes 443, another
 *   port stays). Upgrading a stored address is safe; filling a plain HTTP page is not, so the page side never upgrades.
 * - `exact`: same host and port. `site`: different hosts with the same registrable domain (`suffix-list.ts`) and the
 *   same port; the menu shows the stored host beside the page's so the person sees the difference.
 * - IP addresses, single-label hosts (`localhost`) and hosts no suffix rule covers have no registrable domain, so they
 *   only ever match exactly.
 * - A per-site rule (remembered per website, as agreed for the generator on #830) can set a site to `exact`, which
 *   turns off `site` matches for every host under it.
 *
 * Nothing here looks at titles, paths, query strings, user names or substrings of the address.
 */
import { registrableDomain, type SuffixList } from "./suffix-list";

/** What the policy is told about the page: its address, and whether the fill would land in the top-level document. */
export interface PageContext {
  readonly url: string;
  readonly topLevel: boolean;
}

/** One stored item as the policy sees it: its id and the values of its URL fields, as stored. */
export interface MatchableItem {
  readonly id: string;
  readonly urls: readonly string[];
}

/** A per-site rule. `exact` means only exact origins of this site match. */
export interface SiteRule {
  readonly match: "exact";
}

/** Per-site rules, keyed by the site's registrable domain (or its host when it has none). */
export type SiteRules = Readonly<Record<string, SiteRule>>;

/** A canonical HTTPS origin, split into the parts the policy compares. */
export interface Origin {
  /** `https://host[:port]`, the string a release is bound to. */
  readonly origin: string;
  /** ASCII host, lower case, no trailing dot; an IPv6 address keeps its brackets. */
  readonly host: string;
  readonly port: number;
  /** True for an IPv4 or IPv6 address. */
  readonly ip: boolean;
  /** True when a label is punycode (`xn--`), so the menu shows the ASCII spelling next to the name. */
  readonly encoded: boolean;
}

/** Why a page gets no matches at all. */
export type Refusal = "insecure" | "unsupported" | "frame";

/** One item offered on the page and how it matched. */
export interface Match {
  readonly id: string;
  readonly kind: "exact" | "site";
  /** The stored host that matched; differs from the page's host for a `site` match. */
  readonly host: string;
}

/** The policy's answer for one page. */
export type MatchResult =
  | { readonly ok: true; readonly page: Origin; readonly matches: readonly Match[] }
  | { readonly ok: false; readonly reason: Refusal };

/** What the policy may use besides the page and the items. Both are optional: with neither, only exact origins match. */
export interface MatchOptions {
  readonly suffixes?: SuffixList;
  readonly rules?: SiteRules;
}

/** The parts of a parsed HTTPS URL, or undefined when it has user info or no usable host. */
function originOf(url: URL): Origin | undefined {
  if (url.username || url.password) return undefined;
  const host = url.hostname.replace(/\.$/u, "");
  if (!host || host.includes("..")) return undefined;
  const port = url.port ? Number(url.port) : 443;
  const ip = host.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/u.test(host);
  return {
    origin: port === 443 ? `https://${host}` : `https://${host}:${port}`,
    host,
    port,
    ip,
    encoded: host.split(".").some((label) => label.startsWith("xn--")),
  };
}

/**
 * The page's canonical origin, or why it can never be filled: plain HTTP is `insecure`; anything but HTTPS (data:, blob:,
 * file:, about:, an unparsable string) is `unsupported`.
 */
export function pageOrigin(href: string): ({ ok: true } & Origin) | { ok: false; reason: Refusal } {
  let url: URL;
  try {
    url = new URL(href);
  } catch {
    return { ok: false, reason: "unsupported" };
  }
  if (url.protocol === "http:") return { ok: false, reason: "insecure" };
  if (url.protocol !== "https:") return { ok: false, reason: "unsupported" };
  // The browser keeps `example.com.` as an origin of its own, while the origin built here has no dot: showing it as `example.com`,
  // or releasing for it, would name a different origin than the page's. So a page like that is refused before anything is asked.
  // A stored address may still end in a dot (see `originOf`): that only reads as the same host.
  if (url.hostname.endsWith(".")) return { ok: false, reason: "unsupported" };
  const origin = originOf(url);
  return origin ? { ok: true, ...origin } : { ok: false, reason: "unsupported" };
}

/**
 * A stored address as a canonical HTTPS origin, or undefined when it is not a web address. No scheme reads as HTTPS;
 * `http:` is upgraded (its default port 80 becomes 443). User info is refused, because it can make a stored address
 * read as one host and point at another.
 */
export function canonicalItemOrigin(raw: string): Origin | undefined {
  const text = raw.trim();
  if (!text) return undefined;
  const withScheme = /^[a-z][a-z0-9+.-]*:/iu.test(text) && !/^[^:/]+:\d+(?:[/?#]|$)/u.test(text) ? text : `https://${text}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    return undefined;
  }
  if (url.protocol === "http:") {
    const port = url.port;
    url = new URL(url.href.replace(/^http:/u, "https:"));
    // The URL parser drops a port equal to the scheme's default, so an explicit :80 is already gone; another port stays.
    if (port) url.port = port;
  } else if (url.protocol !== "https:") {
    return undefined;
  }
  return originOf(url);
}

/** The key a per-site rule is stored under: the registrable domain, or the host itself when it has none. */
function siteKey(origin: Origin, suffixes: SuffixList | undefined): string {
  return (origin.ip ? undefined : registrableDomain(origin.host, suffixes)) ?? origin.host;
}

/**
 * Normalises the keys of the per-site rules the same way hosts are: through the URL parser, so a key written in Unicode
 * (`bücher.com`) becomes the ASCII form the page's host arrives in (`xn--bcher-kva.com`), in lower case, with no
 * trailing dot. A key the parser refuses is kept lower-cased; it then matches no host, as it could not have before.
 */
function normalisedRules(rules: SiteRules | undefined): Map<string, SiteRule> {
  const out = new Map<string, SiteRule>();
  for (const [key, rule] of Object.entries(rules ?? {})) {
    let host = key.toLowerCase();
    try { host = new URL(`https://${key}/`).hostname; } catch { /* not a host name; kept as written */ }
    out.set(host.replace(/\.$/u, ""), rule);
  }
  return out;
}

/**
 * Lists the items that may be offered on a page: exact matches first, then same-site ones, each item once by its best
 * address, in the items' own order within each kind. A refused page gets no list at all.
 */
export function matchItems(page: PageContext, items: readonly MatchableItem[], options: MatchOptions = {}): MatchResult {
  if (!page.topLevel) return { ok: false, reason: "frame" };
  const at = pageOrigin(page.url);
  if (!at.ok) return { ok: false, reason: at.reason };
  const { ok: _ok, ...here } = at;
  const rules = normalisedRules(options.rules);
  const pageSite = here.ip ? undefined : registrableDomain(here.host, options.suffixes);
  const siteAllowed = pageSite !== undefined && rules.get(pageSite)?.match !== "exact";
  const exact: Match[] = [];
  const site: Match[] = [];
  for (const item of items) {
    let best: Match | undefined;
    for (const raw of item.urls) {
      const stored = canonicalItemOrigin(raw);
      if (!stored || stored.port !== here.port) continue;
      if (stored.host === here.host) {
        best = { id: item.id, kind: "exact", host: stored.host };
        break;
      }
      if (!best && siteAllowed && !stored.ip && registrableDomain(stored.host, options.suffixes) === pageSite &&
          rules.get(siteKey(stored, options.suffixes))?.match !== "exact") {
        best = { id: item.id, kind: "site", host: stored.host };
      }
    }
    if (best) (best.kind === "exact" ? exact : site).push(best);
  }
  return { ok: true, page: here, matches: [...exact, ...site] };
}
