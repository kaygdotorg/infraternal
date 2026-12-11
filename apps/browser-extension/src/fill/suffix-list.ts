// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Public suffixes: where on a host name one owner's site ends and the registry above it begins (#830 B2).
 *
 * The match policy (`match.ts`) lets a stored address match a page on another host of the same site only when both
 * share one registrable domain: the public suffix plus one label (`bank.co.uk` under `co.uk`, `alice.github.io` under
 * `github.io`). This module reads the suffix rules in the public suffix list's text format and answers that one
 * question. Which copy of the list ships, and how it is refreshed, is an owner question on #830; until a list is given,
 * the policy matches exact origins only.
 *
 * Invariants:
 * - A host no rule covers has no public suffix here (`undefined`), so it can never share a site with another host. The
 *   list's own default ("an unknown top-level label is a suffix") would make `a.corp.internal` and `b.corp.internal` one
 *   site; refusing is the safe reading for a password filler.
 * - Rules and hosts are compared in their ASCII (punycode) spelling, lower case, with no trailing dot, so a Unicode rule
 *   and an encoded host meet.
 */

/** Answers which part of an ASCII host name is its public suffix. */
export interface SuffixList {
  /** The public suffix of `host` (ASCII, lower case, no trailing dot), or undefined when no rule covers it. */
  publicSuffix(host: string): string | undefined;
}

/** One label in its ASCII spelling, or undefined when it is not a valid host label. */
function asciiLabels(text: string): string | undefined {
  try {
    const host = new URL(`https://${text}/`).hostname;
    return host && !host.startsWith("[") ? host : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Reads the suffix list's text format: one rule per line, `//` comments, a rule ends at the first space. `*.x` is any
 * one label under `x`; `!y.x` is an exception that makes `y.x` registrable even though `*.x` covers it.
 */
export function parseSuffixList(text: string): SuffixList {
  const plain = new Set<string>();
  const wildcard = new Set<string>();
  const exception = new Set<string>();
  for (const raw of text.split("\n")) {
    const rule = raw.trim().split(/\s/u)[0] ?? "";
    if (!rule || rule.startsWith("//")) continue;
    if (rule.startsWith("!")) {
      const body = asciiLabels(rule.slice(1));
      if (body) exception.add(body);
    } else if (rule.startsWith("*.")) {
      const body = asciiLabels(rule.slice(2));
      if (body) wildcard.add(body);
    } else {
      const body = asciiLabels(rule);
      if (body) plain.add(body);
    }
  }
  return {
    publicSuffix(host) {
      const labels = host.split(".");
      // An exception prevails over every other rule. It names a registrable domain, so its suffix is the exception
      // minus its first label.
      for (let i = 0; i < labels.length; i++) {
        if (exception.has(labels.slice(i).join("."))) return labels.slice(i + 1).join(".") || undefined;
      }
      // Otherwise walk from the longest candidate to the shortest: the first hit is the longest matching rule.
      for (let i = 0; i < labels.length; i++) {
        const candidate = labels.slice(i).join(".");
        if (plain.has(candidate)) return candidate;
        const parent = labels.slice(i + 1).join(".");
        if (parent && wildcard.has(parent)) return candidate;
      }
      return undefined;
    },
  };
}

/**
 * The registrable domain of an ASCII host (the public suffix plus one label), or undefined when the host is itself a
 * public suffix, an IP address, or not covered by any rule.
 */
export function registrableDomain(host: string, list: SuffixList | undefined): string | undefined {
  if (!list) return undefined;
  const suffix = list.publicSuffix(host);
  if (!suffix || suffix === host || !host.endsWith(`.${suffix}`)) return undefined;
  const rest = host.slice(0, -suffix.length - 1);
  return `${rest.slice(rest.lastIndexOf(".") + 1)}.${suffix}`;
}
