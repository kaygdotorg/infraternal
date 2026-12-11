// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The infraternal tab's guard on releasing Secrets to the browser extension for a fill (#830, #784, D491).
 *
 * The tab holds the unlocked vaults; the extension asks it for the logins that match one website, then for one login's
 * values (docs/design/secrets-fill-release.md). The tab cannot see the person's press in the extension's menu, so the
 * rules that keep a release to "one login the person chose, for the page they are on" are enforced here, on every
 * request, whoever sends it:
 *
 * - Every candidate list comes with a **one-time ticket**, random and unguessable, bound to the exact origin the list
 *   was made for and to the matches on it (item, matched host, exact or same site).
 * - A release redeems a ticket for **exactly one item**, and only an item on that ticket's list, for that same origin,
 *   within `TICKET_LIFETIME_MS` of the list. The ticket is spent by the first request that names it, whatever the
 *   answer, so a reused, expired, wrong-origin or malformed request fails closed.
 * - At release the tab runs the match policy (`match.ts`) again on the item as it is now; an item that no longer
 *   matches the origin the same way it did on the list is refused.
 * - There is no bulk path. A release request names one `ref` string; anything else (a list, extra keys) is refused
 *   before any value is read. A list carries no secret value and at most `MAX_CANDIDATES` items.
 * - At most `MAX_LIVE_TICKETS` tickets are live; the oldest goes first, so a loop asking for lists cannot grow the
 *   tab's memory. Only a list for a valid origin stores a ticket. Valid-origin lists are not otherwise limited here: the
 *   only caller is the extension's own bridge, which asks once per press in its menu, and a loop of them can at worst
 *   push an open menu's ticket out, which makes that press fail closed (`refused`) and the person press again. The
 *   fill rate limit belongs to owner question 2 in the design note.
 *
 * What each rule stops: a page script on the website cannot reach this at all (only the extension's own bridge does),
 * but a bug in the extension's fill code, or another tab's request arriving through it, can only redeem a ticket the
 * tab gave out for that origin in the last minute, once, for one item the person was shown. A captured request cannot
 * be replayed. The guard reads an item's values only after every check has passed.
 *
 * The guard is plain logic over `FillGuardSource`. Tests build it with their own clock through `fillGuardForTests`, so
 * the extension's release test double (`apps/browser-extension/src/fill/release-double.ts`) runs this same code and
 * cannot be looser than the tab.
 * Wiring it to the Secrets section's vault source and to the extension bridge waits for the owner's answers on #830
 * (whether a hidden tab may release).
 */
import { matchItems, type MatchOptions } from "../../../../browser-extension/src/fill/match";
import { MAX_CANDIDATES, type Candidate, type CandidatesAnswer, type ReleaseAnswer } from "../../../../browser-extension/src/fill/release";

/** How long a ticket can be redeemed after its list was given out: one minute, as the design note promises. */
export const TICKET_LIFETIME_MS = 60_000;
/** How many tickets are live at once; a new list beyond this drops the oldest ticket. */
export const MAX_LIVE_TICKETS = 16;

/** One unlocked login as the guard sees it: what a list may show, and the addresses it is saved for. No secrets. */
export interface FillLogin {
  readonly ref: string;
  readonly title: string;
  readonly username: string;
  readonly urls: readonly string[];
  /** True when the login can make a one-time code. */
  readonly hasCode: boolean;
}

/** One login's values, read only for a release that passed every check. `otp` is the code for now, never the setup key. */
export interface FillLoginValues {
  readonly username?: string;
  readonly password?: string;
  readonly otp?: string;
}

/** What the guard needs from the tab's Secrets: whether it is unlocked, the logins, and one login's values on demand. */
export interface FillGuardSource {
  status(): "absent" | "locked" | "ready";
  logins(): readonly FillLogin[];
  values(ref: string): FillLoginValues | undefined;
}

/** What the tab sets for the production guard: the match policy's options and nothing else. */
export interface FillGuardOptions {
  readonly match?: MatchOptions;
}

/**
 * The clock and ticket maker that tests inject, through `fillGuardForTests` only. They are not options of the production
 * guard: a caller that could pick the clock or the tickets could make tickets that never expire or that repeat.
 */
export interface FillGuardTestHooks extends FillGuardOptions {
  /** Milliseconds now, on any clock that only moves forward. */
  readonly now?: () => number;
  /** A new ticket; a ticket that is already live is ignored and replaced by a random one. */
  readonly ticket?: () => string;
}

/** The two requests the tab answers for a fill. Both take untrusted input and check it here. */
export interface FillGuard {
  candidates(origin: unknown): CandidatesAnswer;
  release(request: unknown): ReleaseAnswer;
}

/** What one live ticket allows: one origin, the items on its list and how each matched, until `expires`. */
interface Ticket {
  readonly origin: string;
  readonly shown: ReadonlyMap<string, { readonly kind: "exact" | "site"; readonly host: string }>;
  readonly expires: number;
}

/** 128 random bits, base64url, no padding. */
function randomTicket(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

/** The keys a release request has, and no others. */
const RELEASE_KEYS = ["origin", "ref", "ticket"].join();

/**
 * Makes the guard over `source` for the tab. Tickets live in this object only; a reload of the tab forgets them all.
 * Expiry is counted on the monotonic clock (`performance.now`), so a change of the wall clock cannot keep a ticket alive
 * or cut it short, and every ticket is 128 random bits. Only `options.match` is read.
 *
 * The monotonic clock pauses while the computer sleeps on Linux and macOS (High Resolution Time 3 §4), so a ticket issued
 * before a suspend can outlive 60 s of wall time. The risk is low: a ticket is single use, bound to its origin and held in
 * memory only. The idle lock (S7) must still lock across sleep, by wall time or by wake detection; this clock is not
 * changed for it.
 */
export function fillGuard(source: FillGuardSource, options: FillGuardOptions = {}): FillGuard {
  return makeGuard(source, options.match ? { match: options.match } : {}, () => performance.now(), randomTicket);
}

/**
 * The same guard with the clock and ticket maker chosen by a test (the unit tests and the extension's release double).
 * Not for the tab: it exists so that expiry and ticket handling can be tested without waiting.
 */
export function fillGuardForTests(source: FillGuardSource, hooks: FillGuardTestHooks = {}): FillGuard {
  return makeGuard(source, hooks.match ? { match: hooks.match } : {}, hooks.now ?? (() => performance.now()), hooks.ticket ?? randomTicket);
}

/** The guard itself: `now` and `makeTicket` are fixed by the two factories above. */
function makeGuard(source: FillGuardSource, options: FillGuardOptions, now: () => number, makeTicket: () => string): FillGuard {
  // Insertion order is age order, so the first key is the oldest ticket.
  const live = new Map<string, Ticket>();

  /** The canonical HTTPS origin `value` names, or undefined when it is not exactly one. */
  const canonical = (value: unknown): string | undefined => {
    if (typeof value !== "string") return undefined;
    const page = matchItems({ url: `${value}/`, topLevel: true }, [], options.match);
    return page.ok && page.page.origin === value ? value : undefined;
  };
  /** The logins that match `origin` now, by the shared policy, exact first. */
  const matches = (origin: string) => {
    const logins = source.logins();
    const result = matchItems({ url: `${origin}/`, topLevel: true }, logins.map((login) => ({ id: login.ref, urls: login.urls })), options.match);
    return result.ok ? result.matches : [];
  };

  return {
    candidates(value) {
      const status = source.status();
      if (status !== "ready") return { status };
      const origin = canonical(value);
      const found = origin ? matches(origin).slice(0, MAX_CANDIDATES) : [];
      const logins = new Map(source.logins().map((login) => [login.ref, login]));
      const candidates: Candidate[] = [];
      for (const match of found) {
        const login = logins.get(match.id);
        if (login) candidates.push({ ref: login.ref, title: login.title, username: login.username, host: match.host, kind: match.kind, otp: login.hasCode });
      }
      // A ticket that is already live is never reused (a test's maker may repeat itself): it would replace another
      // list's entry and hand its holder this list's items.
      let ticket = makeTicket();
      if (live.has(ticket)) ticket = randomTicket();
      // A malformed origin still gets a random ticket, so the answer looks the same, but it is never stored: it could
      // redeem nothing, and storing it would let a loop of bad origins push an open menu's real ticket out.
      if (!origin) return { status: "ready", candidates, ticket };
      live.set(ticket, {
        origin,
        shown: new Map(candidates.map((candidate) => [candidate.ref, { kind: candidate.kind, host: candidate.host }])),
        expires: now() + TICKET_LIFETIME_MS,
      });
      while (live.size > MAX_LIVE_TICKETS) live.delete(live.keys().next().value!);
      return { status: "ready", candidates, ticket };
    },

    release(value) {
      const request = typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
      // Spend the ticket first, so no answer below (refused, locked or ready) leaves it usable again.
      const ticket = typeof request?.ticket === "string" ? live.get(request.ticket) : undefined;
      if (typeof request?.ticket === "string") live.delete(request.ticket);
      if (!request || Object.keys(request).sort().join() !== RELEASE_KEYS || typeof request.ref !== "string") return { status: "refused" };
      const status = source.status();
      if (status !== "ready") return { status };
      if (!ticket || now() >= ticket.expires || request.origin !== ticket.origin) return { status: "refused" };
      const shown = ticket.shown.get(request.ref);
      if (!shown) return { status: "refused" };
      // Match again on the item as it is now: it must still match this origin the way the list showed it.
      const again = matches(ticket.origin).find((match) => match.id === request.ref);
      if (!again || again.kind !== shown.kind || again.host !== shown.host) return { status: "refused" };
      const login = source.logins().find((entry) => entry.ref === request.ref);
      const values = login && source.values(request.ref);
      if (!login || !values || (values.otp !== undefined && !/^\d{6,8}$/u.test(values.otp))) return { status: "refused" };
      return {
        status: "ready",
        item: {
          urls: [...login.urls],
          ...(values.username !== undefined ? { username: values.username } : {}),
          ...(values.password !== undefined ? { password: values.password } : {}),
          ...(values.otp !== undefined ? { otp: values.otp } : {}),
        },
      };
    },
  };
}
