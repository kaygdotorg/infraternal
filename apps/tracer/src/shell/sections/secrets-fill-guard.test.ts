// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The infraternal tab's guard on Secrets release for browser fill (#830, #784, D491): a one-time ticket with every
 * candidate list, redeemed for exactly one item on that list, for the same origin, within 60 seconds, once. The clock is
 * injected, so expiry is tested without waiting.
 */
import { expect, test } from "bun:test";
import { parseSuffixList } from "../../../../browser-extension/src/fill/suffix-list";
import { MAX_CANDIDATES, type Candidate } from "../../../../browser-extension/src/fill/release";
import { MAX_LIVE_TICKETS, TICKET_LIFETIME_MS, fillGuard, fillGuardForTests, type FillGuardSource, type FillLogin, type FillLoginValues } from "./secrets-fill-guard";

/** Enough of the suffix list for `example.com` hosts to share a site. */
const suffixes = parseSuffixList("com\n");

/** A made-up vault: two logins on one site (one with a code), one elsewhere. */
function world() {
  const logins: FillLogin[] = [
    { ref: "v/1", title: "Example", username: "alex", urls: ["https://example.com"], hasCode: true },
    { ref: "v/2", title: "Example work", username: "alex@work", urls: ["https://login.example.com"], hasCode: false },
    { ref: "v/3", title: "Other", username: "x", urls: ["https://other.com"], hasCode: false },
  ];
  const values: Record<string, FillLoginValues> = {
    "v/1": { username: "alex", password: "pw-1", otp: "123456" },
    "v/2": { username: "alex@work", password: "pw-2" },
    "v/3": { username: "x", password: "pw-3" },
  };
  /** Every item whose values were read, in order: a refused release must read none. */
  const read: string[] = [];
  let status: "absent" | "locked" | "ready" = "ready";
  let now = 1_000_000;
  const guard = fillGuardForTests({
    status: () => status,
    logins: () => logins,
    values: (ref) => { read.push(ref); return values[ref]; },
  }, { match: { suffixes }, now: () => now });
  return {
    guard, logins, read,
    setStatus: (next: typeof status) => { status = next; },
    advance: (ms: number) => { now += ms; },
    /** Candidates for `origin`, asserting the answer is ready. */
    list(origin = "https://example.com") {
      const answer = guard.candidates(origin);
      if (answer.status !== "ready") throw new Error(answer.status);
      return answer;
    },
  };
}

test("the happy path releases exactly the one chosen item, read once", () => {
  const w = world();
  const { ticket, candidates } = w.list();
  expect(candidates.map((candidate) => `${candidate.ref}:${candidate.kind}`)).toEqual(["v/1:exact", "v/2:site"]);
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/1" }))
    .toEqual({ status: "ready", item: { username: "alex", password: "pw-1", otp: "123456", urls: ["https://example.com"] } });
  expect(w.read).toEqual(["v/1"]);
});

test("a ticket works until 60 s after its list and not at 60 s", () => {
  const w = world();
  const early = w.list().ticket;
  const late = w.list().ticket;
  w.advance(TICKET_LIFETIME_MS - 1);
  expect(w.guard.release({ origin: "https://example.com", ticket: early, ref: "v/1" }).status).toBe("ready");
  w.advance(1);
  expect(w.guard.release({ origin: "https://example.com", ticket: late, ref: "v/1" })).toEqual({ status: "refused" });
  expect(w.read).toEqual(["v/1"]);
});

test("a ticket used once is refused the second time", () => {
  const w = world();
  const { ticket } = w.list();
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/1" }).status).toBe("ready");
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/1" })).toEqual({ status: "refused" });
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/2" })).toEqual({ status: "refused" });
  expect(w.read).toEqual(["v/1"]);
});

test("a ticket used for another origin is refused, even one the item would match", () => {
  const w = world();
  const { ticket } = w.list("https://example.com");
  // v/1 is saved for example.com, so it would match login.example.com as the same site; the ticket was not given there.
  expect(w.guard.release({ origin: "https://login.example.com", ticket, ref: "v/1" })).toEqual({ status: "refused" });
  expect(w.read).toEqual([]);
});

test("an item that was not on the ticket's list is refused", () => {
  const w = world();
  const { ticket } = w.list();
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/3" })).toEqual({ status: "refused" });
  expect(w.guard.release({ origin: "https://example.com", ticket: "made-up", ref: "v/1" })).toEqual({ status: "refused" });
  expect(w.read).toEqual([]);
});

test("a request for two items is refused, and burns its ticket", () => {
  const w = world();
  for (const extra of [{ ref: ["v/1", "v/2"] }, { refs: ["v/1", "v/2"] }, { ref: "v/1", refs: ["v/2"] }, { ref: "v/1", all: true }]) {
    const { ticket } = w.list();
    expect(w.guard.release({ origin: "https://example.com", ticket, ...extra })).toEqual({ status: "refused" });
    expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/1" })).toEqual({ status: "refused" });
  }
  expect(w.guard.release(null)).toEqual({ status: "refused" });
  expect(w.read).toEqual([]);
});

test("the tab matches the origin again at release: an item whose addresses changed since the list is refused", () => {
  const w = world();
  const { ticket } = w.list();
  w.logins[0] = { ...w.logins[0]!, urls: ["https://other.com"] };
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/1" })).toEqual({ status: "refused" });
  expect(w.read).toEqual([]);
});

test("locked or absent Secrets releases nothing, and the ticket is spent", () => {
  const w = world();
  const { ticket } = w.list();
  w.setStatus("locked");
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/1" })).toEqual({ status: "locked" });
  w.setStatus("ready");
  expect(w.guard.release({ origin: "https://example.com", ticket, ref: "v/1" })).toEqual({ status: "refused" });
  w.setStatus("absent");
  expect(w.guard.candidates("https://example.com")).toEqual({ status: "absent" });
  expect(w.read).toEqual([]);
});

test("a list carries no secret value, at most the cap, and a new ticket each time", () => {
  const w = world();
  for (let i = 0; i < MAX_CANDIDATES + 5; i++) {
    w.logins.push({ ref: `bulk/${i}`, title: `Bulk ${i}`, username: "u", urls: ["https://example.com"], hasCode: false });
  }
  const first = w.list();
  expect(first.candidates.length).toBe(MAX_CANDIDATES);
  expect(JSON.stringify(first)).not.toMatch(/pw-|123456/u);
  expect(first.candidates.every((candidate: Candidate) => Object.keys(candidate).sort().join() === "host,kind,otp,ref,title,username")).toBe(true);
  expect(w.list().ticket).not.toBe(first.ticket);
  expect(w.read).toEqual([]);
});

test("only the newest tickets stay live, so a loop asking for lists cannot grow the tab's state", () => {
  const w = world();
  const oldest = w.list().ticket;
  for (let i = 0; i < MAX_LIVE_TICKETS; i++) w.list();
  expect(w.guard.release({ origin: "https://example.com", ticket: oldest, ref: "v/1" })).toEqual({ status: "refused" });
});

test("a plain HTTP or malformed origin gets no candidates, and its ticket redeems nothing", () => {
  const w = world();
  for (const origin of ["http://example.com", "https://example.com/path", "https://EXAMPLE.com", "example.com", 7]) {
    const answer = w.guard.candidates(origin);
    expect(answer.status === "ready" && answer.candidates).toEqual([]);
    if (answer.status === "ready") {
      expect(w.guard.release({ origin: "https://example.com", ticket: answer.ticket, ref: "v/1" })).toEqual({ status: "refused" });
    }
  }
  expect(w.read).toEqual([]);
});

test("a list for a plain HTTP or malformed origin stores no ticket, so a loop of them cannot push an open menu's ticket out", () => {
  const w = world();
  const open = w.list().ticket;
  const seen = new Set<string>();
  for (let i = 0; i < MAX_LIVE_TICKETS; i++) {
    const answer = w.guard.candidates(i % 2 === 0 ? "http://example.com" : `https://bad host ${i}`);
    expect(answer.status).toBe("ready");
    if (answer.status === "ready") seen.add(answer.ticket);
  }
  // Each bad answer still carries its own random ticket, so it looks like any other answer, and none of them redeems.
  expect(seen.size).toBe(MAX_LIVE_TICKETS);
  expect(w.guard.release({ origin: "https://example.com", ticket: open, ref: "v/1" }).status).toBe("ready");
});

/** A one-login vault for the tests below that build the guard themselves. */
function tiny(): FillGuardSource {
  return {
    status: () => "ready",
    logins: () => [{ ref: "v/1", title: "Example", username: "alex", urls: ["https://example.com"], hasCode: false }],
    values: () => ({ username: "alex", password: "pw-1" }),
  };
}

test("the production guard counts expiry on the monotonic clock, so the wall clock cannot extend or cut a ticket", () => {
  const realNow = performance.now, realDate = Date.now;
  let mono = 5_000;
  let wall = 1_700_000_000_000;
  performance.now = () => mono;
  Date.now = () => wall;
  try {
    const guard = fillGuard(tiny(), { match: { suffixes } });
    const list = (): string => { const answer = guard.candidates("https://example.com"); if (answer.status !== "ready") throw new Error(answer.status); return answer.ticket; };
    const redeem = (ticket: string) => guard.release({ origin: "https://example.com", ticket, ref: "v/1" }).status;
    // The wall clock jumps back an hour: a ticket must still expire 60 s after its list on the monotonic clock.
    const late = list();
    mono += TICKET_LIFETIME_MS; wall -= 3_600_000;
    expect(redeem(late)).toBe("refused");
    // And the wall clock jumping forward an hour must not cut a fresh ticket short.
    const fresh = list();
    mono += 1_000; wall += 3_600_000;
    expect(redeem(fresh)).toBe("ready");
  } finally {
    performance.now = realNow;
    Date.now = realDate;
  }
});

test("the production guard takes no clock or ticket from its caller", () => {
  const guard = fillGuard(tiny(), { match: { suffixes }, ticket: () => "fixed", now: () => 0 } as never);
  const answer = guard.candidates("https://example.com");
  expect(answer.status === "ready" && answer.ticket).not.toBe("fixed");
});

test("an injected ticket that collides with a live one is not used, so it cannot take over another list's ticket", () => {
  const guard = fillGuardForTests(tiny(), { match: { suffixes }, ticket: () => "same", now: () => 1_000 });
  const first = guard.candidates("https://example.com");
  const second = guard.candidates("https://example.com");
  expect(first.status === "ready" && first.ticket).toBe("same");
  expect(second.status === "ready" && second.ticket).not.toBe("same");
  expect(guard.release({ origin: "https://example.com", ticket: "same", ref: "v/1" }).status).toBe("ready");
});
