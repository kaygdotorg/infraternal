// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The fill flow against the release test double (#830 B3): what the menu shows in each state, that only one item is
 * ever released, that nothing is asked for a page that cannot be filled, and that a mismatched or changed page gets no
 * values. Also the checks on the tab's answers (`readCandidates`, `readRelease`).
 */
import { describe, expect, test } from "bun:test";
import { directFill, disclosure, fillChosen, fillKinds, openMenu, shownHost, type FillMenu, type FillPage } from "./flow";
import type { FieldKind, FillValues } from "./forms";
import { MAX_CANDIDATES, readCandidates, readRelease, type Candidate, type SecretsRelease } from "./release";
import { releaseDouble, type DoubleItem } from "./release-double";
import { parseSuffixList } from "./suffix-list";

/** A small suffix list: enough for `example.com` subdomains to share a site. */
const suffixes = parseSuffixList("com\nco.uk\n");
/** The made-up vault: two logins on one site (one exact, one same-site), one elsewhere. */
const ITEMS: DoubleItem[] = [
  { ref: "v/1", title: "Example", username: "alex", password: "pw-1", otp: "123456", urls: ["https://example.com"] },
  { ref: "v/2", title: "Example work", username: "alex@work", password: "pw-2", urls: ["https://login.example.com"] },
  { ref: "v/3", title: "Other", username: "x", password: "pw-3", urls: ["https://other.com"] },
];

/** A fake page: its address, the kinds its form has, and a record of what it was asked to fill. */
function page(url: string, fields: FieldKind[] = ["username", "password"], topLevel = true) {
  const fills: { values: FillValues; origin: string }[] = [];
  const target: FillPage & { url: string; fills: typeof fills } = {
    url,
    topLevel,
    fills,
    scan: async () => ({ fields }),
    fill: async (values, origin) => {
      fills.push({ values, origin });
      return { filled: Object.keys(values) as FieldKind[], skipped: [] };
    },
  };
  return target;
}

/** A well-formed ticket, for the hand-written tabs below that are not the guard. */
const TICKET = "hand-written-ticket-0001";
/** The flow's needs over a given release side. */
const deps = (release: SecretsRelease) => ({ release, match: { suffixes } });

describe("the menu", () => {
  test("lists exact matches first, then same-site ones, with no secret values", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const menu = await openMenu(page("https://login.example.com/signin"), deps(double));
    expect(menu.state).toBe("choose");
    if (menu.state !== "choose") return;
    expect(menu.candidates.map((candidate) => `${candidate.ref}:${candidate.kind}`)).toEqual(["v/2:exact", "v/1:site"]);
    expect(JSON.stringify(menu)).not.toMatch(/pw-|123456/u);
    expect(double.requests).toEqual(["candidates https://login.example.com"]);
  });

  test("a plain HTTP page, a frame or a local page is refused before Secrets is asked anything", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    expect(await openMenu(page("http://example.com/"), deps(double))).toEqual({ state: "refused", reason: "insecure" });
    expect(await openMenu(page("https://example.com/", ["password"], false), deps(double))).toEqual({ state: "refused", reason: "frame" });
    expect(await openMenu(page("file:///login.html"), deps(double))).toEqual({ state: "refused", reason: "unsupported" });
    expect(double.requests).toEqual([]);
  });

  test("a page with no login form says so, and Secrets is not asked", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    expect(await openMenu(page("https://example.com/", []), deps(double))).toEqual({ state: "no-form", host: "example.com" });
    expect(double.requests).toEqual([]);
  });

  test("locked and absent Secrets are their own states", async () => {
    expect(await openMenu(page("https://example.com/"), deps(releaseDouble(ITEMS, { status: "locked" })))).toEqual({ state: "locked", host: "example.com" });
    expect(await openMenu(page("https://example.com/"), deps(releaseDouble(ITEMS, { status: "absent" })))).toEqual({ state: "absent", host: "example.com" });
  });

  test("no match names the page's host, and flags a punycode host", async () => {
    expect(await openMenu(page("https://xn--bcher-kva.com/"), deps(releaseDouble(ITEMS, { suffixes })))).toEqual({ state: "no-match", host: "xn--bcher-kva.com", encoded: true });
  });

  test("a code-only step offers only items that have a code", async () => {
    const menu = await openMenu(page("https://login.example.com/", ["otp"]), deps(releaseDouble(ITEMS, { suffixes })));
    expect(menu.state === "choose" && menu.candidates.map((candidate) => candidate.ref)).toEqual(["v/1"]);
  });
});

describe("filling the chosen item", () => {
  test("releases exactly one item, fills only the fields the form has, bound to the page's origin", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/login");
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    const result = await fillChosen(target, menu, "v/1", deps(double));
    expect(result).toEqual({ state: "filled", outcome: { filled: ["username", "password"], skipped: [] } });
    expect(target.fills).toEqual([{ values: { username: "alex", password: "pw-1" }, origin: "https://example.com" }]);
    expect(double.requests).toEqual(["candidates https://example.com", "release https://example.com v/1"]);
  });

  test("a ref that was not in the menu is refused without asking Secrets", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/");
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    expect(await fillChosen(target, menu, "v/3", deps(double))).toEqual({ state: "refused" });
    expect(double.requests.filter((request) => request.startsWith("release"))).toEqual([]);
  });

  test("a page that navigated to another origin after the menu opened gets nothing", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/");
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    target.url = "https://evil.com/";
    expect(await fillChosen(target, menu, "v/1", deps(double))).toEqual({ state: "changed" });
    expect(target.fills).toEqual([]);
    expect(double.requests.filter((request) => request.startsWith("release"))).toEqual([]);
  });

  test("a page that navigated away while the release was in flight gets nothing", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/");
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    // The release is the one await between the last check and the fill: the page moves while it is pending.
    const racing: SecretsRelease = {
      candidates: double.candidates,
      release: async (request) => {
        const answer = await double.release(request);
        target.url = "https://evil.com/";
        return answer;
      },
    };
    expect(await fillChosen(target, menu, "v/1", deps(racing))).toEqual({ state: "changed" });
    expect(target.fills).toEqual([]);
  });

  test("a tab that releases an item for the wrong site is caught by the second match", async () => {
    // A broken or hostile tab: it lists anything and releases another site's login.
    const liar: SecretsRelease = {
      candidates: async () => ({ status: "ready", candidates: [{ ref: "v/3", title: "Other", username: "x", host: "example.com", kind: "exact", otp: false }], ticket: TICKET }),
      release: async () => ({ status: "ready", item: { username: "x", password: "pw-3", urls: ["https://other.com"] } }),
    };
    const target = page("https://example.com/");
    const menu = await openMenu(target, deps(liar));
    if (menu.state !== "choose") throw new Error(menu.state);
    expect(await fillChosen(target, menu, "v/3", deps(liar))).toEqual({ state: "mismatch" });
    expect(target.fills).toEqual([]);
  });

  test("a release that matches only more loosely than the candidate the person chose is a mismatch", async () => {
    // The tab lists an exact login for login.example.com, then releases one saved for another host on the same site.
    const shifty: SecretsRelease = {
      candidates: async () => ({ status: "ready", candidates: [{ ref: "v/1", title: "Example", username: "alex", host: "login.example.com", kind: "exact", otp: false }], ticket: TICKET }),
      release: async () => ({ status: "ready", item: { username: "alex", password: "pw", urls: ["https://other.example.com"] } }),
    };
    const target = page("https://login.example.com/");
    const menu = await openMenu(target, deps(shifty));
    if (menu.state !== "choose") throw new Error(menu.state);
    expect(await fillChosen(target, menu, "v/1", deps(shifty))).toEqual({ state: "mismatch" });
    expect(target.fills).toEqual([]);
  });

  test("Secrets locking between the menu and the press fills nothing", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/");
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    double.status = "locked";
    expect(await fillChosen(target, menu, "v/1", deps(double))).toEqual({ state: "locked" });
    expect(target.fills).toEqual([]);
  });

  test("one menu releases at most one item: a second press on the same menu is refused by the tab", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/");
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    expect((await fillChosen(target, menu, "v/1", deps(double))).state).toBe("filled");
    expect(await fillChosen(target, menu, "v/2", deps(double))).toEqual({ state: "refused" });
    expect(target.fills.length).toBe(1);
  });

  test("a menu left open for a minute fills nothing: its ticket has expired", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/");
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    double.now += 60_000;
    expect(await fillChosen(target, menu, "v/1", deps(double))).toEqual({ state: "refused" });
    expect(target.fills).toEqual([]);
  });

  test("a ticket from one page's menu does not release on another origin", async () => {
    const double = releaseDouble(ITEMS, { suffixes });
    const first = page("https://example.com/");
    const menu = await openMenu(first, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    // Another tab's request carrying this menu's ticket: the tab binds the ticket to example.com.
    expect(await double.release({ origin: "https://login.example.com", ticket: menu.ticket, ref: "v/1" })).toEqual({ status: "refused" });
    expect(await fillChosen(first, menu, "v/1", deps(double))).toEqual({ state: "refused" });
  });
});

/** The menu a hand-written tab opens for `url`, whose one list is `candidates`; its release answers `item` whatever was asked. */
async function opened(url: string, fields: FieldKind[], candidates: Candidate[], item: Record<string, string | readonly string[]>) {
  const tab: SecretsRelease = {
    candidates: async () => ({ status: "ready", candidates, ticket: TICKET }),
    release: async () => ({ status: "ready", item: { urls: [new URL(url).origin], ...item } as never }),
  };
  const target = page(url, fields);
  const menu = await openMenu(target, deps(tab));
  if (menu.state !== "choose") throw new Error(menu.state);
  return { target, menu, tab };
}
/** A candidate that matches `example.com` exactly. */
const login = (extra: Partial<Candidate> = {}): Candidate => ({ ref: "v/1", title: "Example", username: "alex", host: "example.com", kind: "exact", otp: false, ...extra });

describe("what a fill writes is what the menu said (#830, D491)", () => {
  test("the kinds are the page's, cut to what the chosen login has, in the menu's own words", () => {
    const all: FieldKind[] = ["username", "password", "otp"];
    expect(fillKinds(all, login({ otp: true }))).toEqual(["username", "password", "otp"]);
    expect(fillKinds(all, login())).toEqual(["username", "password"]);
    expect(fillKinds(all, login({ username: "" }))).toEqual(["password"]);
    expect(fillKinds(["username"], login({ otp: true }))).toEqual(["username"]);
    expect(fillKinds(["otp"], login())).toEqual([]);
    expect(disclosure(["username", "password", "otp"], "login.example.com")).toBe("Fills username, password and one-time code on login.example.com");
    expect(disclosure(["username", "password"], "example.com")).toBe("Fills username and password on example.com");
    expect(disclosure(["password"], "example.com")).toBe("Fills password on example.com");
    expect(disclosure([], "example.com")).toBe("Nothing to fill on example.com");
  });

  test("a page that adds a password field after the menu opened for a username-only fill gets no password", async () => {
    const { target, menu, tab } = await opened("https://example.com/", ["username"], [login({ otp: true })], { username: "alex", password: "pw", otp: "123456" });
    // The page grows a password and a code field; the flow only passes what the menu showed.
    target.scan = async () => ({ fields: ["username", "password", "otp"] });
    expect((await fillChosen(target, menu, "v/1", deps(tab))).state).toBe("filled");
    expect(target.fills).toEqual([{ values: { username: "alex" }, origin: "https://example.com" }]);
  });

  test("a page that swaps its user name field for a code field gets no code", async () => {
    const { target, menu, tab } = await opened("https://example.com/", ["username"], [login({ otp: true })], { username: "alex", password: "pw", otp: "123456" });
    target.scan = async () => ({ fields: ["otp"] });
    await fillChosen(target, menu, "v/1", deps(tab));
    expect(target.fills.map((fill) => Object.keys(fill.values))).toEqual([["username"]]);
  });

  test("a hidden field the page re-labels as an email field still gets only the user name", async () => {
    // The menu was opened for a form with a user name and a password; the page then re-labels one more box. Only shown kinds travel.
    const { target, menu, tab } = await opened("https://example.com/", ["username", "password"], [login({ otp: true })], { username: "alex", password: "pw", otp: "123456" });
    target.scan = async () => ({ fields: ["username", "username", "password", "otp"] });
    await fillChosen(target, menu, "v/1", deps(tab));
    expect(target.fills).toEqual([{ values: { username: "alex", password: "pw" }, origin: "https://example.com" }]);
  });

  test("a login the list showed without a user name or a code gets none, even if the tab's release carries them", async () => {
    // The line said "Fills password"; a tab that releases a user name and a code anyway must not widen it.
    const { target, menu, tab } = await opened("https://example.com/", ["username", "password", "otp"], [login({ username: "", otp: false })], { username: "alex", password: "pw", otp: "123456" });
    expect(disclosure(fillKinds(menu.fields, menu.candidates[0]!), menu.host)).toBe("Fills password on example.com");
    await fillChosen(target, menu, "v/1", deps(tab));
    expect(target.fills).toEqual([{ values: { password: "pw" }, origin: "https://example.com" }]);
  });
});

describe("direct fill (no menu) is for one exact login with no code", () => {
  /** The `choose` menu of a page asking for `fields`, over the given candidates. */
  const menuOf = (fields: FieldKind[], candidates: Candidate[]): Extract<FillMenu, { state: "choose" }> =>
    ({ state: "choose", origin: "https://example.com", host: "example.com", encoded: false, fields, candidates, ticket: TICKET });

  test("one exact login whose fill has no code is filled directly", () => {
    expect(directFill(menuOf(["username", "password"], [login()]))).toBe("v/1");
    // The login has a code but the page asks for none: the fill has none either.
    expect(directFill(menuOf(["username", "password"], [login({ otp: true })]))).toBe("v/1");
    // The page asks for a code but the login has none: still no code in the fill.
    expect(directFill(menuOf(["username", "password", "otp"], [login()]))).toBe("v/1");
  });

  test("a fill that includes a one-time code shows the menu", () => {
    expect(directFill(menuOf(["username", "password", "otp"], [login({ otp: true })]))).toBeUndefined();
    expect(directFill(menuOf(["otp"], [login({ otp: true })]))).toBeUndefined();
  });

  test("a same-site login (another host of the site, not the page's own) shows the menu", () => {
    expect(directFill(menuOf(["username", "password"], [login({ kind: "site", host: "blog.example.com" })]))).toBeUndefined();
  });

  test("two logins, or none, show the menu", () => {
    expect(directFill(menuOf(["username", "password"], [login(), login({ ref: "v/2" })]))).toBeUndefined();
    expect(directFill(menuOf(["username", "password"], []))).toBeUndefined();
  });

  test("a login with nothing the page asks for shows the menu", () => {
    expect(directFill(menuOf(["username"], [login({ username: "" })]))).toBeUndefined();
  });
});

describe("the page's address as the person sees it, and what is refused before anything is asked (#830, D491, Neon r4)", () => {
  test("a port other than 443 is part of the address the menu shows, and a login saved for another port does not match", async () => {
    const double = releaseDouble([...ITEMS, { ref: "v/4", title: "Dev", username: "dev", password: "pw-4", urls: ["https://example.com:8443"] }], { suffixes });
    const target = page("https://example.com:8443/login");
    const menu = await openMenu(target, deps(double));
    expect(menu.state).toBe("choose");
    if (menu.state !== "choose") return;
    expect(menu.candidates.map((candidate) => candidate.ref)).toEqual(["v/4"]);
    expect(shownHost(menu)).toBe("example.com:8443");
    expect(disclosure(fillKinds(menu.fields, menu.candidates[0]!), shownHost(menu))).toBe("Fills username and password on example.com:8443");
    // The default port is not written, and the states with no list show the port too.
    const plain = await openMenu(page("https://example.com/"), deps(releaseDouble(ITEMS, { suffixes })));
    expect(plain.state === "choose" && shownHost(plain)).toBe("example.com");
    expect(shownHost(await openMenu(page("https://example.org:8443/"), deps(releaseDouble(ITEMS, { suffixes }))) as { host: string; port?: number })).toBe("example.org:8443");
  });

  test("a page whose host ends in a dot is refused as unsupported before Secrets is asked anything", async () => {
    // The browser treats example.com. as its own origin; the fill would otherwise show and release it as example.com.
    const double = releaseDouble(ITEMS, { suffixes });
    expect(await openMenu(page("https://example.com./login"), deps(double))).toEqual({ state: "refused", reason: "unsupported" });
    expect(double.requests).toEqual([]);
  });

  test("a press with nothing to write releases nothing and spends no ticket", async () => {
    // The menu was opened for a code-only form, then a login with no code is pressed: no kinds, so no release.
    const double = releaseDouble(ITEMS, { suffixes });
    const target = page("https://example.com/", ["username", "password"]);
    const menu = await openMenu(target, deps(double));
    if (menu.state !== "choose") throw new Error(menu.state);
    const empty: Extract<FillMenu, { state: "choose" }> = { ...menu, fields: ["otp"], candidates: [{ ...menu.candidates[0]!, otp: false }] };
    expect(await fillChosen(target, empty, empty.candidates[0]!.ref, deps(double))).toEqual({ state: "nothing" });
    expect(double.requests.filter((request) => request.startsWith("release"))).toEqual([]);
    expect(target.fills).toEqual([]);
  });

  test("a list where no login has anything to fill on this form is no match, and a mixed list keeps every login", async () => {
    const some: SecretsRelease = {
      candidates: async () => ({ status: "ready", candidates: [login({ username: "", ref: "v/1" }), login({ username: "", ref: "v/2" })], ticket: TICKET }),
      release: async () => ({ status: "refused" }),
    };
    expect(await openMenu(page("https://example.com/", ["username"]), deps(some))).toEqual({ state: "no-match", host: "example.com", encoded: false });
    // Two logins, one of them with nothing to write: both stay listed, so a list of two never becomes one and turns direct fill on.
    const mixed: SecretsRelease = { ...some, candidates: async () => ({ status: "ready", candidates: [login({ username: "", ref: "v/1" }), login({ ref: "v/2" })], ticket: TICKET }) };
    const menu = await openMenu(page("https://example.com/", ["username"]), deps(mixed));
    expect(menu.state === "choose" && menu.candidates.length).toBe(2);
    expect(menu.state === "choose" && directFill(menu)).toBeUndefined();
  });

  test("the tab's candidates must agree with the page: kind, host and match policy, or the answer is refused", async () => {
    const tab = (candidate: Candidate): SecretsRelease => ({ candidates: async () => ({ status: "ready", candidates: [candidate], ticket: TICKET }), release: async () => ({ status: "refused" }) });
    const ask = (url: string, candidate: Candidate) => openMenu(page(url), deps(tab(candidate)));
    // A login claimed exact for another host, or site for an unrelated one, or exact where the policy says site.
    expect(await ask("https://example.com/", login({ host: "other.com" }))).toEqual({ state: "refused", reason: "answer" });
    expect(await ask("https://example.com/", login({ kind: "site", host: "other.com" }))).toEqual({ state: "refused", reason: "answer" });
    expect(await ask("https://example.com/", login({ kind: "exact", host: "login.example.com" }))).toEqual({ state: "refused", reason: "answer" });
    expect(await ask("https://example.com/", login({ kind: "site", host: "example.com" }))).toEqual({ state: "refused", reason: "answer" });
    // A title or user name with a control, format or unassigned character (a right-to-left override, a zero-width space) is never shown either.
    for (const field of ["title", "username"] as const) for (const bad of ["al\u202Eex", "al\u200Bex", "al\u0007ex"]) expect(await ask("https://example.com/", login({ [field]: bad }))).toEqual({ state: "refused", reason: "answer" });
    expect((await ask("https://example.com/", login({ username: "alex smith" }))).state).toBe("choose");
    // A host with a right-to-left override, a control character or a trailing dot is never shown.
    for (const host of ["exa\u202Emple.com", "exa\u0007mple.com", "example.com."]) expect(await ask("https://example.com/", login({ host }))).toEqual({ state: "refused", reason: "answer" });
    // A consistent answer, exact and same-site, still opens.
    expect((await ask("https://example.com/", login())).state).toBe("choose");
    expect((await ask("https://example.com/", login({ kind: "site", host: "login.example.com" }))).state).toBe("choose");
  });

  test("direct fill needs the login's host to be the page's own", () => {
    const menu: Extract<FillMenu, { state: "choose" }> = { state: "choose", origin: "https://example.com", host: "example.com", encoded: false, fields: ["username", "password"], candidates: [login({ host: "other.example.com" })], ticket: TICKET };
    expect(directFill(menu)).toBeUndefined();
  });
});

describe("the tab's answers are untrusted (D491)", () => {
  test("a release carrying a setup key where the code belongs fills nothing", async () => {
    const hostile: SecretsRelease = {
      candidates: async () => ({ status: "ready", candidates: [{ ref: "v/1", title: "Example", username: "alex", host: "example.com", kind: "exact", otp: true }], ticket: TICKET }),
      release: async () => ({ status: "ready", item: { username: "alex", password: "pw", otp: "JBSWY3DPEHPK3PXP", urls: ["https://example.com"] } }),
    };
    const target = page("https://example.com/", ["username", "password", "otp"]);
    const menu = await openMenu(target, deps(hostile));
    if (menu.state !== "choose") throw new Error(menu.state);
    expect(await fillChosen(target, menu, "v/1", deps(hostile))).toEqual({ state: "refused" });
    expect(target.fills).toEqual([]);
  });

  test("a candidates answer over the limit opens no menu", async () => {
    const one = { ref: "v/0", title: "Example", username: "alex", host: "example.com", kind: "exact" as const, otp: false };
    const hostile: SecretsRelease = {
      candidates: async () => ({ status: "ready", candidates: Array.from({ length: MAX_CANDIDATES + 1 }, (_, i) => ({ ...one, ref: `v/${i}` })), ticket: TICKET }),
      release: async () => ({ status: "ready", item: { username: "alex", password: "pw", urls: ["https://example.com"] } }),
    };
    const target = page("https://example.com/");
    expect(await openMenu(target, deps(hostile))).toEqual({ state: "refused", reason: "answer" });
    expect(target.fills).toEqual([]);
  });
});

describe("reading the tab's answers", () => {
  const candidate = { ref: "v/1", title: "Example", username: "alex", host: "example.com", kind: "exact", otp: false };
  test("a well-formed answer reads as itself", () => {
    expect(readCandidates({ status: "ready", candidates: [candidate], ticket: TICKET })).toEqual({ status: "ready", candidates: [candidate] as never, ticket: TICKET });
    expect(readCandidates({ status: "locked", candidates: [candidate] })).toEqual({ status: "locked" });
  });
  test("too many candidates, a duplicate ref, a wrong kind or a missing field refuses the whole answer", () => {
    expect(readCandidates({ status: "ready", candidates: Array.from({ length: MAX_CANDIDATES + 1 }, (_, i) => ({ ...candidate, ref: `v/${i}` })), ticket: TICKET })).toBeUndefined();
    expect(readCandidates({ status: "ready", candidates: [candidate, candidate], ticket: TICKET })).toBeUndefined();
    expect(readCandidates({ status: "ready", candidates: [{ ...candidate, kind: "substring" }], ticket: TICKET })).toBeUndefined();
    expect(readCandidates({ status: "ready", candidates: [{ ...candidate, title: undefined }], ticket: TICKET })).toBeUndefined();
    expect(readCandidates("ready")).toBeUndefined();
    expect(readCandidates({ status: "ready", candidates: [candidate] })).toBeUndefined();
    expect(readCandidates({ status: "ready", candidates: [candidate], ticket: "short" })).toBeUndefined();
    expect(readCandidates({ status: "ready", candidates: [candidate], ticket: `${TICKET}"<` })).toBeUndefined();
  });
  test("a release answer is read field by field; a code must be 6 to 8 digits, never a setup key", () => {
    expect(readRelease({ status: "ready", item: { username: "alex", password: "pw", otp: "123456", urls: ["https://example.com"] } }))
      .toEqual({ status: "ready", item: { username: "alex", password: "pw", otp: "123456", urls: ["https://example.com"] } });
    expect(readRelease({ status: "ready", item: { otp: "JBSWY3DPEHPK3PXP", urls: [] } })).toBeUndefined();
    expect(readRelease({ status: "ready", item: { password: 7, urls: [] } })).toBeUndefined();
    expect(readRelease({ status: "ready", item: { password: "x".repeat(5000), urls: [] } })).toBeUndefined();
    expect(readRelease({ status: "ready", item: { urls: "https://example.com" } })).toBeUndefined();
    expect(readRelease({ status: "refused", item: { password: "pw", urls: [] } })).toEqual({ status: "refused" });
  });
});
