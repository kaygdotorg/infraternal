// SPDX-License-Identifier: AGPL-3.0-only
/**
 * One fill, from the person's press to the filled form (#830 B1 to B3, #784).
 *
 * The flow is written against three narrow interfaces, so each part can be swapped and tested alone:
 * - the page (`FillPage`): the content script injected into the one tab the person asked about, which scans and fills
 *   (`forms.ts`), bound to that tab's current top-level document;
 * - Secrets (`SecretsRelease`): the unlocked infraternal tab, which lists candidates and releases one item
 *   (`release.ts`, docs/design/secrets-fill-release.md);
 * - the match policy (`match.ts`), run here once on the page before asking anything and again on the one released item
 *   before any value reaches the page.
 *
 * Two steps, so the person's choice sits between them:
 * 1. `openMenu` decides what the menu shows: a refusal (plain HTTP, a frame, not a web page), no form, Secrets absent
 *    or locked, no match, or the candidates. It asks the tab for candidates only when the page can be filled at all.
 * 2. `fillChosen` runs on the press of one candidate in the extension's own menu: it asks for that one item with the
 *    one-time ticket the tab gave with the list (so one menu releases at most one item), checks the answer still matches
 *    the page's origin, and hands the values to the page once, only for the kinds the menu's line named for that login
 *    (`fillKinds`, `disclosure`). The values are not kept: the flow holds them only for the call.
 *
 * `directFill` decides, from a menu, whether a press may skip it: one exact login and no one-time code. Its wiring must also
 * show the menu when a label overlaps a field it would fill (see `directFill`).
 *
 * Wiring this to the toolbar action waits for the owner's sign-off on the B4 mockup (D452); until then nothing in the
 * shipped extension calls it.
 */
import type { FieldKind, FillOutcome, FillValues, FormSummary } from "./forms";
import { matchItems, type MatchOptions, type Refusal } from "./match";
import { readCandidates, readRelease, type Candidate, type SecretsRelease } from "./release";

/** The page the person asked about, through the content script bound to its document. */
export interface FillPage {
  /** The page's address as the browser reports it for the tab (not as the page claims it), and whether it is top-level. */
  readonly url: string;
  readonly topLevel: boolean;
  scan(): Promise<FormSummary>;
  /**
   * Fills the values into the page if its document is still the one scanned and its origin is still `origin`; the
   * content script refuses otherwise. Resolves with what was filled.
   */
  fill(values: FillValues, origin: string): Promise<FillOutcome>;
}

/**
 * What the fill menu shows. A `refused` menu says why: one of the page refusals from `match.ts`, or `answer` when the
 * infraternal tab sent something malformed or over the limits (`readCandidates`), which is a broken or hostile tab.
 */
export type FillMenu =
  | { readonly state: "refused"; readonly reason: Refusal | "answer" }
  | { readonly state: "no-form"; readonly host: string; readonly port?: number }
  | { readonly state: "absent" | "locked"; readonly host: string; readonly port?: number }
  | { readonly state: "no-match"; readonly host: string; readonly port?: number; readonly encoded: boolean }
  | {
    readonly state: "choose";
    readonly origin: string;
    readonly host: string;
    /** The page's port when it is not 443; the match policy treats another port as another site, so the menu says it. */
    readonly port?: number;
    readonly encoded: boolean;
    readonly fields: FormSummary["fields"];
    readonly candidates: readonly Candidate[];
    /** The tab's one-time ticket for this list; the one release from this menu returns it. */
    readonly ticket: string;
  };

/** How a chosen fill ended, in words the menu turns into one line. */
export type FillResult =
  | { readonly state: "filled"; readonly outcome: FillOutcome }
  | { readonly state: "absent" | "locked" | "refused" | "mismatch" | "changed" | "nothing" };

/** What the flow needs besides the page. */
export interface FillDeps {
  readonly release: SecretsRelease;
  readonly match?: MatchOptions;
}

/** A host with a control, format (bidirectional override, zero width), separator or unassigned character in it: never shown or trusted. */
const UNSAFE_HOST = /[\p{C}\p{Z}]/u;

/** A title or user name with a control, format (bidirectional override, zero width) or unassigned character: never shown, since it can reorder or hide the words around it. */
const UNSAFE_TEXT = /\p{C}/u;

/**
 * The page's host as the person sees it: the host, and the port when it is not 443 (`example.com:8443`). The match policy treats
 * another port as another site, so the menu's title line and its disclosure line say it.
 */
export function shownHost(menu: { readonly host: string; readonly port?: number }): string {
  return menu.port === undefined ? menu.host : `${menu.host}:${menu.port}`;
}

/**
 * Whether the tab's list agrees with the page, candidate by candidate (D491: the tab is untrusted). Each candidate's host must be a
 * plain host (no control, format or separator characters), its title and user name carry no control or format character, and the match policy, run here on that host at the page's port, must
 * give the same kind and the same host the tab claimed. A tab that lists an `exact` login for another host, or a same-site one
 * for an unrelated site, is a broken or hostile tab and opens no menu.
 */
function listAgrees(page: FillPage, port: number, candidates: readonly Candidate[], deps: FillDeps): boolean {
  if (candidates.some((candidate) => UNSAFE_HOST.test(candidate.host) || UNSAFE_TEXT.test(candidate.title) || UNSAFE_TEXT.test(candidate.username))) return false;
  const tail = port === 443 ? "" : `:${port}`;
  const here = matchItems({ url: page.url, topLevel: page.topLevel }, candidates.map((candidate) => ({ id: candidate.ref, urls: [`https://${candidate.host}${tail}`] })), deps.match);
  if (!here.ok) return false;
  const seen = new Map(here.matches.map((match) => [match.id, match]));
  return candidates.every((candidate) => {
    const match = seen.get(candidate.ref);
    return match !== undefined && match.kind === candidate.kind && match.host === candidate.host;
  });
}

/** Decides what the menu shows for `page`. */
export async function openMenu(page: FillPage, deps: FillDeps): Promise<FillMenu> {
  // The policy with no items: only to refuse the page itself before anything is asked of the tab.
  const here = matchItems({ url: page.url, topLevel: page.topLevel }, [], deps.match);
  if (!here.ok) return { state: "refused", reason: here.reason };
  const { origin, host, encoded } = here.page;
  const port = here.page.port === 443 ? {} : { port: here.page.port };
  const summary = await page.scan();
  if (summary.fields.length === 0) return { state: "no-form", host, ...port };
  // The tab is untrusted (D491): its answer is read field by field, and a malformed one opens no menu.
  const answer = readCandidates(await deps.release.candidates(origin));
  if (!answer) return { state: "refused", reason: "answer" };
  if (answer.status !== "ready") return { state: answer.status, host, ...port };
  if (!listAgrees(page, here.page.port, answer.candidates, deps)) return { state: "refused", reason: "answer" };
  // Fill only what the form can take: a code-only step offers only items with a code.
  const candidates = summary.fields.length === 1 && summary.fields[0] === "otp"
    ? answer.candidates.filter((candidate) => candidate.otp)
    : answer.candidates;
  // A list with nothing to write for any login is no match. A list where only some logins have nothing keeps them all: dropping
  // them could shrink two logins to one and turn on direct fill for it, so the menu lists them and will not press them.
  if (candidates.every((candidate) => fillKinds(summary.fields, candidate).length === 0)) return { state: "no-match", host, ...port, encoded };
  return { state: "choose", origin, host, ...port, encoded, fields: summary.fields, candidates, ticket: answer.ticket };
}

/**
 * The kinds a fill of `candidate` writes on a page whose form asks for `fields`, in the order username, password, one-time
 * code: only kinds the page asked for and the login is listed as having (a user name when it shows one, a code when it
 * has one). The menu's disclosure line, the fill itself and `directFill` all read this one answer, so what the person is
 * told is exactly what can be written (#830, D491). A password is assumed present: the list carries no flag for it, and a
 * login without one simply has nothing to write for that kind.
 */
export function fillKinds(fields: readonly FieldKind[], candidate: Candidate): FieldKind[] {
  return fields.filter((kind) => (kind === "username" ? candidate.username !== "" : kind === "otp" ? candidate.otp : kind === "password"));
}

/**
 * The one line the menu shows for what a fill will write, in the extension's own words and never the page's: for example
 * "Fills username, password and one-time code on login.example.com". `host` is the page's host as the browser spells it, with
 * its port when that is not 443 (see `shownHost`).
 */
export function disclosure(kinds: readonly FieldKind[], host: string): string {
  if (kinds.length === 0) return `Nothing to fill on ${host}`;
  const names = kinds.map((kind) => (kind === "otp" ? "one-time code" : kind));
  const list = names.length === 1 ? names[0]! : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
  return `Fills ${list} on ${host}`;
}

/**
 * Whether a fill may skip the menu, and for which login (owner choice, 2026-12-11, #830). It may only when exactly one
 * login is listed, that login was saved for the page's exact host and port (`exact` and the page's own host, never a same-site
 * match, and the check does not rest on the tab's word for `kind` alone), and what would be written has no one-time code and is
 * not empty. Anything else shows the menu, where the disclosure line names what will be filled. Returns that login's reference,
 * or `undefined` for "show the menu". `fillChosen` still checks the released item against the page again before anything is written.
 *
 * Before this is wired to a handler, the wiring must also show the menu when any label tied to a field that would be filled
 * overlaps that field at all (owner choice, 2026-12-11, #830, D491). The label paint check can be fooled by paint it does not
 * read, and the menu's line is then the only thing that tells the person what will be filled. "Overlaps" is geometry, not what
 * the probes hit: any label in the field's `labels` (a wrapping `<label>` too, so such a form always shows the menu) whose
 * `getBoundingClientRect()` meets the field's box, whatever its `pointer-events`, and a box that cannot be read counts as
 * overlapping. The form scan must carry that answer per field into the menu, since `directFill` reads only the menu.
 */
export function directFill(menu: Extract<FillMenu, { state: "choose" }>): string | undefined {
  if (menu.candidates.length !== 1) return undefined;
  const only = menu.candidates[0]!;
  if (only.kind !== "exact" || only.host !== menu.host) return undefined;
  const kinds = fillKinds(menu.fields, only);
  return kinds.length > 0 && !kinds.includes("otp") ? only.ref : undefined;
}

/**
 * Fills the one candidate the person pressed. `menu` is the menu it was pressed in. Nothing is released when the login has
 * nothing to write on this form: the kinds are worked out first, so a press that would write nothing neither spends the ticket
 * nor brings the login's secrets into this worker.
 */
export async function fillChosen(page: FillPage, menu: Extract<FillMenu, { state: "choose" }>, ref: string, deps: FillDeps): Promise<FillResult> {
  const chosen = menu.candidates.find((candidate) => candidate.ref === ref);
  if (!chosen) return { state: "refused" };
  // The kinds the menu's line named for this login. Only these are written (see `fillKinds`): a field the page added or re-labelled
  // after the menu opened, or a value the tab released beyond its own list, never reaches the page. The release request
  // itself cannot be narrowed: it names one item, and the protocol has no field list (docs/design/secrets-fill-release.md).
  const kinds = fillKinds(menu.fields, chosen);
  if (kinds.length === 0) return { state: "nothing" };
  // The page may have navigated since the menu opened: refuse unless it is still the same origin.
  const now = matchItems({ url: page.url, topLevel: page.topLevel }, [], deps.match);
  if (!now.ok || now.page.origin !== menu.origin) return { state: "changed" };
  // The released answer lives only in this block: what reaches `page.fill` is the few values of the kinds above, and the full
  // answer (with the item's addresses and any value beyond them) is not held across the await of the fill.
  let values: FillValues;
  {
    // Read like the candidates: a malformed release (a setup key where a code belongs, an over-long field) fills nothing.
    const answer = readRelease(await deps.release.release({ origin: menu.origin, ticket: menu.ticket, ref }));
    if (!answer) return { state: "refused" };
    if (answer.status !== "ready") return { state: answer.status };
    // The release was an await: the page may have navigated during it. Check again, as close to the fill as the flow
    // gets; the content script checks once more in the page itself (`fillPage`).
    const after = matchItems({ url: page.url, topLevel: page.topLevel }, [], deps.match);
    if (!after.ok || after.page.origin !== menu.origin) return { state: "changed" };
    // The tab said this item matches; check it here too before any value reaches the page.
    const again = matchItems({ url: `${menu.origin}/`, topLevel: true }, [{ id: ref, urls: answer.item.urls }], deps.match);
    // The released item must match the page the way the person was shown it would: an "exact" row for the same stored
    // host. A tab that lists an exact login and releases one saved for another host on the site is a mismatch.
    const match = again.ok && again.matches.length === 1 ? again.matches[0]! : undefined;
    if (!match || match.kind !== chosen.kind || match.host !== chosen.host) return { state: "mismatch" };
    values = {};
    for (const kind of kinds) {
      const value = answer.item[kind];
      if (value !== undefined) values[kind] = value;
    }
  }
  return { state: "filled", outcome: await page.fill(values, menu.origin) };
}
