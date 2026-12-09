// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Settings > "Move to a new address" (D478 as amended M1-M5, #784): the owner's side of moving this server to a new address.
 *
 * One window, one address per state, so the owner can link to each:
 *
 *   address → checking (or checks-failed) → ready → tap → (the page moves to the new address) → moving → end → tap-end → ended
 *
 * The server is the truth: every mount reads the move roster first, and a state that does not fit the server's state (a
 * link to "end" with no open move, say) falls back to the one that does. Starting needs one passkey tap bound to the exact
 * address, ending needs one more (M5). Ending is allowed at any time (M1): the page first lists who loses access.
 * "Move back" ends the move the other way, for a new address that broke during the window.
 *
 * Every state is built from shared parts: the Settings text row, the inset group, the key/value list, the impact review,
 * the step status and the status line. This file only decides which parts each state shows and what its words say.
 *
 * What wakes up: one roster read per mount and one reachability check on the checks state. Nothing polls; the roster is
 * read again when the owner opens the page again.
 */
import { ICONS, icon } from "../../../../../packages/ui/src/icons";
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { createInsetGroup } from "../../../../../packages/ui/src/inset-group";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { createSettingRow, type SettingRow } from "../../../../../packages/ui/src/setting-row";
import { statusLine } from "../../../../../packages/ui/src/status-line";
import { mountStepStatus } from "../../../../../packages/ui/src/step-status";
import { el } from "../../canvas/dom";
import { checkNewAddress, endMove, originOf, readMoveRoster, startMove, type MoveRoster } from "../../move-client";
import { deviceName, safeAuthMessage } from "../../onboarding";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";

/** Every state of the owner's flow, in the order a move normally takes them. It is the last part of the window's address. */
export const MOVE_STATES = ["address", "checking", "checks-failed", "ready", "tap", "moving", "end", "back", "tap-end", "ended"] as const;
/** One state of the flow. */
export type MoveState = typeof MOVE_STATES[number];

/** The five steps in the bar. */
const STEPS = ["Address", "Checks", "Start", "Moving", "Done"] as const;
/** Which step of the bar each state belongs to. */
const STEP_OF: Readonly<Record<MoveState, number>> = {
  address: 0, checking: 1, "checks-failed": 1, ready: 2, tap: 2, moving: 3, end: 3, back: 3, "tap-end": 3, ended: 4,
};
/** Where a click on an earlier step goes. The bar only goes back before the move starts. */
const STEP_HOME: readonly MoveState[] = ["address", "checking", "ready"];
/** The states that belong to an open move; the others belong to no move or to an ended one. */
const OPEN_STATES: ReadonlySet<MoveState> = new Set(["moving", "end", "back", "tap-end"]);

/** The address of one state of the flow. */
export const moveTarget = (state: MoveState): WindowTarget => ({ section: "settings", kind: "move-address", ref: state });

/**
 * What one run of the flow remembers between its states: the checked origin, why the check failed, and which way the
 * owner chose to end the move. Opening a later state by its link without a checked origin goes back to "address".
 */
interface Draft { origin: string; failure: "unreachable" | "other-server" | ""; keep: "new" | "old" }

/** A button in the shared action style. */
function button(label: string, run: () => void, tone: "primary" | "secondary" | "danger" = "secondary"): HTMLButtonElement {
  const control = el("button", `ui-btn ui-btn-${tone}`, label);
  control.type = "button";
  control.addEventListener("click", run);
  return control;
}

/** The row of buttons under a state. Primary last, so the eye ends on the way forward. */
function actions(...buttons: HTMLButtonElement[]): HTMLElement {
  const row = el("div", "sh-move-actions");
  row.append(...buttons);
  return row;
}

/** One plain sentence under a card. */
function note(text: string): HTMLElement {
  return el("p", "ui-setting-note", text);
}

/** A status line with its first sentence. */
function status(state: "idle" | "ok" | "error", text: string): { root: HTMLElement; set: ReturnType<typeof statusLine>["set"] } {
  const root = el("div", "ui-status-line");
  root.setAttribute("role", "status");
  const line = statusLine(root);
  line.set(state, text);
  return { root, set: (next, words) => line.set(next, words) };
}

/** The host part of an origin, for sentences. */
const hostOf = (origin: string): string => { try { return new URL(origin).host; } catch { return origin; } };

/** A date for the facts list, in the person's own locale and time zone. */
const when = (seconds: number): string => new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

/** Registers the page for the owner and administrators. The server refuses every move action to anyone but the owner. */
export function registerMoveAddress(registry: WindowRegistry): void {
  const draft: Draft = { origin: "", failure: "", keep: "new" };
  registry.register({
    section: "settings", kind: "move-address", title: "Move to a new address", icon: ICONS.publish, order: 70, persist: false,
    route: {
      format: (state) => state ? ["move-address", state] : ["move-address"],
      parse(parts) {
        if (parts[0] !== "move-address") return undefined;
        if (parts.length === 1) return "address";
        const state = MOVE_STATES.find((item) => item === parts[1]);
        return parts.length === 2 ? state : undefined;
      },
    },
    navigation: () => "",
    mount: (context) => mountMove(context, draft),
  });
}

/** What every state's drawing function receives. */
interface Ctx {
  readonly page: HTMLElement;
  readonly go: (next: MoveState) => void;
  readonly draft: Draft;
  readonly roster: MoveRoster;
  readonly cleanups: Array<() => void>;
  readonly signal: AbortSignal;
}

/**
 * The state to draw: the one asked for when it fits the server's state, else the nearest one that does. An open move
 * always shows the window; no open move never shows it. A state past "address" needs a checked origin from this run.
 */
function fitState(asked: MoveState, roster: MoveRoster, draft: Draft): MoveState {
  const open = roster.move?.state === "open";
  if (open) return OPEN_STATES.has(asked) ? asked : "moving";
  if (OPEN_STATES.has(asked)) return roster.move?.state === "ended" ? "ended" : "address";
  if (asked === "ended") return roster.move?.state === "ended" ? "ended" : "address";
  if (asked !== "address" && !draft.origin) return "address";
  return asked;
}

/** Draws the step bar, reads the roster, then draws the state's body. Returns what to release. */
function mountMove(context: ViewContext, draft: Draft): MountedView {
  const asked = MOVE_STATES.find((item) => item === context.target.ref) ?? "address";
  context.setTitle("Move to a new address", "Settings");
  const stop = new AbortController();
  const cleanups: Array<() => void> = [() => stop.abort()];
  const go = (next: MoveState): void => context.replaceTarget(moveTarget(next));
  const page = el("div", "sh-move");
  const loading = status("idle", "Reading the move…");
  page.append(loading.root);
  context.body.append(page);
  void readMoveRoster().then((roster) => {
    if (stop.signal.aborted) return;
    const state = fitState(asked, roster, draft);
    if (state !== asked) { go(state); return; }
    loading.root.remove();
    page.before(stepBar(state, go, stop.signal));
    const ctx: Ctx = { page, go, draft, roster, cleanups, signal: stop.signal };
    const draw: Record<MoveState, (ctx: Ctx) => void> = {
      address: drawAddress, checking: drawChecks, "checks-failed": drawChecks, ready: drawReady, tap: drawStartTap,
      moving: drawMoving, end: (c) => drawEnd(c, "new"), back: (c) => drawEnd(c, "old"), "tap-end": drawEndTap, ended: drawEnded,
    };
    draw[state](ctx);
  }, (error: unknown) => {
    if (!stop.signal.aborted) loading.set("error", safeAuthMessage(error));
  });
  return { dispose() { for (const clean of cleanups.reverse()) clean(); } };
}

/** The five-step bar. Earlier steps are buttons only before the move starts. */
function stepBar(state: MoveState, go: (next: MoveState) => void, signal: AbortSignal): HTMLElement {
  const at = STEP_OF[state];
  const bar = el("ol", "sh-step-bar");
  bar.setAttribute("aria-label", "Move steps");
  for (const [index, name] of STEPS.entries()) {
    const item = el("li", "sh-step-item");
    item.dataset.state = index < at ? "done" : index === at ? "current" : "todo";
    const pill = el("button", "sh-step-pill", name);
    pill.type = "button";
    pill.disabled = !(index < at && at <= 2);
    if (index === at) pill.setAttribute("aria-current", "step");
    else if (!pill.disabled) pill.addEventListener("click", () => go(STEP_HOME[index]!), { signal });
    item.append(pill);
    bar.append(item);
  }
  return bar;
}

/** State 1. Type the new address. Nothing changes for anyone yet, and the page says so. */
function drawAddress({ page, go, draft, cleanups }: Ctx): void {
  const group = createInsetGroup("New address");
  const row: SettingRow = createSettingRow({
    id: "move-new-address", title: "Address", layout: "inline",
    explain: "", value: draft.origin ? hostOf(draft.origin) : "",
    spec: { kind: "text", default: "", pattern: /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,}(:\d{1,5})?$/, rule: "Use a name such as infra.example.org: letters, digits, hyphens and dots." },
    onSave: () => undefined,
  });
  row.root.classList.add("ui-list-tint");
  group.card.append(row.root);
  cleanups.push(() => row.dispose());
  const field = row.root.querySelector<HTMLInputElement>("input")!;
  field.placeholder = "infra.example.org";
  const check = button("Check address", () => {
    const origin = originOf(field.value);
    if (!origin || origin === location.origin) { field.focus(); field.dispatchEvent(new Event("input")); return; }
    draft.origin = origin;
    go("checking");
  }, "primary");
  page.append(
    note(`People use ${location.host} today. After the move they use the new address.`),
    group.root,
    note("Before you check: the name must point to this server, and its certificate must be ready."),
    note("Nothing changes for anyone until you start the move."),
    actions(check),
  );
}

/**
 * State 2 and its failed twin. This browser asks the new address for a proof that only this server can make, so a pass
 * means DNS, the certificate and the proxy all work for people too. A failure names what to fix.
 */
function drawChecks({ page, go, draft, signal }: Ctx): void {
  const group = createInsetGroup("Checks");
  const rows = [
    { label: `${hostOf(draft.origin)} answers over HTTPS`, failed: "No answer with a trusted certificate. Check DNS, the certificate and the proxy." },
    { label: "It reaches this server", failed: "The name reaches a different server. Check the proxy." },
  ].map((check) => {
    const row = el("div", "sh-move-check");
    const glyph = el("span");
    const text = el("div", "sh-move-check-text");
    const detail = el("span", "sh-move-check-detail", check.failed);
    detail.hidden = true;
    text.append(el("span", "sh-move-check-label", check.label), detail);
    row.append(glyph, text);
    group.card.append(row);
    return { step: mountStepStatus(glyph, "pending"), detail };
  });
  const line = status("idle", "Checking…");
  const proceed = button("Continue", () => go("ready"), "primary");
  const again = button("Check again", () => go("checking"));
  const change = button("Change address", () => go("address"));
  proceed.disabled = true;
  again.hidden = true;
  page.append(note(`Checking ${hostOf(draft.origin)}.`), group.root, line.root, actions(change, again, proceed));
  rows[0]!.step.set("running");
  void checkNewAddress(draft.origin, signal).then((result) => {
    if (signal.aborted) return;
    if (result.ok) {
      rows[0]!.step.set("done"); rows[1]!.step.set("done");
      line.set("ok", "All checks passed.");
      proceed.disabled = false;
      return;
    }
    const failed = result.reason === "unreachable" ? 0 : 1;
    if (failed === 1) rows[0]!.step.set("done");
    rows[failed]!.step.set("failed");
    rows[failed]!.detail.hidden = false;
    line.set("error", "The check failed. Nothing changed.");
    again.hidden = false;
  }, (error: unknown) => {
    if (signal.aborted) return;
    rows[0]!.step.set("failed");
    line.set("error", safeAuthMessage(error));
    again.hidden = false;
  });
}

/** State 3. What starting does, in the shared impact review, and the way to start. */
function drawReady({ page, go, draft, cleanups }: Ctx): void {
  const to = hostOf(draft.origin);
  const review: ImpactReview = createImpactReview({
    notice: { text: "Starting the move needs your passkey.", tone: "info" },
    sections: [
      { title: "What happens when you start", points: [
        { text: `${to} becomes the main address.` },
        { text: `${location.host} stays up while the move window is open. It sends each browser to ${to}.` },
        { text: "Each browser moves its sign-in by itself when it opens the old address. Nobody taps." },
        { text: `Each person makes a passkey for ${to} at their first sign-in there. They use the old passkey once, then make the new one.` },
        { text: "Machines get the new address from this server. They keep the old one as a fallback." },
      ] },
      { title: "What you do by hand", points: [
        { text: "Add the home-screen web app again on each phone.", tone: "warn" },
        { text: "Update the browser extension to a build for the new address.", tone: "warn" },
        { text: "Change the redirect address at your sign-in provider, if you use one.", tone: "warn" },
      ] },
    ],
    actions: [
      { label: "Back", tone: "secondary", run: () => go("checking") },
      { label: "Start move", tone: "primary", initialFocus: true, run: () => go("tap") },
    ],
  });
  page.append(review.root);
  cleanups.push(() => review.dispose());
}

/** The tap card both taps share: what the passkey confirms, and the status line under it. */
function tapCard(page: HTMLElement, title: string, back: () => void): { set: ReturnType<typeof status>["set"]; cancel: HTMLButtonElement } {
  const group = createInsetGroup();
  const row = el("div", "sh-move-tap");
  const mark = el("span", "sh-move-tap-icon");
  mark.innerHTML = icon(ICONS.key);
  const text = el("div", "sh-move-tap-text");
  text.append(el("strong", "", title), el("span", "", "Use your passkey when your browser asks."));
  row.append(mark, text);
  group.card.append(row);
  const line = status("idle", "Waiting for your passkey…");
  const cancel = button("Back", back);
  page.append(group.root, line.root, actions(cancel));
  return { set: line.set, cancel };
}

/**
 * Tap 1 (M5). The tap is bound to this exact address. After the start this page is on the old address, which now only
 * hands browsers over, so it loads again: the handoff screen takes this browser to the new address with no tap (M4).
 */
function drawStartTap({ page, go, draft, signal }: Ctx): void {
  const { set, cancel } = tapCard(page, `Confirm that you move to ${hostOf(draft.origin)}`, () => go("ready"));
  void startMove(deviceName(), draft.origin).then(() => {
    set("ok", `Started. Opening ${hostOf(draft.origin)}…`);
    cancel.disabled = true;
    location.reload();
  }, (error: unknown) => {
    if (!signal.aborted) set("error", safeAuthMessage(error));
  });
}

/** The facts at the top of the moving page: both addresses, when the window opened, and how far the move is. */
function windowFacts(roster: MoveRoster): KeyValueRow[] {
  const move = roster.move!;
  const count = <T extends { moved: boolean }>(rows: readonly T[]): string => `${rows.filter((row) => row.moved).length} of ${rows.length} moved`;
  return [
    { group: "Move window", key: "New address", value: hostOf(move.new_origin) },
    { group: "Move window", key: "Old address", value: `${hostOf(move.previous_origin)} (sends browsers to the new address)` },
    { group: "Move window", key: "Opened", value: when(move.started_at) },
    { group: "Move window", key: "Ends", value: "When you end it" },
    { group: "Progress", key: "People", value: count(roster.people) },
    // The server lists only browsers that still have a sign-in on the old address: moved ones have none there to count.
    { group: "Progress", key: "Browsers", value: roster.browsers.length ? `${roster.browsers.length} still on the old address` : "All moved" },
    { group: "Progress", key: "Machines", value: count(roster.machines) },
  ];
}

/** Everything that still uses the old address, by kind. */
function waiting(roster: MoveRoster): { people: string[]; browsers: string[]; machines: string[] } {
  return {
    people: roster.people.filter((row) => !row.moved).map((row) => row.name || row.username),
    browsers: roster.browsers.filter((row) => !row.moved).map((row) => `${row.username} · ${row.device}`),
    machines: roster.machines.filter((row) => !row.moved).map((row) => row.name ?? row.id),
  };
}

/** The "Not moved yet" rows: one per person, browser or machine that still uses the old address, grouped with a count. */
function waitingRows(roster: MoveRoster): KeyValueRow[] {
  const open = waiting(roster);
  const rows = (group: string, names: string[], value: string): KeyValueRow[] =>
    names.map((name) => ({ group: `${group} (${names.length})`, key: name, value, mark: "warn" as const }));
  return [
    ...rows("People", open.people, "No passkey for the new address yet"),
    ...rows("Browsers", open.browsers, "Has not opened the old address"),
    ...rows("Machines", open.machines, "Still uses the old address"),
  ];
}

/**
 * State 4. The window is open. The page lists what still uses the old address, so the owner knows what ending the window
 * costs. When the list is empty it says so, and ending has nothing to lose.
 */
function drawMoving({ page, go, roster, cleanups }: Ctx): void {
  const facts = createKeyValueList("Move window");
  facts.set(windowFacts(roster), true);
  cleanups.push(() => facts.dispose());
  page.append(facts.root);
  const rows = waitingRows(roster);
  if (rows.length) {
    const list = createKeyValueList("Not moved yet");
    list.set(rows, true);
    cleanups.push(() => list.dispose());
    page.append(note(`Not moved yet: ${rows.length} still use the old address.`), list.root);
  } else {
    page.append(note("Not moved yet: nobody. Everyone has moved. You can end the move window."));
  }
  page.append(actions(
    button("Move back…", () => go("back")),
    button("End move window…", () => go("end"), rows.length ? "secondary" : "primary"),
  ));
}

/**
 * State 5 and its "move back" twin (M1). What ending costs: anything still on the address that goes away loses access,
 * and the review names each. Moving back costs the new address instead: new passkeys and sign-ins made there.
 */
function drawEnd({ page, go, draft, roster, cleanups }: Ctx, keep: "new" | "old"): void {
  const move = roster.move!;
  const from = hostOf(move.previous_origin), to = hostOf(move.new_origin);
  const open = waiting(roster);
  const lost = open.people.length + open.browsers.length + open.machines.length;
  const review = keep === "new" ? createImpactReview({
    ...(lost ? { notice: { text: `${lost} still use ${from}. They lose access when you end the window.`, tone: "warn" as const } } : {}),
    sections: [
      { title: "What happens when you end it", points: [
        { text: `${from} only names ${to}. It stops accepting old passkeys and holds no sign-ins.` },
        { text: "Browsers can no longer move their sign-in by themselves." },
        { text: "You cannot open this window again. You can move to another address later." },
        { text: `Keep ${from} in your name until then: give it up only after the window ends.` },
      ] },
      ...(lost ? [{ title: "Who loses access", points: [
        ...open.people.map((name) => ({ text: `${name} signs in with a QR code from a signed-in device or the recovery key (24-hour wait).`, tone: "warn" as const })),
        ...open.browsers.map((name) => ({ text: `${name} signs in again.`, tone: "warn" as const })),
        ...open.machines.map((name) => ({ text: `${name} keeps ${from} as a fallback only. Bring it online first, or it must join again.`, tone: "danger" as const })),
      ] }] : [{ title: "Who loses access", points: [{ text: "Nobody. Everyone has moved.", tone: "ok" as const }] }]),
    ],
    actions: [
      { label: "Keep window open", tone: "secondary", initialFocus: true, run: () => go("moving") },
      { label: "End move window", tone: lost ? "danger" : "primary", run: () => { draft.keep = "new"; go("tap-end"); } },
    ],
  }) : createImpactReview({
    notice: { text: `Use this when ${to} does not work. The server goes back to ${from}.`, tone: "warn" },
    sections: [
      { title: "What happens when you move back", points: [
        { text: `${from} is the main address again. ${to} stops answering for this server.` },
        { text: `Passkeys made for ${to} are removed. Old passkeys keep working.` },
        { text: `Browsers that moved sign in again on ${from} with their old passkey.` },
        { text: `Machines get ${from} back from this server.` },
      ] },
    ],
    actions: [
      { label: "Keep window open", tone: "secondary", initialFocus: true, run: () => go("moving") },
      { label: "Move back", tone: "danger", run: () => { draft.keep = "old"; go("tap-end"); } },
    ],
  });
  page.append(review.root);
  cleanups.push(() => review.dispose());
}

/** Tap 2 (M5): ends the move the way the owner chose. Moving back leaves this address, so the page goes to the old one. */
function drawEndTap({ page, go, draft, roster, signal }: Ctx): void {
  const move = roster.move!;
  const back = draft.keep === "old";
  const { set, cancel } = tapCard(page, back ? `Confirm that you move back to ${hostOf(move.previous_origin)}` : "Confirm that you end the move window", () => go(back ? "back" : "end"));
  void endMove(deviceName(), draft.keep).then(() => {
    cancel.disabled = true;
    if (back) { set("ok", `Moved back. Opening ${hostOf(move.previous_origin)}…`); location.assign(`${move.previous_origin}/`); return; }
    go("ended");
  }, (error: unknown) => {
    if (!signal.aborted) set("error", safeAuthMessage(error));
  });
}

/** State 6. The move is over. Says what the old address does now. */
function drawEnded({ page, roster, cleanups }: Ctx): void {
  const move = roster.move!;
  const list = createKeyValueList("Move finished");
  list.set([
    { group: "Now", key: "Main address", value: hostOf(move.new_origin), mark: "ok" },
    { group: "Now", key: "Old address", value: `${hostOf(move.previous_origin)} only names the new address` },
    { group: "Now", key: "Old passkeys", value: "Removed", mark: "ok" },
    { group: "Closed", key: "Window", value: `${when(move.started_at)} to ${move.ended_at ? when(move.ended_at) : "now"}` },
  ], true);
  cleanups.push(() => list.dispose());
  page.append(note("The move is finished."), list.root, note("People who did not move sign in with a QR code from a signed-in device or the recovery key."));
}
