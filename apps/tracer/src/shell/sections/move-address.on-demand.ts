// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Settings > "Move to a new address" (D478, #784): the owner's side of moving a server to a new address.
 * This is a MOCKUP page. It runs on invented data from {@link ./move-preview}, only in the preview build, and does nothing real.
 *
 * One window, one address per state, so the owner (and the person reviewing the mockup) can link to each:
 *
 *   address → checking (or checks-failed) → ready → tap → moving (or moving-all) → end (or end-all) → tap-end → ended
 *
 * Every state is built from shared parts: the Settings text row, the inset group, the key/value list, the impact review,
 * the step status, the copy command and the status line. This file only decides which parts each state shows and what its
 * words say. Words follow the owner's rule for Simplified Technical English: short, active, one idea per sentence.
 *
 * What wakes up: the checks list runs a few timers, one per check, and only while it is on screen. Nothing polls. A
 * real page would receive the roster by events from the server.
 */
import { createCopyCommand } from "../../../../../packages/ui/src/copy-command";
import { ICONS, icon } from "../../../../../packages/ui/src/icons";
import { createImpactReview, type ImpactReview } from "../../../../../packages/ui/src/impact-review";
import { createInsetGroup } from "../../../../../packages/ui/src/inset-group";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { createSettingRow, type SettingRow } from "../../../../../packages/ui/src/setting-row";
import { statusLine } from "../../../../../packages/ui/src/status-line";
import { mountStepStatus, type StepStatus } from "../../../../../packages/ui/src/step-status";
import { el } from "../../canvas/dom";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import {
  ADDRESS_PATTERN, ADDRESS_RULE, OLD_ADDRESS, ROSTER, ROSTER_ALL_MOVED, SUGGESTED_ADDRESS,
  dnsProof, isHosted, progress, waiting, type Mover, type Moved,
} from "./move-preview";

/** Every state of the owner's flow, in the order a move normally takes them. It is the last part of the window's address. */
export const MOVE_STATES = [
  "address", "checking", "checks-failed", "ready", "tap", "moving", "moving-all", "end", "end-all", "tap-end", "ended",
] as const;
/** One state of the flow. */
export type MoveState = typeof MOVE_STATES[number];

/** The five steps in the bar, and which of them each state belongs to. */
const STEPS = ["Address", "Checks", "Start", "Moving", "Done"] as const;
const STEP_OF: Readonly<Record<MoveState, number>> = {
  address: 0, checking: 1, "checks-failed": 1, ready: 2, tap: 2, moving: 3, "moving-all": 3, end: 3, "end-all": 3, "tap-end": 3, ended: 4,
};
/** Where a click on an earlier step goes. The bar only goes back before the move starts. */
const STEP_HOME: readonly MoveState[] = ["address", "checking", "ready"];

/** The address of one state of the flow. */
export const moveTarget = (state: MoveState): WindowTarget => ({ section: "settings", kind: "move-address", ref: state });

/** What one run of the flow remembers between its states: the address typed, and where a passkey tap leads. */
interface Draft { address: string }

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
  const line = el("p", "ui-setting-note", text);
  return line;
}

/** Registers the page. `open` lets the Settings list and the palette reach it. */
export function registerMoveAddress(registry: WindowRegistry): void {
  const draft: Draft = { address: "" };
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

/** Draws the step bar, the state's body, and returns what to release. */
function mountMove(context: ViewContext, draft: Draft): MountedView {
  const state = MOVE_STATES.find((item) => item === context.target.ref) ?? "address";
  context.setTitle("Move to a new address", "Settings");
  const stop = new AbortController();
  const cleanups: Array<() => void> = [() => stop.abort()];
  const go = (next: MoveState): void => context.replaceTarget(moveTarget(next));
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
    else if (!pill.disabled) pill.addEventListener("click", () => go(STEP_HOME[index]!), { signal: stop.signal });
    item.append(pill);
    bar.append(item);
  }
  const page = el("div", "sh-move");
  context.body.append(bar, page);

  const ctx: Ctx = { page, go, draft, cleanups, signal: stop.signal };
  const draw: Record<MoveState, (ctx: Ctx) => void> = {
    address: drawAddress, checking: (c) => drawChecks(c, false), "checks-failed": (c) => drawChecks(c, true), ready: drawReady,
    tap: (c) => drawTap(c, "moving"), moving: (c) => drawMoving(c, false), "moving-all": (c) => drawMoving(c, true),
    end: (c) => drawEnd(c, false), "end-all": (c) => drawEnd(c, true), "tap-end": (c) => drawTap(c, "ended"), ended: drawEnded,
  };
  draw[state](ctx);
  return { dispose() { for (const clean of cleanups.reverse()) clean(); } };
}

/** What every state's drawing function receives. */
interface Ctx {
  readonly page: HTMLElement;
  readonly go: (next: MoveState) => void;
  readonly draft: Draft;
  readonly cleanups: Array<() => void>;
  readonly signal: AbortSignal;
}

/** The address the flow works on: what was typed, or the suggestion when a state is opened by its link. */
const addressOf = (draft: Draft): string => draft.address || SUGGESTED_ADDRESS;

/** State 1. Type the new address. Nothing changes for anyone yet, and the page says so. */
function drawAddress({ page, go, draft, cleanups }: Ctx): void {
  const group = createInsetGroup("New address");
  const row: SettingRow = createSettingRow({
    id: "move-new-address", title: "Address", layout: "inline",
    explain: "", value: draft.address,
    spec: { kind: "text", default: "", pattern: ADDRESS_PATTERN, rule: ADDRESS_RULE },
    onSave: (value) => { draft.address = String(value); },
  });
  row.root.classList.add("ui-list-tint");
  group.card.append(row.root);
  cleanups.push(() => row.dispose());
  const field = row.root.querySelector<HTMLInputElement>("input")!;
  field.placeholder = SUGGESTED_ADDRESS;
  const check = button("Check address", () => {
    const typed = field.value.trim().toLowerCase();
    if (!ADDRESS_PATTERN.test(typed)) { field.focus(); field.dispatchEvent(new Event("input")); return; }
    draft.address = typed;
    go("checking");
  }, "primary");
  page.append(
    note(`People use ${OLD_ADDRESS} today. After the move they use the new address.`),
    group.root,
    note("A name under my.infraternal.cloud needs no DNS record. Any other name needs a DNS record that proves you own it."),
    note("Nothing changes for anyone until you start the move."),
    actions(check),
  );
}

/** One check of the list: what is checked, and what it shows when it fails. */
interface Check { label: string; failed: string }

/** The checks for an address. A hosted name skips the DNS proof and the DNS pointer. */
function checksFor(address: string): Check[] {
  const hosted = isHosted(address);
  return [
    { label: "The name is free", failed: "Another instance uses this name." },
    ...(hosted ? [] : [
      { label: "DNS proof found", failed: "No proof record yet. Add the record below, then check again." },
      { label: `${address} points to this server`, failed: "The name does not point to this server yet." },
    ]),
    { label: "Certificate issued", failed: "The certificate is not ready." },
    { label: "Answers over HTTPS", failed: "The address does not answer yet." },
  ];
}

/**
 * State 2 and its failed twin. The checks run one after the other, each with the shared step glyph. The failed twin is
 * frozen with the DNS proof failing, and shows the record to add with the shared copy command.
 */
function drawChecks({ page, go, draft, cleanups }: Ctx, failing: boolean): void {
  const address = addressOf(draft);
  const checks = checksFor(address);
  const failAt = failing ? checks.findIndex((check) => check.label === "DNS proof found") : -1;
  const group = createInsetGroup("Checks");
  const glyphs: Array<ReturnType<typeof mountStepStatus>> = [];
  const details: HTMLElement[] = [];
  for (const check of checks) {
    const row = el("div", "sh-move-check");
    const glyph = el("span");
    const text = el("div", "sh-move-check-text");
    text.append(el("span", "sh-move-check-label", check.label));
    const detail = el("span", "sh-move-check-detail");
    detail.hidden = true;
    details.push(detail);
    text.append(detail);
    row.append(glyph, text);
    glyphs.push(mountStepStatus(glyph, "pending"));
    group.card.append(row);
  }
  const status = el("div", "ui-status-line");
  status.setAttribute("role", "status");
  const line = statusLine(status);
  const proceed = button("Continue", () => go("ready"), "primary");
  const again = button("Check again", () => go("checking"), "primary");
  const change = button("Change address", () => go("address"));
  proceed.disabled = true;
  const set = (index: number, state: StepStatus): void => glyphs[index]!.set(state);
  const fail = (index: number): void => {
    set(index, "failed");
    details[index]!.textContent = checks[index]!.failed;
    details[index]!.hidden = false;
  };
  page.append(note(`Checking ${address}.`), group.root, status);
  if (failing) {
    for (let i = 0; i < checks.length; i++) {
      if (i < failAt) set(i, "done"); else if (i === failAt) fail(i);
    }
    line.set("error", "The DNS proof is missing. Nothing changed.");
    const proof = createCopyCommand(dnsProof(address), { label: "Copy the DNS record" });
    page.append(
      el("h3", "ui-kv-group", "Add this record to DNS"),
      proof.root,
      actions(change, again),
    );
    return;
  }
  line.set("idle", "Checking…");
  page.append(actions(change, proceed));
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let index = 0;
  let timer = 0;
  const step = (): void => {
    if (index > 0) set(index - 1, "done");
    if (index === checks.length) { line.set("ok", "All checks passed."); proceed.disabled = false; return; }
    set(index, "running");
    index++;
    timer = window.setTimeout(step, reduce ? 120 : 650);
  };
  step();
  cleanups.push(() => window.clearTimeout(timer));
}

/** State 3. What starting does, in the shared impact review, and the way to start. */
function drawReady({ page, go, draft, cleanups }: Ctx): void {
  const address = addressOf(draft);
  const review: ImpactReview = createImpactReview({
    notice: { text: "Starting the move needs your passkey.", tone: "info" },
    sections: [
      { title: "What happens when you start", points: [
        { text: `${address} becomes the main address.` },
        { text: `${OLD_ADDRESS} stays up while the move window is open. It sends people to ${address}.` },
        { text: "Each browser moves its keys by itself when it opens the old address. Nobody taps." },
        { text: "Each person makes one new passkey on the new address. That is one tap." },
        { text: "Machines get the new address from this server. They keep both addresses." },
      ] },
      { title: "What you do by hand", points: [
        { text: "Add the home-screen web app again on each phone.", tone: "warn" },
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

/**
 * The passkey tap (the owner's rule: report every new tap as a question). The real tap is the browser's own sheet. This
 * state shows what the page does while the sheet is open, then moves on after a short wait in the mockup.
 */
function drawTap({ page, go, cleanups }: Ctx, then: MoveState): void {
  const group = createInsetGroup();
  const row = el("div", "sh-move-tap");
  const mark = el("span", "sh-move-tap-icon");
  mark.innerHTML = icon(ICONS.key);
  const text = el("div", "sh-move-tap-text");
  text.append(
    el("strong", "", then === "ended" ? "Confirm that you end the move window" : "Confirm that you start the move"),
    el("span", "", "Use your passkey when your browser asks."),
  );
  row.append(mark, text);
  group.card.append(row);
  const status = el("div", "ui-status-line");
  status.setAttribute("role", "status");
  statusLine(status).set("idle", "Waiting for your passkey…");
  const cancel = button("Cancel", () => go(then === "ended" ? "end" : "ready"));
  page.append(group.root, status, actions(cancel));
  const timer = window.setTimeout(() => go(then), 2600);
  cleanups.push(() => window.clearTimeout(timer));
}

/** The facts at the top of the moving page: both addresses, when the window opened, and how it ends. */
function windowFacts(address: string, roster: readonly Moved[]): KeyValueRow[] {
  const line = (kind: Mover): string => { const { moved, total } = progress(roster, kind); return `${moved} of ${total} moved`; };
  return [
    { group: "Move window", key: "New address", value: address },
    { group: "Move window", key: "Old address", value: `${OLD_ADDRESS} (sends people to the new address)` },
    { group: "Move window", key: "Opened", value: "Dec 7, 09:12" },
    { group: "Move window", key: "Ends", value: "When you end it" },
    { group: "Progress", key: "People", value: line("People") },
    { group: "Progress", key: "Browsers", value: line("Browsers") },
    { group: "Progress", key: "Machines", value: line("Machines") },
  ];
}

/** The "Not moved yet" rows: one per person, browser or machine that still uses the old address, grouped with a count. */
function waitingRows(roster: readonly Moved[]): KeyValueRow[] {
  const count = (kind: Mover): number => waiting(roster).filter((row) => row.kind === kind).length;
  return waiting(roster).map((row): KeyValueRow => ({ group: `${row.kind} (${count(row.kind)})`, key: row.name, value: row.waiting, mark: "warn" }));
}

/**
 * State 4 (and its "everyone moved" twin). The window is open. The page lists what still uses the old address, so the
 * owner knows what ending the window costs. When the list is empty it says so, and ending has nothing to lose.
 */
function drawMoving({ page, go, draft, cleanups }: Ctx, everyone: boolean): void {
  const roster = everyone ? ROSTER_ALL_MOVED : ROSTER;
  const facts = createKeyValueList("Move window");
  facts.set(windowFacts(addressOf(draft), roster), true);
  cleanups.push(() => facts.dispose());
  const open = waiting(roster);
  const list = createKeyValueList("Not moved yet");
  page.append(facts.root);
  if (open.length) {
    list.set(waitingRows(roster), true);
    page.append(note(`Not moved yet: ${open.length} still use the old address.`), list.root);
  } else {
    page.append(note("Not moved yet: nobody. Everyone has moved. You can end the move window."));
  }
  cleanups.push(() => list.dispose());
  page.append(actions(button("End move window…", () => go(everyone ? "end-all" : "end"), everyone ? "primary" : "secondary")));
}

/** State 5. What ending costs. Anyone still on the old address loses it: the review names them. */
function drawEnd({ page, go, draft, cleanups }: Ctx, everyone: boolean): void {
  const address = addressOf(draft);
  const open = waiting(everyone ? ROSTER_ALL_MOVED : ROSTER);
  const lose = (kind: Mover): string[] => open.filter((row) => row.kind === kind).map((row) => row.name);
  const people = lose("People"), browsers = lose("Browsers"), machines = lose("Machines");
  const review = createImpactReview({
    ...(open.length ? { notice: { text: `${open.length} still use the old address. They lose it when you end the window.`, tone: "warn" as const } } : {}),
    sections: [
      { title: "What happens when you end it", points: [
        { text: `${OLD_ADDRESS} only sends pages to ${address}. It stops accepting old passkeys.` },
        { text: "Browsers can no longer move their keys by themselves." },
        { text: "You cannot open the window again. You can move to another address later." },
      ] },
      ...(open.length ? [{ title: "Who loses the old address", points: [
        ...people.map((name) => ({ text: `${name} signs in with a QR code or the recovery key.`, tone: "warn" as const })),
        ...browsers.map((name) => ({ text: `${name} signs in with a QR code or the recovery key.`, tone: "warn" as const })),
        ...machines.map((name) => ({ text: `${name} must join again.`, tone: "danger" as const })),
      ] }] : [{ title: "Who loses the old address", points: [{ text: "Nobody. Everyone has moved.", tone: "ok" as const }] }]),
    ],
    actions: [
      { label: "Keep window open", tone: "secondary", initialFocus: true, run: () => go(everyone ? "moving-all" : "moving") },
      { label: "End move window", tone: open.length ? "danger" : "primary", run: () => go("tap-end") },
    ],
  });
  page.append(review.root);
  cleanups.push(() => review.dispose());
}

/** State 6. The move is over. Says what the old address does now, and what is left to do. */
function drawEnded({ page, draft, cleanups }: Ctx): void {
  const list = createKeyValueList("Move finished");
  list.set([
    { group: "Now", key: "Main address", value: addressOf(draft), mark: "ok" },
    { group: "Now", key: "Old address", value: `${OLD_ADDRESS} sends pages to the new address` },
    { group: "Now", key: "Old passkeys", value: "Stopped", mark: "ok" },
    { group: "Closed", key: "Window", value: "Dec 7 to Dec 21 (14 days)" },
    { group: "Closed", key: "Moved", value: "9 of 11" },
    { group: "Still on the old address", key: "laptop-ana", value: "Must join again", mark: "warn" },
  ], true);
  cleanups.push(() => list.dispose());
  page.append(note("The move is finished."), list.root, note("People who did not move sign in with a QR code or the recovery key."));
}
