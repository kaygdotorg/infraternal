/**
 * The privileged-access consent, in place (#215, D286; D139 root needs explicit consent, D141 H13 the consent and "apply to all N hosts
 * that allow sudo", H14 a small confirm, never a popup, never automatic). It is the pane that opens under the "Access level" row
 * of the machine popover's Host tab, and goes through these steps with the shared step transition (the sign-in card's spring):
 *
 *   consent  → password  → progress → done           (the way forward)
 *                 ↑  wrong password: the same step says so, the field is empty again, nothing shakes
 *   offline / no answer: one step that says nothing changed, with retry and close
 *
 * - Consent: the question in everyday words and three icon buttons with warm tooltips: ? (what this changes, the docs), × (not
 *   now), ✓ (continue). Nothing is asked of the machine until ✓.
 * - Password: which secret and why. The machine decides: "Your sudo password for kayg" or "Your doas password for kayg" when the
 *   person can use them, otherwise "The root password for build-01" (and when sudo is installed but this person may not use it,
 *   the step says so in one line instead of failing later). One field, Enter or ✓ sends, and one quiet line: used once, never
 *   stored or logged.
 * - Progress: the shared spinner with a warm tooltip that says what is happening (D139); with several machines one line each.
 * - Several machines (bulk): one consent and one password for every machine that allows sudo; the others are named and left out.
 *
 * - Passwordless sudo (D139): consent, then one confirm with the passkey, no field.
 * - Anything the machine or server refuses before or after a try (open terminals, the two-try wait, a dismissed passkey, a
 *   rolled-back install) is one step with the service's sentence, Try again and Close.
 *
 * The same pane also fills a window of its own in the app shell (`shell/sections/host-access.ts`, #824): `onClose`
 * then closes that window.
 *
 * Escape closes the pane first (it owns that key), and the popover after it. What the machine reports and what happens on a try come from the instance's `PrivilegeService` (sessions/privilege.ts);
 * this file only asks. Nothing is asked of the machine until the person presses ✓ on the consent.
 */
import { ICON_ALERT, icon } from "../../../../../packages/ui/src/icons";
import { PaneStepper } from "../../../../../packages/ui/src/pane-stepper";
import { createSpinner } from "../../../../../packages/ui/src/spinner";
import { mountStepStatus } from "../../../../../packages/ui/src/step-status";
import { installTooltipStyles } from "../../../../../packages/ui/src/tooltip";
import { tick } from "../../../../../packages/ui/src/tick";
import type { KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import { el } from "../dom";
import { markOneOffSecret } from "../../secret-input-attrs";
import { SESSION_ICON } from "../views/icons";
import type { Ctx } from "../context";
import type { Method, Outcome, PrivilegeService, Probe, Stage } from "../sessions/privilege";

/** Icon paths (a question mark in a circle) for the "what does this change" button. */
const QUESTION = '<path d="M9.2 9.4a2.9 2.9 0 1 1 4.3 2.5c-.9.5-1.5 1.1-1.5 2.1M12 17.6v.01"/><circle cx="12" cy="12" r="9"/>';
/** Icon paths (a cross) for the "not now" button. */
const CROSS = '<path d="m7 7 10 10M17 7 7 17"/>';
/** Icon paths (a tick) for the "continue" button. */
const TICK = '<path d="m5.5 12.5 4 4 9-9"/>';

/** The progress line for each stage of one machine's upgrade; `typed` says a password was sent (not so for passwordless sudo). */
const STAGE_WORDS: Record<Stage, (host: string, typed: boolean) => string> = {
  checking: (host, typed) => typed ? `Checking the password on ${host}…` : `Checking sudo on ${host}…`,
  installing: (host) => `Installing the system service on ${host}…`,
  starting: (host) => `Starting the infraternal agent on ${host}…`,
  handover: (host) => `Handing ${host} over…`,
};

/** What a consent pane needs: the privilege service, the account name to show for a host, and a callback that repaints the row after a change. */
export interface PrivilegeCardEnv {
  service: PrivilegeService;
  loginOf(host: string): string;
  /** Repaints the row (its mark and value) after a change. */
  refresh(): void;
  /** Opens the docs about full access. Absent where there are no docs: the ? button is then left out. */
  docs?(): void;
  /** Called after the pane closed (its window closes with it). */
  onClose?(): void;
}
/** The consent pane for one machine. `toggle` opens or closes it, `close` closes it (and stops following a run in progress), `isOpen` says which, `dispose` closes it and removes it and its timers. */
export interface PrivilegeCard { readonly el: HTMLElement; toggle(): void; close(): void; isOpen(): boolean; dispose(): void }

/** Joins names for a sentence: "a", "a and b", "a, b and c". */
const listJoin = (names: string[]): string => names.length < 2 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;

/**
 * Builds the consent pane for `host`, closed. Nothing is asked of the machine until the person presses the tick on the consent step.
 * It handles one machine, or every machine in the current selection that allows sudo when several are selected. The password is
 * sent to the service once and never stored or logged by the pane.
 */
export function createPrivilegeCard(host: string, env: PrivilegeCardEnv): PrivilegeCard {
  installTooltipStyles();
  const { service } = env;
  /** The name people read for a machine. */
  const nm = (h: string): string => service.nameOf?.(h) ?? h;
  let finished = false;
  const root = el("div", "ui-kv-panel cl-pv");
  const clip = el("div", "cl-pv-clip");
  const card = el("div", "cl-pv-card");
  const viewport = el("div", "cl-pv-viewport");
  card.append(viewport);
  clip.append(card);
  root.append(clip);
  let stepper = new PaneStepper(viewport);
  let open = false;
  let busy = false;
  let timer = 0;
  /**
   * The step generation: every step drawn and every close moves it on. An answer that arrives for an older generation (a slow
   * probe, a second click's probe, a late `prepare`) is dropped, so it can never replace the step the person is on.
   */
  let generation = 0;
  /** Starts a new generation and returns it, for the continuations of the step being drawn to check against. */
  const nextStep = (): number => ++generation;
  /** Aborted when the pane closes during a run, so the service stops following an upgrade nobody watches any more. */
  let watching: AbortController | undefined;

  const names = (): string[] => service.selection(host);
  const bulk = (): boolean => names().length > 1;
  const targets = (): string[] => (bulk() ? service.sudoHosts(host) : [host]);
  const left = (): string[] => names().filter((h) => !targets().includes(h));

  // The popover scrolls inside its window: as the pane's height changes (a step, an error line) the whole pane stays in view.
  const follow = new ResizeObserver(() => { if (open) card.scrollIntoView({ block: "nearest" }); });
  follow.observe(card);

  // ---- pieces ---------------------------------------------------------------------------------------------------------
  const text = (cls: string, value: string): HTMLElement => el("p", cls, value);
  /**
   * One of the pane's round icon buttons. It turns itself off when pressed, since every press leaves the step (a second press
   * would ask the machine twice); `stays` leaves that to `run`, for a press that may keep the step (an empty password).
   */
  const iconButton = (cls: string, label: string, paths: string, run: () => void, stays = false): HTMLButtonElement => {
    const b = el("button", cls);
    b.type = "button";
    b.dataset.tip = label;
    // The buttons sit under the text and the password field: their tip goes below, so it never covers what is being typed.
    b.dataset.tipSide = "bottom";
    b.setAttribute("aria-label", label);
    b.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${paths}</svg>`;
    b.addEventListener("click", () => {
      if (b.disabled) return;
      if (!stays) b.disabled = true;
      run();
    });
    return b;
  };
  const bar = (...buttons: HTMLElement[]): HTMLElement => { const b = el("div", "ui-confirm-bar cl-pv-actions"); b.append(...buttons); return b; };
  const pane = (...children: HTMLElement[]): HTMLElement => { const p = el("div", "cl-pv-pane"); p.append(...children); return p; };
  /** Empties every password field the pane holds, including one on a step that is sliding out. */
  const forgetTyped = (): void => { for (const field of root.querySelectorAll<HTMLInputElement>("input[type=password]")) field.value = ""; };
  /**
   * Shows the next step. A password typed on the step being left is dropped first: whatever moved the pane on (a refusal from
   * `prepare` while the person types, a late answer, a send), that field is about to be detached and nothing reads it again.
   */
  const go = (next: HTMLElement, direction: 1 | -1 | 0, focus?: () => void): void => {
    forgetTyped();
    stepper.show(next, direction);
    if (focus) requestAnimationFrame(focus);
  };

  // ---- steps ----------------------------------------------------------------------------------------------------------
  const consent = (direction: 1 | -1 | 0 = 0): void => {
    nextStep();
    const who = listJoin(targets().map(nm));
    const many = bulk();
    const title = text("ui-confirm-tip-message", many ? `Allow full access on ${targets().length} computers?` : "Allow full access?");
    const lines = many
      ? `The infraternal agent on ${who} runs without special privileges now. ${targets().length === 2 ? "Both" : "All"} let ${env.loginOf(host)} use sudo, so one password does it for all. ${left().length ? `${listJoin(left().map(nm))} ${left().length > 1 ? "don't" : "doesn't"} allow sudo and ${left().length > 1 ? "are" : "is"} left out.` : ""}`
      : `Right now the infraternal agent on ${nm(host)} runs without special privileges. With them it can manage a lot more. Do you consent to privileged access?`;
    const body = text("ui-confirm-tip-detail", lines.trim());
    const openDocs = env.docs;
    const docs = openDocs ? iconButton("cl-pv-docs", "What changes? Read the docs", QUESTION, () => { close(); openDocs(); }) : undefined;
    const no = iconButton("ui-confirm-no", "Not now", CROSS, () => close());
    const yes = iconButton("ui-confirm-yes", many ? `Apply to all ${targets().length} devices that allow sudo` : "Continue", TICK, () => { passwordStep(1); });
    go(pane(title, body, bar(...(docs ? [docs] : []), no, yes)), direction, () => no.focus({ preventScroll: true }));
  };

  /** Which secret the machine wants, from what it reports. */
  const wording = (method: Method, denied: boolean): { title: string; field: string; note?: string } => {
    const login = env.loginOf(host);
    if (method === "sudo" || method === "doas") return { title: `Your ${method} password for ${login}`, field: `${method} password` };
    return { title: `The root password for ${nm(host)}`, field: "root password", ...(denied ? { note: `${login} isn't allowed to use sudo on ${nm(host)}, so this needs the root password.` } : {}) };
  };

  const passwordStep = (direction: 1 | -1 | 0, error?: string): void => {
    // The machine says how this person gets privileges (a round trip), so the step is drawn once it has answered, unless the
    // pane moved on meanwhile.
    const asked = nextStep();
    void service.probe(host).then((probe) => {
      if (!open || asked !== generation) return;
      if (!probe.reachable) { unreachable("offline", direction); return; }
      if (probe.refusal) { refusedStep(probe.refusal, direction); return; }
      // The try is opened while the person types; a host that can't go on now says so before a password is typed.
      const drawn = nextStep();
      void service.prepare?.(host).then((refusal) => { if (open && !busy && drawn === generation && refusal && !refusal.ok) settle(refusal, 1); });
      if (probe.passwordless) drawConfirm(probe, direction, error);
      else drawPassword(probe, direction, error);
    });
  };
  /** Passwordless sudo (D139): nothing to type, one confirm (the passkey follows from this tap). */
  const drawConfirm = (probe: Probe, direction: 1 | -1 | 0, error?: string): void => {
    const title = text("ui-confirm-tip-message", `Confirm with your passkey`);
    const detail = text("ui-confirm-tip-detail", [error, `${env.loginOf(host)} can use sudo on ${nm(host)} without a password, so your passkey is all it takes.`].filter(Boolean).join(" "));
    const back = iconButton("ui-confirm-no", "Cancel", CROSS, () => close());
    const yes = iconButton("ui-confirm-yes", "Give full access", TICK, () => { void run(probe.method, ""); });
    go(pane(title, detail, bar(back, yes)), direction, () => yes.focus({ preventScroll: true }));
  };
  const drawPassword = (probe: Probe, direction: 1 | -1 | 0, error?: string): void => {
    const w = wording(probe.method, probe.denied);
    const title = text("ui-confirm-tip-message", w.title);
    const detail = text("ui-confirm-tip-detail", [w.note, "Used once, then forgotten. Never stored or logged."].filter(Boolean).join(" "));
    const field = el("input", "ui-field cl-pv-field");
    // Used once, for another machine: no "Use Strong Password?", no saving, no keyboard help (secret-input-attrs.ts).
    markOneOffSecret(field);
    field.placeholder = "Password";
    field.setAttribute("aria-label", w.title);
    const problem = el("div", "cl-pv-error");
    const problemText = el("span");
    problem.append(problemText);
    problem.setAttribute("role", "alert");
    const say = (message: string): void => { if (message) problemText.textContent = message; field.setAttribute("aria-invalid", String(Boolean(message))); problem.toggleAttribute("data-on", Boolean(message)); };
    if (error) say(error);
    const back = iconButton("ui-confirm-no", "Cancel", CROSS, () => close());
    const send = (): void => {
      if (yes.disabled) return;
      const secret = field.value;
      if (!secret) { say("Type the password first."); field.focus({ preventScroll: true }); return; }
      yes.disabled = true;
      field.value = ""; // the secret leaves the page as soon as it is sent
      void run(probe.method, secret);
    };
    const yes = iconButton("ui-confirm-yes", bulk() ? `Give full access on ${targets().length} computers` : "Give full access", TICK, send, true);
    field.addEventListener("input", () => { if (problem.hasAttribute("data-on")) say(""); });
    field.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); send(); } });
    go(pane(title, detail, field, problem, bar(back, yes)), direction, () => field.focus({ preventScroll: true }));
  };

  const run = async (method: Method, secret: string): Promise<void> => {
    if (busy) return;
    busy = true;
    nextStep();
    watching = new AbortController();
    const { signal } = watching;
    const hosts = targets();
    const typed = secret !== "";
    // Progress: one line per machine, each its own spinner and warm tooltip until it is done.
    const rows = hosts.map((h) => {
      const row = el("div", "cl-pv-run");
      const mark = el("span", "cl-pv-run-mark");
      const status = mountStepStatus(mark, "running");
      mark.dataset.tip = `Giving the infraternal agent on ${nm(h)} full access`;
      const name = el("span", "cl-pv-run-name", hosts.length > 1 ? nm(h) : `Giving ${nm(h)} full access…`);
      row.append(mark, name);
      /** One machine: the line says where the upgrade is, so a minute of installing never looks stuck. */
      const stage = (at: Stage): void => { if (hosts.length === 1) name.textContent = STAGE_WORDS[at](nm(h), typed); };
      return { h, row, status, stage };
    });
    const list = el("div", "cl-pv-runs");
    list.setAttribute("role", "status");
    list.append(...rows.map((r) => r.row));
    go(pane(list), 1);
    let failure: Exclude<Outcome, { ok: true }> | undefined;
    // The password is let go of as soon as the last machine's try has taken it, not after minutes of following the upgrade.
    let waiting = rows.length;
    await Promise.all(rows.map(async (r, i) => {
      if (i) await new Promise((resolve) => window.setTimeout(resolve, 450 * i));
      const trying = service.attempt(r.h, method, secret, r.stage, signal);
      if (--waiting === 0) secret = "";
      const out = await trying;
      if (out.ok) r.status.set("done"); else { r.status.set("failed"); failure ??= out; }
    }));
    busy = false;
    watching = undefined;
    if (!open) return;
    if (failure) { settle(failure, 1, method); return; }
    finished = true;
    window.setTimeout(() => { if (open) done(hosts); }, 700);
    env.refresh();
  };

  /** Shows what a failed try or a refused start means: the password step again, offline or no answer, or the service's sentence. */
  const settle = (failure: Exclude<Outcome, { ok: true }>, direction: 1 | -1 | 0, method?: Method): void => {
    if (failure.reason === "wrong") passwordStep(-1, `That ${method === "root" ? "root " : ""}password didn't work. Try again.`);
    else if (failure.reason === "refused") refusedStep(failure.message, direction);
    else unreachable(failure.reason, direction);
  };

  const done = (ran: string[]): void => {
    nextStep();
    const mark = el("span", "cl-pv-done-tick");
    const t = tick(mark, false);
    const message = text("ui-confirm-tip-message", ran.length > 1 ? `${listJoin(ran.map(nm))} now have full access.` : `${nm(host)} now has full access.`);
    const p = pane(el("div", "cl-pv-run"));
    p.firstElementChild!.append(mark, message);
    go(p, 1);
    requestAnimationFrame(() => t.set(true));
    timer = window.setTimeout(() => close(), 1500);
  };

  const unreachable = (why: "offline" | "timeout", direction: 1 | -1 | 0): void => {
    nextStep();
    const head = el("div", "cl-pv-run");
    const sign = el("span", "cl-pv-alert");
    sign.innerHTML = icon(ICON_ALERT);
    head.append(sign, text("ui-confirm-tip-message", why === "offline" ? `${nm(host)} can't be reached right now` : `${nm(host)} didn't answer in time`));
    const detail = text("ui-confirm-tip-detail", why === "offline"
      ? "Its infraternal agent isn't connected, so nothing was changed. Try again when it is back."
      : "Nothing was changed. The computer may be busy or the connection slow. Try again.");
    const no = iconButton("ui-confirm-no", "Close", CROSS, () => close());
    const again = iconButton("ui-confirm-yes", "Try again", SESSION_ICON.retry, () => passwordStep(1));
    go(pane(head, detail, bar(no, again)), direction, () => again.focus({ preventScroll: true }));
  };

  /** A refusal in the service's own words (open terminals, the two-try wait, a dismissed passkey, a rolled-back install). */
  const refusedStep = (message: string, direction: 1 | -1 | 0): void => {
    nextStep();
    const head = el("div", "cl-pv-run");
    const sign = el("span", "cl-pv-alert");
    sign.innerHTML = icon(ICON_ALERT);
    head.append(sign, text("ui-confirm-tip-message", `${nm(host)} didn't get full access`));
    const detail = text("ui-confirm-tip-detail", message);
    detail.setAttribute("role", "alert");
    const no = iconButton("ui-confirm-no", "Close", CROSS, () => close());
    const again = iconButton("ui-confirm-yes", "Try again", SESSION_ICON.retry, () => passwordStep(1));
    go(pane(head, detail, bar(no, again)), direction, () => again.focus({ preventScroll: true }));
  };

  // ---- opening and closing ----------------------------------------------------------------------------------------------
  const onKey = (e: KeyboardEvent): void => { if (e.key === "Escape" && open) { e.preventDefault(); e.stopPropagation(); close(true); } };
  root.dataset.ownsEscape = "";
  root.addEventListener("keydown", onKey);
  const close = (focusRow = false): void => {
    window.clearTimeout(timer);
    if (!open) return;
    open = false;
    nextStep();
    // A typed password never outlives the pane, whether it was cancelled, escaped or closed from outside (the outgoing step of a
    // transition may hold a field too).
    forgetTyped();
    // An attempt opened for this pane and never tried is given back, so the host is free again at once.
    if (!busy && !finished) service.release?.(host);
    // A run in progress goes on on the host by itself; the pane just stops following it (the host list shows the result).
    watching?.abort();
    finished = false;
    if (env.onClose) queueMicrotask(env.onClose);
    root.removeAttribute("data-open");
    root.inert = true;
    if (focusRow) root.closest(".ui-kv-row")?.querySelector<HTMLElement>(".ui-kv-press")?.focus({ preventScroll: true });
  };
  const show = (): void => {
    if (open) return;
    open = true;
    root.inert = false;
    viewport.replaceChildren();
    stepper = new PaneStepper(viewport);
    consent(0);
    // The popover can only scroll as far as its content is tall, and the pane grows into its clip over the next 240 ms: keep it in
    // view, frame by frame, until it has.
    const from = performance.now();
    const track = (): void => { if (!open) return; card.scrollIntoView({ block: "nearest" }); if (performance.now() - from < 300) requestAnimationFrame(track); };
    requestAnimationFrame(track);
    // An offline machine is said at once, before the person types a password it could not take, unless the person has already
    // moved on: the step they reached asks the machine again and says it from there.
    const opened = generation;
    void service.probe(host).then((probe) => { if (open && !busy && opened === generation && !probe.reachable) unreachable("offline", 0); });
    root.setAttribute("data-open", "");
  };
  root.inert = true;
  return { el: root, toggle: () => (open ? close(true) : show()), close, isOpen: () => open, dispose() { close(); window.clearTimeout(timer); follow.disconnect(); root.remove(); } };
}

/**
 * The "Access level" row of a machine's Host tab and the pane under it. A machine whose infraternal agent has full access
 * shows a tick and "Full access"; any other shows a quiet cross and "Limited", and pressing it opens the consent under the
 * row. One card per machine is kept while the details are open, so a repaint of the row never rebuilds a pane that is
 * showing a step.
 */
export interface AccessLevel {
  /** The row for `host`; `refresh` repaints the open details after a change. */
  row(host: string, login: string, refresh: () => void): KeyValueRow;
  dispose(): void;
}

/**
 * Makes the "Access level" row builder. It keeps one pane for each machine while its details are open. `row` returns the row for a host
 * ("Full access" with a tick, or "Limited" with a press that opens the consent), and `dispose` closes every pane and stops listening.
 */
export function createAccessLevel(cx: Ctx, service: PrivilegeService): AccessLevel {
  const cards = new Map<string, { card: PrivilegeCard; box: { refresh: () => void; login: string } }>();
  const cardFor = (host: string): { card: PrivilegeCard; box: { refresh: () => void; login: string } } => {
    let held = cards.get(host);
    if (!held) {
      const box = { refresh: (): void => {}, login: "your user" };
      held = { card: createPrivilegeCard(host, { service, loginOf: () => box.login, refresh: () => box.refresh(), ...(cx.views.has("docs") ? { docs: () => cx.nav.flyView("docs") } : {}) }), box };
      cards.set(host, held);
    }
    return held;
  };
  // A machine that went back to limited (a new service state) closes a consent that was showing its success.
  const stop = service.onChange(() => { for (const [host, { card }] of cards) if (card.isOpen() && !service.isFull(host)) card.close(); });
  return {
    row(host, login, refresh) {
      const held = cardFor(host);
      held.box.refresh = refresh;
      held.box.login = login;
      const full = service.isFull(host);
      return {
        key: "Access level",
        value: full ? "Full access" : "Limited", mark: full ? "ok" : "off", copy: full ? "Full access" : "Limited",
        ...(full ? {} : { press: { tip: "Allow full access", run: () => held.card.toggle() } }),
        panel: held.card.el,
      };
    },
    dispose() { stop(); for (const { card } of cards.values()) card.dispose(); cards.clear(); },
  };
}
