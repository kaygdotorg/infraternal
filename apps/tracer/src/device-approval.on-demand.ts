/**
 * Reviews one pending request and approves it only after the person authenticates afresh (D504). Two kinds share this
 * screen, the same card and the same approval steps (D311, #263):
 * - `sign_in`: a computer asks for a CLI credential (`infraternal sign-in`);
 * - `join_machine`: a machine asks to be added to this server (`infraternal up`), shown as "Add <name> to <server>"
 *   with how it will run and the fingerprint of its key.
 *
 * A phone or tablet (#580) has its own review, "Approve <name>?": its type and the account it joins. It brings nothing
 * to check who it is (Q-U5DEV (b), contracts/join-link.md §10), so the person ticks that they are setting it up right
 * now. It is reached by its link or from the Inbox's waiting entry, which adds a way back.
 *
 * Nothing approves by itself. The person matches the code with their terminal (or ticks that they are setting the
 * device up), and authenticates; each machine needs its own authenticate step. On the join screen Escape returns to the
 * app, and the browser's Back leaves the page; neither decides anything, so the request simply expires.
 *
 * A host is approved only through its join link (contracts/join-link.md §7, D498, #801). The link's secret proves the
 * request came from the host the person is looking at, so there is no code to match: the screen shows "Checking…" until
 * `tag_machine` passes, then what the person's own verified roster allows for the host.
 *
 * The web never vouches for a host (web never, kayg 2026-12-11 18:20). Adding a host, giving it new keys and letting a
 * host already in the roster trust it again are all answered from the infraternal app, the CLI or the browser extension
 * on one of the person's devices. So for a host the screen shows the request ("Add <host>", "New keys for <host>",
 * "Reconnect <host>") and says where to approve it, with no Approve control, and sends nothing; the host simply waits.
 * A host request without a join link has no Approve control either.
 */
import {
  AuthError,
  JOIN_LINK_REQUIRED,
  approveDeviceApproval,
  countDownToRetry,
  inspectDeviceApproval,
  isApprovalName,
  keyLifetimeLabel,
  type DeviceApprovalReview,
  type JoinApprovalReview,
  type JoinLinkFields,
} from "./auth";
import type { ApprovalKind } from "./approval-link";
import { JOIN_LINK_INCOMPLETE } from "./join-link";
import { scopeLabel } from "./scope-labels";
import { JoinEngineError, joinEngine, type JoinOperationName, type JoinRequestHandle, type JoinRoster } from "./join-engine";
import { safeAuthMessage } from "./onboarding";
import { loading, type Loading } from "../../../packages/ui/src/countup";
import { createKeyValueList } from "../../../packages/ui/src/kv-list";
import { springCheckbox } from "../../../packages/ui/src/tick";
import { BRAND_MARK } from "./auth-marks";

/** What was approved, kept so the success screen can be drawn again when the page resumes. */
export type Approved =
  /** A computer's CLI sign-in. */
  | { kind: "sign_in"; back?: () => void }
  /**
   * A phone or tablet, by name. It is the only join this page approves: a host is approved from one of the person's
   * devices, never here (web never, kayg 2026-12-11 18:20), so there is no "host approved" screen.
   */
  | { kind: "join_machine"; device: string; back?: () => void };

/** What the page does once the person has decided, or left without deciding. */
export interface ApprovalHooks {
  /** The server accepted the approval. */
  onApproved: (approved: Approved) => void;
  /** The person left without deciding (Escape). The request stays pending until it expires. */
  onCancel: () => void;
}

/** What a host's join link brought besides its user code. */
export interface JoinLinkSecret {
  /** The link's 32-byte secret `s`. This screen zeroes it once it is used or dropped. */
  secret: Uint8Array;
}

/**
 * Loads the request facts only after a signed-in browser session exists. `link` is set when the request came from a
 * host's join link (`#join=…&k=…`); its secret is zeroed on every path out of this screen.
 */
export async function mountDeviceApproval(
  host: HTMLElement,
  kind: ApprovalKind,
  code: string | null,
  linkError: string | undefined,
  hooks: ApprovalHooks,
  listed = false,
  link?: JoinLinkSecret,
): Promise<void> {
  const join = kind === "join_machine";
  if (linkError) {
    link?.secret.fill(0);
    renderError(host, join, linkError);
    return;
  }
  if (!code || !isApprovalName(code, listed)) {
    link?.secret.fill(0);
    renderError(host, join, join
      ? "This link is incomplete. Run infraternal up again on the device, or tap Join device again on the phone."
      : "This sign-in link is incomplete. Ask the person who started it to run infraternal sign-in again.");
    return;
  }

  const checking = renderChecking(host, join, link ? "Checking…" : undefined);
  try {
    if (join) {
      const review = await inspectDeviceApproval(code, "join_machine", listed);
      if (review.mode === "device") {
        link?.secret.fill(0);
        renderDeviceReview(host, code, review, hooks, listed);
      } else if (!review.link) {
        // No join link on the request: only the code on the host's screen can approve it (§7 "Downgrade is closed").
        link?.secret.fill(0);
        renderError(host, true, JOIN_LINK_REQUIRED, listed ? hooks.onCancel : undefined);
      } else if (!link) {
        // The request has a link, but this page was opened without its secret (a link cut short).
        renderError(host, true, JOIN_LINK_INCOMPLETE);
      } else {
        await openLinkReview(host, review, review.link, link, hooks);
      }
    } else {
      const review = await inspectDeviceApproval(code, "sign_in");
      renderReview(host, code, review, hooks);
    }
  } catch (error: unknown) {
    if (error instanceof AuthError && error.retryAt !== undefined) {
      checking.setAttribute("role", "timer");
      checking.removeAttribute("aria-live");
      countDownToRetry(checking, error.retryAt, () => {
        void mountDeviceApproval(host, kind, code, undefined, hooks, listed, link);
      });
      return;
    }
    link?.secret.fill(0);
    renderError(host, join, safeAuthMessage(error), listed ? hooks.onCancel : undefined);
  }
}

/** The way back to the app, offered on screens the Inbox opened. */
const BACK = `<button class="auth-text-button" id="device-approval-back" type="button">Back to infraternal</button>`;

/** Keeps the approved link on its success screen if the page resumes from the background. */
export function mountDeviceApprovalSuccess(host: HTMLElement, approved: Approved = { kind: "sign_in" }): void {
  const phone = approved.kind === "join_machine";
  host.innerHTML = `<section class="auth-screen" aria-label="${phone ? "Device approved" : "Device sign-in approved"}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <h1 id="device-approval-title">Device approved</h1>
      <p class="auth-lede device-approval-title"></p>
      ${approved.back ? BACK : ""}
    </section>
  </section>`;
  host.querySelector<HTMLElement>(".auth-lede")!.textContent = phone
    ? `${approved.device} connects by itself now.`
    : "Return to the terminal. It will finish saving this device's credential.";
  host.querySelector<HTMLButtonElement>("#device-approval-back")?.addEventListener("click", () => approved.back?.());
}

/**
 * Show the pending request lookup and return the status text for a cooldown. `only` replaces the lede and the status
 * with one line: a join link shows nothing but "Checking…" until its tag passes (§7 step 2.3).
 */
function renderChecking(host: HTMLElement, join: boolean, only?: string): HTMLElement {
  const lede = join ? "Checking the device that asked to join…" : "Checking the requested device and access…";
  host.innerHTML = `<section class="auth-screen" aria-label="${join ? "Add device approval" : "Device sign-in approval"}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <h1 id="device-approval-title">${join ? "Add a device" : "Approve device sign-in"}</h1>
      ${only ? "" : `<p class="auth-lede">${lede}</p>`}
      <p class="auth-loading" role="status" aria-live="polite">${only ?? "Checking request…"}</p>
    </section>
  </section>`;
  return host.querySelector<HTMLElement>(".auth-loading")!;
}

/** The code to match with the terminal, the top of the part both kinds share. `facts` is what differs between them. */
const CODE_BLOCK = `<label class="auth-label" for="device-approval-code">Code</label>
      <output class="auth-input auth-mono device-approval-code" id="device-approval-code"></output>
      <p class="auth-hint">Match this code with the code in your terminal before you approve.</p>`;
/**
 * The bottom of the shared part: the error line, the Approve button and the status line under it.
 *
 * The button says "Approve" and names no method: adding a device always needs the person to authenticate (D504), and
 * passkeys are one way to do that, not the only one. It carries no key mark either, because a key glyph is for keys
 * only (TASTE look, "A permission never wears a key glyph"). The status line says what the press waits for.
 */
const ACTION_BLOCK = `<div class="auth-note"><div><p class="auth-message" id="device-approval-error" role="alert"></p></div></div>
      <button class="auth-primary auth-login" id="device-approval-approve" type="button"><span>Approve</span><span class="busy-count" hidden></span></button>
      <div class="auth-note"><div><p class="auth-loading" id="device-approval-status" role="status" aria-live="polite"></p></div></div>`;

/** "Approve device sign-in": the computer, how long its key lasts and exactly what it may do. */
function renderReview(
  host: HTMLElement,
  code: string,
  review: DeviceApprovalReview,
  hooks: ApprovalHooks,
): void {
  host.innerHTML = `<section class="auth-screen" aria-label="Device sign-in approval">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <h1 id="device-approval-title">Approve device sign-in</h1>
      <p class="auth-lede">Review this computer and the access it is requesting.</p>
      ${CODE_BLOCK}
      <label class="auth-check"><input id="device-approval-code-match" type="checkbox" /><span>I checked that this code matches the code in my terminal</span></label>
      <dl class="device-approval-facts">
        <div><dt>Device</dt><dd id="device-approval-device"></dd></div>
        <div><dt>Valid for</dt><dd id="device-approval-lifetime"></dd></div>
      </dl>
      <section class="device-approval-access" aria-labelledby="device-approval-access-title">
        <h2 id="device-approval-access-title">Access</h2>
        <ul class="device-approval-scopes"></ul>
      </section>
      <p class="device-approval-note">Only approve a request you started on this device. Closing this page leaves it pending until it expires.</p>
      ${ACTION_BLOCK}
    </section>
  </section>`;

  host.querySelector<HTMLOutputElement>("#device-approval-code")!.textContent = code;
  host.querySelector<HTMLElement>("#device-approval-device")!.textContent = review.device;
  host.querySelector<HTMLElement>("#device-approval-lifetime")!.textContent = keyLifetimeLabel(review.lifetimeSeconds);
  const scopes = host.querySelector<HTMLUListElement>(".device-approval-scopes")!;
  for (const scope of review.scopes) {
    const item = document.createElement("li");
    item.textContent = scopeLabel(scope);
    scopes.append(item);
  }
  wireApproval(host, code, { kind: "sign_in" }, hooks);
}

/**
 * "Approve <name>?": a phone or tablet that asked to join, with its type and the account it joins. There are no words
 * to compare, so the tick is the person saying they are setting this device up right now. `listed` is the screen the
 * Inbox opened.
 */
function renderDeviceReview(host: HTMLElement, code: string, review: JoinApprovalReview, hooks: ApprovalHooks, listed: boolean): void {
  host.innerHTML = `<section class="auth-screen" aria-label="Device approval">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <h1 id="device-approval-title" class="device-approval-title"></h1>
      <p class="auth-lede">A device asked to join. Approve it only if you're setting it up right now.</p>
      <div class="device-approval-kv" id="device-approval-facts"></div>
      <label class="auth-check"><input id="device-approval-code-match" type="checkbox" /><span>I'm setting up this device right now</span></label>
      <p class="device-approval-note">Did you not expect this request? Close this page. The request ends after 10 minutes.</p>
      ${ACTION_BLOCK}
      ${listed ? BACK : ""}
    </section>
  </section>`;
  host.querySelector<HTMLElement>("#device-approval-title")!.textContent = `Approve ${review.hostname}?`;
  const facts = createKeyValueList("Device to approve");
  facts.set([
    { key: "Type", value: "Phone or tablet" },
    { key: "Account", value: review.account ?? "" },
  ]);
  host.querySelector<HTMLElement>("#device-approval-facts")!.append(facts.root);
  wireApproval(host, code, { kind: "join_machine", device: review.hostname, ...(listed ? { back: hooks.onCancel } : {}) }, hooks, facts.dispose, listed);
}

/**
 * The approval steps, identical for both kinds: the match tick enables the button, the button asks the person to
 * authenticate afresh (today with their passkey) and only then approves. An authenticate step given for one request is
 * never reused for the next. `leave` frees what the screen holds; Escape is ignored while the system's authenticate
 * prompt is open because that prompt owns the key.
 */
function wireApproval(host: HTMLElement, code: string, approved: Approved, hooks: ApprovalHooks, dispose?: () => void, listed = false): void {
  const { kind } = approved;
  const button = host.querySelector<HTMLButtonElement>("#device-approval-approve")!;
  const codeMatch = host.querySelector<HTMLInputElement>("#device-approval-code-match")!;
  const error = host.querySelector<HTMLElement>("#device-approval-error")!;
  const status = host.querySelector<HTMLElement>("#device-approval-status")!;
  let approving = false;
  const leave = (): void => {
    document.removeEventListener("keydown", escape);
    dispose?.();
  };
  const escape = (event: KeyboardEvent): void => {
    if (event.key !== "Escape" || event.defaultPrevented || approving) return;
    if (!host.contains(button)) { leave(); return; }
    leave();
    hooks.onCancel();
  };
  // The CLI sign-in screen keeps its old behaviour; only the new join screen answers Escape.
  if (kind === "join_machine") document.addEventListener("keydown", escape);
  host.querySelector<HTMLButtonElement>("#device-approval-back")?.addEventListener("click", () => {
    if (approving) return;
    leave();
    hooks.onCancel();
  });
  springCheckbox(codeMatch);
  button.disabled = true;
  codeMatch.addEventListener("change", () => {
    button.disabled = approving || !codeMatch.checked;
  });
  button.addEventListener("click", () => {
    if (approving || !codeMatch.checked) return;
    approving = true;
    button.disabled = true;
    codeMatch.disabled = true;
    error.textContent = "";
    status.textContent = "Waiting for you to authenticate…";
    const waiting: Loading = loading(button.querySelector<HTMLElement>(".busy-count")!, 400);
    void (async () => {
      try {
        // The approval is its own authenticate step, bound to this code (D504).
        await approveDeviceApproval(code, kind, listed);
        leave();
        hooks.onApproved(approved);
        mountDeviceApprovalSuccess(host, approved);
      } catch (failure: unknown) {
        approving = false;
        codeMatch.disabled = false;
        button.disabled = !codeMatch.checked;
        status.textContent = "";
        error.textContent = safeAuthMessage(failure);
      } finally {
        waiting.done();
      }
    })();
  });
}

/** A request that cannot be approved: what happened and what to do, with the way back when the Inbox opened it. */
function renderError(host: HTMLElement, join: boolean, message: string, back?: () => void): void {
  const title = join ? "Can't add this device" : "Device sign-in unavailable";
  host.innerHTML = `<section class="auth-screen" aria-label="${title}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <h1 id="device-approval-title">${title}</h1>
      <p class="auth-lede" id="device-approval-error" role="alert"></p>
      ${back ? BACK : ""}
    </section>
  </section>`;
  host.querySelector<HTMLElement>("#device-approval-error")!.textContent = message;
  host.querySelector<HTMLButtonElement>("#device-approval-back")?.addEventListener("click", () => back?.());
}

/** What the screen says when the link's secret, its tag or the offer doesn't check (§7 step 2.5). */
export const JOIN_LINK_MISMATCH = "This link doesn't match the request. Start again on the device.";
/** This browser holds no trusted roster, or the server has none yet. */
const JOIN_NO_ROSTER = "This browser doesn't have your roster yet, so it can't check this link. Sign in again, then open the link again.";
/** The server's roster failed this browser's own check. */
const JOIN_ROSTER_FAILED = "Your roster didn't pass this browser's check, so it can't check this link.";
/** This build can't check a join link. */
const JOIN_UNAVAILABLE = "This browser can't check this link. Update the server, then open the link again.";
/** Where a host's request is approved instead of this page (web never, kayg 2026-12-11 18:20). */
export const JOIN_APPROVE_ON_A_DEVICE = "Approve it on one of your devices: in the infraternal app, the CLI or the browser extension.";

/** The sentence for each refusal of §7 "Which operation"; the page shows it with no Approve control. */
function refusalText(operation: JoinOperationName, name: string): string {
  switch (operation) {
    case "refuse:retired": return "This device was removed. Set it up again with a new installation.";
    case "refuse:keys-in-use": return "This device's keys are already in use. Set it up again with new keys.";
    case "refuse:remove-first": return `Remove ${name}, then set it up again.`;
    case "refuse:host-limit": return "Your roster can't take more devices. Remove one, then try again.";
    case "refuse:key-history-full": return "This roster has replaced too many host keys. Start a fresh roster to add more.";
    default: return JOIN_LINK_MISMATCH;
  }
}

/** The sentence for an engine refusal. */
function engineText(error: unknown): string {
  if (!(error instanceof JoinEngineError)) return safeAuthMessage(error);
  switch (error.failure) {
    case "mismatch": return JOIN_LINK_MISMATCH;
    case "no-roster": return JOIN_NO_ROSTER;
    case "roster": return JOIN_ROSTER_FAILED;
    case "unavailable": return JOIN_UNAVAILABLE;
  }
}

/**
 * Check a host's join link and draw what the person's roster allows for it (§7 step 2). Nothing the host claims is
 * shown before `tag_machine` passed; the facts shown afterwards come from the checked offer, not from the server's
 * review, and the two must agree.
 */
async function openLinkReview(
  host: HTMLElement,
  review: JoinApprovalReview,
  fields: JoinLinkFields,
  link: JoinLinkSecret,
  hooks: ApprovalHooks,
): Promise<void> {
  const engine = joinEngine();
  let request: JoinRequestHandle;
  try {
    request = await engine.open(link.secret, fields);
  } catch (error: unknown) {
    renderError(host, true, engineText(error));
    return;
  } finally {
    link.secret.fill(0);
  }
  if (request.name !== review.hostname || request.mode !== review.mode) {
    request.free();
    renderError(host, true, JOIN_LINK_MISMATCH);
    return;
  }
  let roster: JoinRoster;
  try {
    roster = await engine.roster();
  } catch (error: unknown) {
    request.free();
    renderError(host, true, engineText(error));
    return;
  }
  const operation = request.operation(roster);
  const facts = { name: request.name, mode: request.mode, uid: request.uid };
  roster.release();
  request.free();
  if (operation === "add" || operation === "replace" || operation === "anchor") renderApproveElsewhere(host, operation, facts, hooks);
  else renderError(host, true, refusalText(operation, facts.name));
}

/** How the infraternal agent runs on the host, in the words of the facts list. */
function runsAs(request: Pick<JoinRequestHandle, "mode" | "uid">): string {
  return request.mode === "system" ? "System service" : request.uid === undefined ? "User service" : `User service (uid ${request.uid})`;
}

/**
 * "Add <name>", "New keys for <name>" or "Reconnect <name>": an answer this page never gives (web never, kayg 2026-12-11
 * 18:20). The screen shows what the host asked for and where to approve it, and offers no Approve control. The host
 * keeps waiting until the person approves it on one of their devices, or the request ends. The name is the host's own
 * claim, so it is only ever set as text.
 */
function renderApproveElsewhere(
  host: HTMLElement,
  operation: "add" | "replace" | "anchor",
  request: Pick<JoinRequestHandle, "name" | "mode" | "uid">,
  hooks: ApprovalHooks,
): void {
  host.innerHTML = `<section class="auth-screen" aria-label="Add device approval">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <h1 id="device-approval-title" class="device-approval-title"></h1>
      <p class="auth-lede" id="device-approval-lede"></p>
      <div class="device-approval-kv" id="device-approval-facts"></div>
      <p class="device-approval-note">${JOIN_APPROVE_ON_A_DEVICE}</p>
      ${BACK}
    </section>
  </section>`;
  const { name } = request;
  const [title, lede] = operation === "replace"
    ? [`New keys for ${name}`, `${name} asked to use new keys. It waits until you approve.`]
    : operation === "anchor"
      ? [`Reconnect ${name}`, `${name} is already in your roster and asked to trust it again. It waits until you approve.`]
      : [`Add ${name}`, `${name} asked to join. It waits until you approve.`];
  host.querySelector<HTMLElement>("#device-approval-title")!.textContent = title;
  host.querySelector<HTMLElement>("#device-approval-lede")!.textContent = lede;
  const facts = createKeyValueList("Device to approve");
  facts.set([{ key: "Runs as", value: runsAs(request) }]);
  host.querySelector<HTMLElement>("#device-approval-facts")!.append(facts.root);
  const leave = (): void => {
    document.removeEventListener("keydown", escape);
    facts.dispose();
    hooks.onCancel();
  };
  const escape = (event: KeyboardEvent): void => {
    if (event.key === "Escape" && !event.defaultPrevented) leave();
  };
  document.addEventListener("keydown", escape);
  host.querySelector<HTMLButtonElement>("#device-approval-back")!.addEventListener("click", leave);
}

