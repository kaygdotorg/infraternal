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
 * A device that runs the infraternal agent is approved only through its join link (contracts/join-link.md §7, D498,
 * #801). The link's secret proves the request came from the device the person is looking at, so there is no code to
 * match: the screen shows "Checking…" until `tag_machine` passes, then what the person's own verified roster allows for
 * the device ("Add <name>", "New keys for <name>", "Reconnect <name>") or why it can't join.
 *
 * The tab approves it (D533, kayg 2026-12-13: the tab approves join links with the admin key it holds from setup, until
 * the browser extension can hold one). Approve is one fresh authenticate step (today a passkey tap, D504) that binds the
 * person to the request and opens their signing key; the answer is signed in the roster signer WebAssembly and followed to the device's commit by
 * `join-approve.ts`. A device request without a join link has no Approve control. User-facing words say "device",
 * never "host" (D469).
 *
 * A join link only ever opens a device's request: a phone review under a link is the server's word alone and is
 * refused before anything is drawn. The link's secret lives on this page at most 10 minutes and never past `pagehide`;
 * a request that expires at any step (inspect, the passkey tap, or while waiting for the device) ends the screen and
 * wipes it, instead of offering to try again.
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
import { JOIN_LINK_INCOMPLETE, JOIN_LINK_LIFETIME_MS } from "./join-link";
import { scopeLabel } from "./scope-labels";
import { JoinEngineError, joinEngine, type JoinEngine, type JoinOperationName, type JoinRequestHandle, type JoinRoster } from "./join-engine";
import { anchorRefusedText, approveJoinLink, commandAddress, linkTransport, type ApprovedOperation, type JoinApproveFailure } from "./join-approve";
import { post } from "./auth";
import { safeAuthMessage } from "./onboarding";
import { endShowingApproval, holdApprovalScreen, releaseApprovalScreen } from "./approval-screen";
import { loading, type Loading } from "../../../packages/ui/src/countup";
import { createKeyValueList } from "../../../packages/ui/src/kv-list";
import { springCheckbox } from "../../../packages/ui/src/tick";
import { BRAND_MARK } from "./auth-marks";
import { OWN_DEVICE_STEP, renderLaterSetupSteps, setupStepsMarkup } from "./setup-steps";

/** What was approved, kept so the success screen can be drawn again when the page resumes. */
export type Approved =
  /** A computer's CLI sign-in. */
  | { kind: "sign_in"; back?: () => void }
  /**
   * A device, by name: a phone or tablet from its review, or a device whose join link this page approved (D533).
   * `rejoined`: the link brought back a device the server already had, so the screen says it is back (#801 L1 slice c).
   */
  | { kind: "join_machine"; device: string; rejoined?: boolean; back?: () => void };

/** What the page does once the person has decided, or left without deciding. */
export interface ApprovalHooks {
  /** The server accepted the approval. */
  onApproved: (approved: Approved) => void;
  /** The person left without deciding (Escape). The request stays pending until it expires. */
  onCancel: () => void;
  /**
   * A join link's request is over before the device joined: it expired, was used, or the server let it go. When set,
   * the screen calls this instead of drawing its own "ended" sentence, so the caller can ask for a fresh link where the
   * person is (setup's last step, #901 G4). A refusal by the roster or the keeper still draws its own sentence.
   */
  onLinkEnded?: () => void;
  /** When set, draws the success instead of {@link mountDeviceApprovalSuccess} (setup's last step has its own card). */
  showSuccess?: (approved: Approved) => void;
  /**
   * True: every join screen that can't go on offers "Back to infraternal", which calls {@link onCancel}. Setup's last
   * step sets it, so a link that doesn't check leads back to the step instead of a dead end. The Inbox's screens
   * (`listed`) offer it anyway.
   */
  errorsGoBack?: boolean;
  /** Force own_device for setup's last step; a normal owner join approval uses the visible choice instead (#901). */
  ownDevice?: boolean;
}

/** The way back an error screen offers: the Inbox's screens and callers that ask for it get one. */
function errorBack(hooks: ApprovalHooks, listed = false): (() => void) | undefined {
  return listed || hooks.errorsGoBack ? hooks.onCancel : undefined;
}

/**
 * True when setup's last step opened this screen (#1105): its checking, review and error cards then keep setup's step
 * row on "step 6 of 6", so the row never vanishes while the person is still in setup.
 */
function inSetup(hooks: ApprovalHooks): boolean {
  return hooks.ownDevice === true;
}

/** The step row's markup for a card drawn during setup's last step, or nothing outside setup (#1105). */
function setupRow(setup: boolean): string {
  return setup ? setupStepsMarkup(OWN_DEVICE_STEP) : "";
}

/** What a host's join link brought besides its user code. */
export interface JoinLinkSecret {
  /** The link's 32-byte secret `s`. This screen zeroes it once it is used or dropped. */
  secret: Uint8Array;
  /**
   * When the page stops holding the secret (a `Date.now()` time). The page that parsed the link sets it at parse time, so
   * the time before this screen loaded counts; without it the screen counts {@link JOIN_LINK_LIFETIME_MS} from its mount.
   */
  deadline?: number;
}

export { leaveDeviceApproval } from "./approval-screen";

/**
 * Loads the request facts only after a signed-in browser session exists. `link` is set when the request came from a
 * host's join link (`#join=…&k=…`); its secret is zeroed on every path out of this screen, and lives at most
 * {@link JOIN_LINK_LIFETIME_MS} from this call (see {@link linkLife}).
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
    renderError(host, join, linkError, undefined, inSetup(hooks));
    return;
  }
  if (!code || !isApprovalName(code, listed)) {
    link?.secret.fill(0);
    renderError(host, join, join
      ? "This link is incomplete. Run infraternal up again on the device, or tap Join device again on the phone."
      : "This sign-in link is incomplete. Ask the person who started it to run infraternal sign-in again.", undefined, inSetup(hooks));
    return;
  }
  // A showing approval ends first, quietly: its secret is wiped and its timers stop before this one draws.
  endShowingApproval();
  if (link) {
    if (link.secret.length !== 32 || link.secret.every((byte) => byte === 0)) {
      // A wiped copy (all zero) is no secret at all: anyone can tag under it. A page that lost its secret (pagehide, a
      // restore from the back-forward cache) must not reach the server with the code: the link has to be opened again.
      link.secret.fill(0);
      renderError(host, true, JOIN_LINK_INCOMPLETE, errorBack(hooks, listed), inSetup(hooks));
      return;
    }
    const deadline = link.deadline ?? Date.now() + JOIN_LINK_LIFETIME_MS;
    if (Date.now() >= deadline) {
      link.secret.fill(0);
      endLink(host, hooks, listed);
      return;
    }
  }
  const life = link ? linkLife(link.deadline ?? Date.now() + JOIN_LINK_LIFETIME_MS) : undefined;
  if (link && life) {
    // Until the review takes the life over, its end wipes the secret where the page stands and, unless it was ended
    // quietly for the next screen, says the request ended.
    life.onEnd((quiet) => {
      link.secret.fill(0);
      if (!quiet) endLink(host, hooks, listed);
    });
  }
  await mountApproval(host, kind, code, hooks, listed, link, life);
}

/** The lookup and the review, run again after a server cooldown; `life` is the link's, kept across retries. */
async function mountApproval(
  host: HTMLElement,
  kind: ApprovalKind,
  code: string,
  hooks: ApprovalHooks,
  listed: boolean,
  link: JoinLinkSecret | undefined,
  life: LinkLife | undefined,
): Promise<void> {
  const join = kind === "join_machine";
  const checking = renderChecking(host, join, link ? "Checking…" : undefined, inSetup(hooks));
  /** The link's life goes on only if the link review took it; every other way out ends it quietly. */
  let handedOver = false;
  try {
    if (join) {
      // The link's clock is read when the check answers, and before each retry (below): a frozen page runs no timer,
      // so an answer that lands late, or a retry that wakes up late, must not carry the link on (#801).
      const review = await inspectDeviceApproval(code, "join_machine", listed);
      if (life?.due()) return;
      if (link && review.mode === "device") {
        // A join link only ever opens a device's request, whose tag is checked before anything shows. A phone review is
        // the server's word alone (nothing to check), so answering a link with one would show the server's name and
        // account with Approve and skip the tag and the roster entirely. Refused before anything is drawn.
        link.secret.fill(0);
        renderError(host, true, JOIN_LINK_MISMATCH, errorBack(hooks, listed), inSetup(hooks));
      } else if (review.mode === "device") {
        renderDeviceReview(host, code, review, hooks, listed);
      } else if (!review.link) {
        // No join link on the request: only the code on the host's screen can approve it (§7 "Downgrade is closed").
        link?.secret.fill(0);
        renderError(host, true, JOIN_LINK_REQUIRED, errorBack(hooks, listed), inSetup(hooks));
      } else if (!link || !life) {
        // The request has a link, but this page was opened without its secret (a link cut short).
        renderError(host, true, JOIN_LINK_INCOMPLETE, errorBack(hooks, listed), inSetup(hooks));
      } else {
        handedOver = await openLinkReview(host, code, review, review.link, link, hooks, life);
      }
    } else {
      const review = await inspectDeviceApproval(code, "sign_in");
      renderReview(host, code, review, hooks);
    }
  } catch (error: unknown) {
    if (life?.due()) return;
    if (error instanceof AuthError && error.retryAt !== undefined) {
      checking.setAttribute("role", "timer");
      checking.removeAttribute("aria-live");
      // The link's life runs on through the wait: its deadline still holds, and pagehide still wipes.
      handedOver = true;
      countDownToRetry(checking, error.retryAt, () => {
        if (!life?.due()) void mountApproval(host, kind, code, hooks, listed, link, life);
      });
      return;
    }
    link?.secret.fill(0);
    // 401 is a request that expired or was already used (`deviceApprovalError`); 403, one this session may not see.
    // Under a host's link both end the request through the one end path, like the review and the tap (g4r3 P2-8).
    if (link && isGone(error)) {
      endLink(host, hooks, listed);
      return;
    }
    if (join && hooks.onLinkEnded && error instanceof AuthError && error.status === 401) {
      hooks.onLinkEnded();
      return;
    }
    renderError(host, join, safeAuthMessage(error), errorBack(hooks, listed), inSetup(hooks));
  } finally {
    if (!handedOver) {
      link?.secret.fill(0);
      life?.stop();
    }
  }
}

/**
 * How long this page keeps a join link's secret: the server ends a request 10 minutes after the device made it
 * ({@link JOIN_NOT_EXPECTED}), so a link handed to this page can't be good for longer than that from here. One number,
 * kept in `join-link.ts` beside the link's reader, which sets each link's deadline when it reads it.
 */
export { JOIN_LINK_LIFETIME_MS } from "./join-link";

/**
 * The bounded life of a join link's secret on this page (contracts/join-link.md §3: the secret lives only as long as the
 * request). It ends once, at the first of: the deadline; `pagehide` (the page goes away or into the back-forward cache,
 * so nothing it holds should outlive it); the page shown again, or made visible again, past the deadline (a timer does
 * not run while the page is frozen or a phone sleeps); or {@link leaveDeviceApproval}, quietly, when another screen
 * takes the page. The end runs the one handler set by {@link LinkLife.onEnd}, which wipes and, unless quiet, says the
 * request ended; {@link LinkLife.stop} lets it go without ending, once the screen let the secret go another way.
 */
interface LinkLife {
  /** True once the life ended. Every await that holds the secret checks it before drawing anything. */
  readonly over: boolean;
  /** When it ends at the latest (a `Date.now()` time); the approve loop checks it at every use of the secret. */
  readonly deadline: number;
  /**
   * Check the deadline now, ending the life (loudly) if it passed, and say whether it is over. Called before each use of
   * the secret, since a timer may not have run (a frozen page, a sleeping phone).
   */
  due(): boolean;
  /** What ending does; `quiet` means another screen draws next. The latest handler wins: the holder changes. */
  onEnd(end: (quiet: boolean) => void): void;
  /** Stop watching without ending: the screen let the secret go another way. */
  stop(): void;
}

/** A {@link LinkLife} that ends at `deadline` (a `Date.now()` time), registered as the page's showing approval. */
function linkLife(deadline: number): LinkLife {
  let over = false;
  let watching = true;
  let end: ((quiet: boolean) => void) | undefined;
  const finish = (quiet: boolean): void => {
    if (over || !watching) return;
    over = true;
    stop();
    end?.(quiet);
  };
  const loud = (): void => finish(false);
  const quietEnd = (): void => finish(true);
  const recheck = (): void => {
    if (Date.now() >= deadline) finish(false);
  };
  const visible = (): void => {
    if (document.visibilityState === "visible") recheck();
  };
  const timer = setTimeout(loud, Math.max(0, deadline - Date.now()));
  const stop = (): void => {
    watching = false;
    clearTimeout(timer);
    window.removeEventListener("pagehide", loud);
    window.removeEventListener("pageshow", recheck);
    document.removeEventListener("visibilitychange", visible);
    releaseApprovalScreen(quietEnd);
  };
  window.addEventListener("pagehide", loud);
  window.addEventListener("pageshow", recheck);
  document.addEventListener("visibilitychange", visible);
  holdApprovalScreen(quietEnd);
  return {
    get over() { return over; },
    deadline,
    due() { recheck(); return over; },
    onEnd(handler) { end = handler; },
    stop() { if (!over) stop(); },
  };
}

/** A link's request is over before the device joined: the caller's own screen, or the sentence, with the way back. */
function endLink(host: HTMLElement, hooks: ApprovalHooks, listed = false): void {
  if (hooks.onLinkEnded) {
    hooks.onLinkEnded();
    return;
  }
  renderError(host, true, approveFailureText("ended", ""), errorBack(hooks, listed), inSetup(hooks));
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
    ? approved.rejoined ? `${approved.device} is back on your devices.` : `${approved.device} connects by itself now.`
    : "Return to the terminal. It will finish saving this device's credential.";
  host.querySelector<HTMLButtonElement>("#device-approval-back")?.addEventListener("click", () => approved.back?.());
}

/**
 * Show the pending request lookup and return the status text for a cooldown. `only` replaces the lede and the status
 * with one line: a join link shows nothing but "Checking…" until its tag passes (§7 step 2.3). `setup` keeps setup's
 * step row on the card (#1105).
 */
function renderChecking(host: HTMLElement, join: boolean, only?: string, setup = false): HTMLElement {
  const lede = join ? "Checking the device that asked to join…" : "Checking the requested device and access…";
  host.innerHTML = `<section class="auth-screen" aria-label="${join ? "Add device approval" : "Device sign-in approval"}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      ${setupRow(setup)}
      <h1 id="device-approval-title">${join ? "Add a device" : "Approve device sign-in"}</h1>
      ${only ? "" : `<p class="auth-lede">${lede}</p>`}
      <p class="auth-loading" role="status" aria-live="polite">${only ?? "Checking request…"}</p>
    </section>
  </section>`;
  if (setup) renderLaterSetupSteps(host, OWN_DEVICE_STEP);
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

/**
 * A request that cannot be approved: what happened and what to do, with the way back when the Inbox opened it. `setup`
 * keeps setup's step row on the card (#1105): the Back button returns to setup's last step.
 */
function renderError(host: HTMLElement, join: boolean, message: string, back?: () => void, setup = false): void {
  const title = join ? "Can't add this device" : "Device sign-in unavailable";
  host.innerHTML = `<section class="auth-screen" aria-label="${title}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      ${setupRow(setup)}
      <h1 id="device-approval-title">${title}</h1>
      <p class="auth-lede" id="device-approval-error" role="alert"></p>
      ${back ? BACK : ""}
    </section>
  </section>`;
  host.querySelector<HTMLElement>("#device-approval-error")!.textContent = message;
  if (setup) renderLaterSetupSteps(host, OWN_DEVICE_STEP);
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
/** The roster now allows another answer than the one shown (§7 "Which operation" moved under the person). */
export const JOIN_CHANGED = "This request changed while you were approving it. Open the link again.";
/** The person's key is not an admin key in the roster. */
export const JOIN_NOT_ADMIN = "Only an admin can add devices.";
/** The note under every join-link review: how to say no. */
export const JOIN_NOT_EXPECTED = "Did you not expect this request? Close this page. The request ends after 10 minutes.";

/**
 * A device the roster already has asked to be trusted again from a link (#801 L1 slice c r3). The server refuses that,
 * so the page never offers it, and says the server's own way out ({@link anchorRefusedText}), kept calm (D530), built
 * only from this page's origin ({@link commandAddress}); the server's message is never shown (#801). An
 * origin that couldn't stand in a command as it is gets the same advice with no command to copy. No button to Devices:
 * removing there can't reach a device that has a roster record but no server row (#1008).
 */
export function joinAnchorRefused(origin: string = location.origin): string {
  const address = commandAddress(origin);
  return address ? anchorRefusedText(address) : JOIN_ANCHOR_REFUSED_NO_ADDRESS;
}

/** {@link joinAnchorRefused} for an origin that can't be put in a command. */
export const JOIN_ANCHOR_REFUSED_NO_ADDRESS = "This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run infraternal up with this server's address and --start-over on it.";

/**
 * What the screen says when an approval stopped (`join-approve.ts`); `cancelled` says nothing.
 */
export function approveFailureText(reason: Exclude<JoinApproveFailure, "cancelled">, name: string): string {
  switch (reason) {
    case "anchor-refused": return joinAnchorRefused();
    case "kept-changing": return "Your devices kept changing while you approved. Run infraternal up again on the device.";
    case "ended": return "This request ended. Run infraternal up again on the device.";
    case "refused": return `${name} wasn't added. Run infraternal up again on the device.`;
    case "server-agent-unmarked": return `${name} wasn't added, because it couldn't be made the infraternal agent on your server. Run infraternal up again on the device to try again.`;
  }
}

/** The sentence for each refusal of §7 "Which operation"; the page shows it with no Approve control. */
function refusalText(operation: JoinOperationName, name: string): string {
  switch (operation) {
    case "refuse:retired": return "This device was removed. Set it up again with a new installation.";
    case "refuse:keys-in-use": return "This device's keys are already in use. Set it up again with new keys.";
    case "refuse:remove-first": return `Remove ${name}, then set it up again.`;
    case "refuse:host-limit": return "You can't add more devices. Remove one, then try again.";
    case "refuse:key-history-full": return "Too many device keys have been replaced here to add more.";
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
    case "changed": return JOIN_CHANGED;
    case "not-admin": return JOIN_NOT_ADMIN;
    case "ended": return approveFailureText("ended", "");
  }
}

/**
 * Check a device's join link and draw what the person's roster allows for it (§7 step 2). Nothing the device claims is
 * shown before `tag_machine` passed; the facts shown afterwards come from the checked offer, not from the server's
 * review, and the two must agree. The screen keeps one copy of the link's secret for the Approve tap (the engine zeroes
 * the one it checked); that copy is zeroed on every path out of the screen. If the link's `life` ends while the checks run,
 * nothing more is drawn. Resolves true when the Approve screen took the copy and the life over.
 */
async function openLinkReview(
  host: HTMLElement,
  code: string,
  review: JoinApprovalReview,
  fields: JoinLinkFields,
  link: JoinLinkSecret,
  hooks: ApprovalHooks,
  life: LinkLife,
): Promise<boolean> {
  const engine = joinEngine();
  const kept = link.secret.slice();
  life.onEnd((quiet) => {
    kept.fill(0);
    link.secret.fill(0);
    if (!quiet) endLink(host, hooks);
  });
  let request: JoinRequestHandle;
  if (life.due()) return false;
  try {
    request = await engine.open(link.secret, fields, life.deadline);
  } catch (error: unknown) {
    kept.fill(0);
    // Past the deadline the life ends here, loudly, and says the request ended; nothing else is drawn.
    if (!life.due()) renderError(host, true, engineText(error), errorBack(hooks), inSetup(hooks));
    return false;
  } finally {
    link.secret.fill(0);
  }
  if (life.over || request.name !== review.hostname || request.mode !== review.mode) {
    kept.fill(0);
    request.free();
    if (!life.over) renderError(host, true, JOIN_LINK_MISMATCH, errorBack(hooks), inSetup(hooks));
    return false;
  }
  let roster: JoinRoster;
  try {
    roster = await engine.roster(undefined, life.deadline);
  } catch (error: unknown) {
    kept.fill(0);
    request.free();
    // The session ended or may not read the roster: the request is over, said through the one end path (g4r3 P2-8). A
    // read that ran past the deadline ends it too, through the life's own loud end (#801).
    if (!life.due()) {
      if (isGone(error)) endLink(host, hooks);
      else renderError(host, true, engineText(error), errorBack(hooks), inSetup(hooks));
    }
    return false;
  }
  // The head is used only while the link lives, read from the clock, not only from its timer (#801).
  if (life.due()) {
    roster.release();
    request.free();
    kept.fill(0);
    return false;
  }
  const operation = request.operation(roster);
  const facts = { name: request.name, mode: request.mode, uid: request.uid };
  request.free();
  // The head is kept only when the page goes on to show it. On an anchor nothing this read verified is saved or cached:
  // the refusal leaves this browser's checkpoint as it was (#801).
  if (operation !== "anchor") {
    try {
      await roster.publish();
    } catch (error: unknown) {
      roster.release();
      kept.fill(0);
      if (!life.due()) renderError(host, true, engineText(error), errorBack(hooks), inSetup(hooks));
      return false;
    }
  }
  roster.release();
  // A slow save can outlast the link: read the clock again, not only the timer, before showing Approve (#801).
  if (life.due()) {
    kept.fill(0);
    return false;
  }
  if (operation === "add" || operation === "replace") {
    renderLinkApproval(host, { engine, code, fields, secret: kept, operation, request: facts, life, owner: review.owner === true }, hooks);
    return true;
  }
  kept.fill(0);
  // A device already live and equal in the roster can only be answered with an anchor, which the server refuses in L1
  // (join-link-wire §5): nothing the device signs would tie the answer to it. So there is no Reconnect to offer, only
  // the way out, said before any passkey tap and before anything is sent.
  if (operation === "anchor") {
    renderError(host, true, joinAnchorRefused(), errorBack(hooks), inSetup(hooks));
    return false;
  }
  renderError(host, true, refusalText(operation, facts.name), errorBack(hooks), inSetup(hooks));
  return false;
}

/** How the infraternal agent runs on the device, in the words of the facts list. */
function runsAs(request: Pick<JoinRequestHandle, "mode" | "uid">): string {
  return request.mode === "system" ? "System service" : request.uid === undefined ? "User service" : `User service (uid ${request.uid})`;
}

/** What the Approve control answers: the request, its bytes, the screen's copy of the secret and what was shown. */
interface LinkApproval {
  engine: JoinEngine;
  code: string;
  fields: JoinLinkFields;
  /** The screen's copy of the link's secret; zeroed when the screen goes. */
  secret: Uint8Array;
  /** What the person is shown and approves. Never `anchor`: the server refuses it, so the page offers none (slice c r3). */
  operation: ApprovedOperation;
  request: Pick<JoinRequestHandle, "name" | "mode" | "uid">;
  /** The link's bounded life: its end aborts whatever runs, wipes the copy and says the request ended. */
  life: LinkLife;
  /** Only the server owner sees the choice to mark this new device as the infraternal agent on your server (#901). */
  owner: boolean;
}

/**
 * "Add <name>" or "New keys for <name>", with Approve (D533). Approve is one authenticate step (D504); the page
 * then signs the answer, sends it and says "Waiting for <name>…" until the device has it (§7 step 3.5, G5). A tap the
 * person cancels, or a passkey that can't approve, leaves the screen as it was so they can try again; anything after the
 * answer went out ends on a sentence. The name is the device's own claim, so it is only ever set as text.
 */
function renderLinkApproval(host: HTMLElement, approval: LinkApproval, hooks: ApprovalHooks): void {
  const chooseOwnDevice = approval.owner && approval.operation === "add" && hooks.ownDevice !== true;
  host.innerHTML = `<section class="auth-screen" aria-label="Add device approval">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-approval-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      ${setupRow(inSetup(hooks))}
      <h1 id="device-approval-title" class="device-approval-title"></h1>
      <p class="auth-lede" id="device-approval-lede"></p>
      <div class="device-approval-kv" id="device-approval-facts"></div>
      <p class="device-approval-note">${JOIN_NOT_EXPECTED}</p>
      ${chooseOwnDevice ? `<label class="auth-check" id="device-approval-own-device-row"><input id="device-approval-own-device" type="checkbox" /><span>This is the infraternal agent on your server</span></label>` : ""}
      ${ACTION_BLOCK}
      ${BACK}
    </section>
  </section>`;
  // Setup's last step brings its link here: the card keeps setup's step row, still on step 6 of 6 (#1105).
  if (inSetup(hooks)) renderLaterSetupSteps(host, OWN_DEVICE_STEP);
  const { name } = approval.request;
  const [title, lede] = approval.operation === "replace"
    ? [`New keys for ${name}`, `${name} asked to use new keys. It keeps its access.`]
    : [`Add ${name}`, `${name} asked to join your devices.`];
  host.querySelector<HTMLElement>("#device-approval-title")!.textContent = title;
  host.querySelector<HTMLElement>("#device-approval-lede")!.textContent = lede;
  const facts = createKeyValueList("Device to approve");
  facts.set([{ key: "Runs as", value: runsAs(approval.request) }]);
  host.querySelector<HTMLElement>("#device-approval-facts")!.append(facts.root);
  const ownDeviceInput = host.querySelector<HTMLInputElement>("#device-approval-own-device");
  if (ownDeviceInput) springCheckbox(ownDeviceInput);

  const button = host.querySelector<HTMLButtonElement>("#device-approval-approve")!;
  const error = host.querySelector<HTMLElement>("#device-approval-error")!;
  const status = host.querySelector<HTMLElement>("#device-approval-status")!;
  const back = host.querySelector<HTMLButtonElement>("#device-approval-back")!;
  // This screen says what it waits for ("Waiting for <name>…", §7 step 3.5), so its status row opens (auth.css).
  status.closest(".auth-note")?.setAttribute("data-status-shown", "");
  const stop = new AbortController();
  let approving = false;
  let gone = false;
  /** Free what the screen holds; the secret copy dies here on every path. */
  const dispose = (): void => {
    if (gone) return;
    gone = true;
    stop.abort();
    approval.secret.fill(0);
    approval.life.stop();
    document.removeEventListener("keydown", escape);
    facts.dispose();
  };
  /** The request is over before the device joined: wipe, then the caller's screen or the sentence. Runs once. */
  const end = (): void => {
    if (gone) return;
    dispose();
    endLink(host, hooks);
  };
  // The deadline, or the page going away, ends the screen even mid-approval (#801); another screen taking the
  // page ends it quietly (#801).
  approval.life.onEnd((quiet) => { if (quiet) dispose(); else end(); });
  const leave = (): void => {
    dispose();
    hooks.onCancel();
  };
  const escape = (event: KeyboardEvent): void => {
    if (event.key !== "Escape" || event.defaultPrevented || approving) return;
    leave();
  };
  document.addEventListener("keydown", escape);
  back.addEventListener("click", () => { if (!approving) leave(); });

  button.addEventListener("click", () => {
    if (approving || gone || approval.life.due()) return;
    approving = true;
    button.disabled = true;
    back.disabled = true;
    if (ownDeviceInput) ownDeviceInput.disabled = true;
    error.textContent = "";
    status.textContent = "Waiting for you to authenticate…";
    const waiting: Loading = loading(button.querySelector<HTMLElement>(".busy-count")!, 400);
    void (async () => {
      try {
        const ownDevice = hooks.ownDevice === true || ownDeviceInput?.checked === true;
        const result = await approveJoinLink(approval.engine, linkTransport(post, isGone), {
          code: approval.code,
          // The screen's own copy: the loop reads it only at its synchronous signing calls and never keeps it across an
          // await; this screen wipes it when it goes (dispose), and a tap the person cancels may be tried again with it.
          secret: approval.secret,
          fields: approval.fields,
          operation: approval.operation,
          origin: location.origin,
          onSent: () => { status.textContent = `Waiting for ${name}…`; },
          signal: stop.signal,
          deadline: approval.life.deadline,
          ...(ownDevice ? { ownDevice: true } : {}),
        });
        // Ended under the approval (deadline, pagehide, Escape): the screen already said so; nothing more to draw.
        if (gone) return;
        if (result.done) {
          const approved: Approved = { kind: "join_machine", device: name, ...(result.rejoined ? { rejoined: true } : {}) };
          dispose();
          hooks.onApproved(approved);
          if (hooks.showSuccess) hooks.showSuccess(approved); else mountDeviceApprovalSuccess(host, approved);
        } else if (result.reason === "ended") {
          end();
        } else if (result.reason !== "cancelled") {
          dispose();
          renderError(host, true, approveFailureText(result.reason, name), errorBack(hooks), inSetup(hooks));
        }
      } catch (failure: unknown) {
        if (gone) return;
        // 401 or 403 from the tap (device-approve-start, -finish, or the account's wraps): the request expired, was
        // used, or this session may no longer approve it (`deviceApprovalError`). None can be tried again, so the secret
        // goes now and the request is over, through the caller's ended state like every other end (#801).
        if (failure instanceof AuthError && (failure.status === 401 || failure.status === 403)) {
          end();
          return;
        }
        if (failure instanceof JoinEngineError) {
          dispose();
          renderError(host, true, engineText(failure), errorBack(hooks), inSetup(hooks));
          return;
        }
        // The tap was cancelled or the passkey can't approve: nothing was sent, so the person may try again.
        approving = false;
        button.disabled = false;
        back.disabled = false;
        if (ownDeviceInput) ownDeviceInput.disabled = false;
        status.textContent = "";
        error.textContent = safeAuthMessage(failure);
      } finally {
        waiting.done();
      }
    })();
  });
}

/** A relay the server no longer holds for this session: the request is over. */
function isGone(error: unknown): boolean {
  return error instanceof AuthError && (error.status === 401 || error.status === 403);
}
