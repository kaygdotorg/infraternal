// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's last step: "Add your server's computer" (#901 G4, paper r4 §6.6, D512, D532, D533).
 *
 * `sudo infraternal server init --system` installs the server, then the infraternal agent on the same computer, and
 * prints that computer's join link and waits (D512). This card, shown after the genesis on every first-time setup, is
 * where the person brings that link in. It needs no hint from the server and asks the server nothing: it does nothing
 * until the person pastes a link or opens one in this tab, and then hands it to the join-link approval screen
 * (`device-approval.on-demand.ts`, slice b). That screen checks the link's tag before it shows any part of the
 * device's offer, the name included, checks the offer against this tab's own verified roster, and approves only on an
 * explicit passkey tap (D533, D534).
 *
 * The card never approves, suggests or picks a join the server lists, whatever it says about where the join comes
 * from. The only way in is the link from the person's terminal (click, QR or paste), because its secret is the check
 * (contracts/join-link.md §1). A pasted link sits in the field as text until "Add it"; the field is emptied at once,
 * and the secret lives on only as the bytes the approval screen zeroes.
 *
 * "Not now" ends setup; the terminal keeps waiting and the link still works from any approver until it expires. A link
 * that expired, here or during the approval, brings the person back here with {@link OwnDeviceNotice} `expired`: the
 * terminal that printed it has stopped and says to run `infraternal up` again for a new link.
 *
 * Words say "device", never host or machine (D469), and stay calm (D530).
 */
import { readStepLink, type StepLink } from "./own-device-link";
import { JOIN_LINK_LIFETIME_MS, JOIN_LINK_NOT_CLEARED, clearJoinFragment, joinFragmentKind, takeStrictJoinFragment, type JoinLink } from "./join-link";
import { BRAND_MARK } from "./auth-marks";
import { OWN_DEVICE_STEP, SETUP_STEP_COUNT, renderLaterSetupSteps, setupStepsMarkup, type SetupArrival } from "./setup-steps";

/** The step's title. */
export const OWN_DEVICE_TITLE = "Add your server's computer";
/**
 * What the step asks for. `server init` waits in the terminal until the person presses Enter there (#1073), and only
 * then asks the server for the join link, so the card says to press Enter before it asks for the link.
 */
export const OWN_DEVICE_BODY = "Add the computer your server runs on as a device to open terminals on it. Go back to its terminal and press Enter, then open the link it shows or paste it here.";
/** The phishing note (contracts/join-link.md §1): the name a device sends is no proof of whose it is. */
export const OWN_DEVICE_NOTE = "Only add a device you're setting up right now.";
/** Under the field when what was pasted is not a join link for this server. */
export const OWN_DEVICE_NOT_A_LINK = "That isn't a join link for this server. Copy it again from your terminal.";
/** The expired-link state: the terminal that printed the link has stopped, and `up` makes a new one. */
export const OWN_DEVICE_EXPIRED = "That link expired. Run infraternal up again on your server's computer for a new link, then open or paste it here.";
/** The success card's title. */
export const ownDeviceAdded = (device: string): string => `${device} is a device now`;
/**
 * The success card's title when the device was already one of yours and came back (slice c r3c: the commit carried
 * `"rejoined": true`, the server already had a row for it). The same words the approval screen uses for it.
 */
export const ownDeviceBack = (device: string): string => `${device} is back on your devices`;

/** Why the step is drawn again: `expired` when the last link it took ended before the device joined. */
export type OwnDeviceNotice = "expired";

/** What the step hands back to the page. */
export interface OwnDeviceStepHooks {
  /**
   * Setup is over ("Not now", or "Open infraternal" after the device joined): the page goes on into the app. `instant`
   * is true for a press from the keyboard, which skips the welcome's motion as the setup card's own button does.
   */
  finish(instant: boolean): void;
  /**
   * A link the person brought in, for the join-link approval screen. The step has already dropped the field's text;
   * `link.secret` is the only copy, and the approval screen zeroes it on every path.
   */
  approve(link: StepLink): void;
  /**
   * The card stopped: every listener of it is gone. Called once, on every way out (a hand-over, "Not now", the dead
   * end when the address can't be cleared, or the page stopping it). The page uses it to stop treating a join link
   * that arrives by hashchange as the card's (#801).
   */
  stopped(): void;
}

/**
 * Draw the step in `host`. Returns a function that removes its listeners; the page calls it when it moves on. The card
 * is step 6 of setup's six (#1105); `arrival` says the step before was just finished, so its tick draws on. The card
 * drawn again after the person went back to the terminal (a cancelled approval, an expired link) has none.
 */
export function mountOwnDeviceStep(host: HTMLElement, hooks: OwnDeviceStepHooks, notice?: OwnDeviceNotice, arrival?: SetupArrival): () => void {
  host.innerHTML = `<section class="auth-screen" aria-label="${OWN_DEVICE_TITLE}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="own-device-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      ${setupStepsMarkup(OWN_DEVICE_STEP)}
      <h1 id="own-device-title"></h1>
      <p class="auth-lede" id="own-device-body"></p>
      <p class="auth-error-line" id="own-device-notice" role="status" hidden></p>
      <label class="auth-label" for="own-device-link">Join link</label>
      <input id="own-device-link" class="auth-input auth-mono" type="text" inputmode="url" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" placeholder="Paste the link" />
      <p class="auth-error-line" id="own-device-link-error" role="alert" hidden></p>
      <p class="device-approval-note" id="own-device-note"></p>
      <button class="auth-primary auth-login" id="own-device-add" type="button" disabled><span>Add it</span></button>
      <button class="auth-text-button" id="own-device-later" type="button">Not now</button>
    </section>
  </section>`;
  const text = (id: string, value: string): HTMLElement => {
    const element = host.querySelector<HTMLElement>(`#${id}`)!;
    element.textContent = value;
    return element;
  };
  renderLaterSetupSteps(host, OWN_DEVICE_STEP, arrival);
  text("own-device-title", OWN_DEVICE_TITLE);
  text("own-device-body", OWN_DEVICE_BODY);
  text("own-device-note", OWN_DEVICE_NOTE);
  if (notice === "expired") text("own-device-notice", OWN_DEVICE_EXPIRED).hidden = false;
  const field = host.querySelector<HTMLInputElement>("#own-device-link")!;
  const error = host.querySelector<HTMLElement>("#own-device-link-error")!;
  const add = host.querySelector<HTMLButtonElement>("#own-device-add")!;
  const later = host.querySelector<HTMLButtonElement>("#own-device-later")!;
  const events = new AbortController();
  let done = false;
  /**
   * When a valid link in the field stops being kept (#801): {@link JOIN_LINK_LIFETIME_MS} after it first
   * appeared there, and kept through "Add it". A link left in the field without a press would otherwise hold its secret
   * for as long as the page lives, back-forward cache included.
   */
  let fieldDeadline: number | undefined;
  let expiryTimer: ReturnType<typeof setTimeout> | undefined;
  const forgetDeadline = (): void => {
    clearTimeout(expiryTimer);
    expiryTimer = undefined;
    fieldDeadline = undefined;
  };
  /** Disposing the step also empties the field, so nothing of a link outlives the card. */
  const stop = (): void => {
    const first = !done;
    done = true;
    field.value = "";
    forgetDeadline();
    events.abort();
    if (first) hooks.stopped();
  };

  /**
   * The dead end for a link that stayed in the address bar: the field, "Add it" and "Not now" go away and the card says
   * to close the page and open the link again. Nothing here holds a secret by then.
   */
  const blocked = (): void => {
    field.value = "";
    stop();
    // Removed rather than hidden: the card's buttons set their own `display`, which would beat `hidden`.
    for (const selector of ["#own-device-body", "#own-device-notice", "#own-device-note", "label[for=own-device-link]"]) host.querySelector(selector)?.remove();
    for (const element of [field, add, later]) element.remove();
    error.textContent = JOIN_LINK_NOT_CLEARED;
    error.hidden = false;
  };
  /** Hand `link` on, once: the field's text goes first, so no copy of the link stays on the page. */
  const handOff = (link: StepLink): void => {
    if (done) { link.secret.fill(0); return; }
    field.value = "";
    stop();
    hooks.approve(link);
  };
  /**
   * The field's text as a link, or undefined. The parse is done again for "Add it" rather than kept, so no secret
   * bytes wait in memory for a press that may never come.
   */
  const peek = (): boolean => {
    const link = readStepLink(field.value, location.origin);
    link?.secret.fill(0);
    return link !== undefined;
  };
  /** The link in the field outlived its deadline: it goes, and the card asks for a fresh one as for an expired link. */
  const expire = (): void => {
    field.value = "";
    forgetDeadline();
    refresh();
    text("own-device-notice", OWN_DEVICE_EXPIRED).hidden = false;
  };
  /** Timers can be late or held back while the page is hidden, so the deadline is also checked against the clock. */
  const pastDeadline = (): boolean => fieldDeadline !== undefined && Date.now() >= fieldDeadline;
  /**
   * Re-read the field after any change. The deadline starts when a valid link first shows up and stays through edits:
   * an edit that breaks the link and one that mends it again is the same text with the same secret, so it gets no fresh
   * ten minutes (#801). Only an emptied field forgets it, and the step forgets it when it is put away, ends or
   * hands the link on. Text that no longer reads as a link may still hold the secret, so the deadline still clears it.
   */
  const refresh = (): void => {
    const valid = peek();
    if (field.value === "") forgetDeadline();
    else if (pastDeadline()) {
      expire();
      return;
    } else if (valid && fieldDeadline === undefined) {
      fieldDeadline = Date.now() + JOIN_LINK_LIFETIME_MS;
      expiryTimer = setTimeout(expire, JOIN_LINK_LIFETIME_MS);
    }
    add.disabled = !valid;
    // Say it only once something is there; an empty field is no mistake.
    const wrong = !valid && field.value.trim() !== "";
    error.textContent = wrong ? OWN_DEVICE_NOT_A_LINK : "";
    error.hidden = !wrong;
    if (wrong) field.setAttribute("aria-invalid", "true"); else field.removeAttribute("aria-invalid");
  };
  field.addEventListener("input", refresh, { signal: events.signal });
  field.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !add.disabled) { event.preventDefault(); add.click(); }
  }, { signal: events.signal });
  add.addEventListener("click", () => {
    if (pastDeadline()) { expire(); return; }
    const deadline = fieldDeadline;
    const link = readStepLink(field.value, location.origin);
    // The link keeps the deadline it got when it first showed up in the field; a late press starts no new ten minutes.
    if (link && deadline !== undefined) handOff({ ...link, deadline });
    else {
      link?.secret.fill(0);
      refresh();
    }
  }, { signal: events.signal });
  // Putting the page away (closing it, or the browser keeping it in the back-forward cache; switching tabs is not
  // that) empties the field, so a restored page holds no link. Coming back past the deadline ends it too.
  addEventListener("pagehide", () => {
    field.value = "";
    forgetDeadline();
    refresh();
  }, { signal: events.signal });
  const recheck = (): void => { if (pastDeadline()) expire(); };
  addEventListener("pageshow", recheck, { signal: events.signal });
  document.addEventListener("visibilitychange", recheck, { signal: events.signal });
  later.addEventListener("click", (event) => {
    field.value = "";
    stop();
    hooks.finish(event.detail === 0);
  }, { signal: events.signal });
  // A link opened in this tab (the address bar, or a click that reuses it) arrives as a new fragment. It goes through the
  // same classifier and the same take-and-clear path as on load (`joinFragmentKind`, `takeStrictJoinFragment`, contract
  // §3), and an exact host link goes on as a pasted one would. A fragment that names no approval is left
  // alone. The older phone form is no host link: it is cleared and the card says so. When the address can't be cleared,
  // any secret is already zeroed and the card becomes a dead end (`blocked`), because going on would leave the link in
  // the address bar, its history and any screenshot.
  addEventListener("hashchange", () => {
    const kind = joinFragmentKind(location.hash);
    if (kind === "none") return;
    const link: JoinLink | undefined = kind === "strict"
      ? takeStrictJoinFragment(location, history)
      : clearJoinFragment(location, history) ? { error: OWN_DEVICE_NOT_A_LINK } : { error: JOIN_LINK_NOT_CLEARED };
    if (!link) return;
    if ("error" in link && link.error === JOIN_LINK_NOT_CLEARED) {
      blocked();
      return;
    }
    if ("error" in link) {
      error.textContent = OWN_DEVICE_NOT_A_LINK;
      error.hidden = false;
      return;
    }
    handOff({ code: link.userCode, secret: link.secret, deadline: Date.now() + JOIN_LINK_LIFETIME_MS });
  }, { signal: events.signal });
  field.focus({ preventScroll: true });
  return stop;
}

/**
 * "<device> is a device now", after the approval screen saw the device's change commit, or "<device> is back on your
 * devices" when `rejoined` says the device was already enrolled and came back (#801 slice c). Both are a success, and
 * both go on with "Open infraternal". `device` is the name the device sent, shown only after its tag checked; it is
 * only ever set as text. Its step row shows all six setup steps done, the last tick drawing on (#1105).
 */
export function mountOwnDeviceAdded(host: HTMLElement, device: string, finish: (instant: boolean) => void, rejoined = false): void {
  host.innerHTML = `<section class="auth-screen" aria-label="${rejoined ? "Device back" : "Device added"}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="own-device-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      ${setupStepsMarkup(SETUP_STEP_COUNT)}
      <h1 id="own-device-title"></h1>
      <button class="auth-primary auth-login" id="own-device-open" type="button"><span>Open infraternal</span></button>
    </section>
  </section>`;
  renderLaterSetupSteps(host, SETUP_STEP_COUNT, { instant: false });
  host.querySelector<HTMLElement>("#own-device-title")!.textContent = rejoined ? ownDeviceBack(device) : ownDeviceAdded(device);
  host.querySelector<HTMLButtonElement>("#own-device-open")!.addEventListener("click", (event) => finish(event.detail === 0), { once: true });
}
