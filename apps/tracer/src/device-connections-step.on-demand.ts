// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's passkey step for device connections (#1073, #1074, owner ruling 2026-12-15).
 *
 * Right after the first owner signs up, the server cannot add any device yet: its device connections (the key that
 * vouches for every device, D168) are set up only by an administrator's passkey. `server init` meanwhile waits in the
 * terminal to add the server's own computer, and an Enter pressed before this step is done gets "finish Set up device
 * connections in the browser" from the terminal. So setup goes straight on to this card: one passkey touch, then
 * "Add your server's computer" (`own-device-step.on-demand.ts`), which tells the person to press Enter in the terminal.
 *
 * The card draws only; the page hands it the ceremony (`confirm`) and decides what comes before and after. A failed
 * ceremony stays on the card with its reason, so the person can try again. "Not now" ends setup; the palette row and
 * Settings offer the same step later.
 *
 * Before the passkey the page asks the server whether its device connections need it. That question has a bounded
 * wait, and the card has a view for each moment of it ({@link DeviceConnectionsView}): "checking" when the answer is
 * slow, so the person never looks at a frozen screen, and "no answer" with "Try again" when the wait ran out.
 *
 * Words say "device", never host or machine (D469), and name no keys or certificates (TASTE "Human words").
 */
import { BRAND_MARK, KEY_MARK } from "./auth-marks";
import { deviceConnectionsTitle } from "./canvas/authority/authority-run.on-demand";
import { DEVICE_CONNECTIONS_STEP, renderLaterSetupSteps, setupStepsMarkup, type SetupArrival } from "./setup-steps";

/** The card's title: the same words the terminal sends the person to look for. */
export const DEVICE_CONNECTIONS_TITLE = "Set up device connections";
/** What the passkey touch is for, in one plain line. */
export const DEVICE_CONNECTIONS_BODY = "Confirm with your passkey so this server can connect to your devices, starting with the computer it runs on.";
/** The primary button's words. */
export const DEVICE_CONNECTIONS_CONFIRM = "Confirm with passkey";
/** The primary button's words while the page is still asking the server, with the button off. */
export const DEVICE_CONNECTIONS_CHECKING = "Checking device connections";
/** The card's line when the server did not answer the question in time. */
export const DEVICE_CONNECTIONS_NO_ANSWER = "Couldn't check device connections. Check your connection and try again.";
/** The primary button's words when the server did not answer: it asks again. */
export const DEVICE_CONNECTIONS_RETRY = "Try again";

/**
 * What the card shows. `ready` offers the passkey; `initialized` says whether the server's device connections already
 * exist (locked after a restart) or are still to be set up. `checking` waits for the server's answer with the button
 * off, `no-answer` says the wait ran out and turns the button into "Try again".
 */
export type DeviceConnectionsView = { kind: "ready"; initialized: boolean } | { kind: "checking" } | { kind: "no-answer" };

/** How the ceremony ended: the page maps every failure to a sentence for the person. */
export type DeviceConnectionsResult = { ok: true } | { ok: false; message: string };

/** What the card hands back to the page. */
export interface DeviceConnectionsStepHooks {
  /** Runs the passkey ceremony once. Never throws; a failure carries the sentence the card shows. */
  confirm(): Promise<DeviceConnectionsResult>;
  /** The ceremony succeeded: the page goes on to the next step. Called at most once. */
  done(): void;
  /**
   * "Not now": setup ends here and the page goes on into the app. `instant` is true for a press from the keyboard,
   * which skips the welcome's motion as the setup card's own button does.
   */
  finish(instant: boolean): void;
  /** "Try again" in the `no-answer` view: the page asks the server again and draws the view that fits its answer. */
  retry(): void;
}

/**
 * Draw the card in `host` as `view` (by default ready, for a fresh server). A press of "Confirm with passkey" runs
 * `hooks.confirm`; while it runs both buttons are off, so a second press can't start a second ceremony. Returns a
 * function that ends the card: after it no press does anything, and a ceremony still running calls neither `done` nor
 * shows its error. The card is step 5 of setup's six (#1105): `arrival` says the recovery key was just saved, so its
 * tick in the step row draws on.
 */
export function mountDeviceConnectionsStep(host: HTMLElement, hooks: DeviceConnectionsStepHooks, view: DeviceConnectionsView = { kind: "ready", initialized: false }, arrival?: SetupArrival): () => void {
  host.innerHTML = `<section class="auth-screen" aria-label="${DEVICE_CONNECTIONS_TITLE}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-connections-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      ${setupStepsMarkup(DEVICE_CONNECTIONS_STEP)}
      <h1 id="device-connections-title"></h1>
      <p class="auth-lede" id="device-connections-body"></p>
      <p class="auth-error-line" id="device-connections-error" role="alert" hidden></p>
      <button class="auth-primary auth-login" id="device-connections-confirm" type="button">${view.kind === "ready" ? KEY_MARK : ""}<span></span></button>
      <button class="auth-text-button" id="device-connections-later" type="button">Not now</button>
    </section>
  </section>`;
  renderLaterSetupSteps(host, DEVICE_CONNECTIONS_STEP, arrival);
  // Until the server answers, the title is the one the terminal names. A server whose device connections exist and
  // are locked after a restart has nothing to set up, so its card says "Unlock device connections".
  host.querySelector<HTMLElement>("#device-connections-title")!.textContent = view.kind === "ready" ? deviceConnectionsTitle(view.initialized) : DEVICE_CONNECTIONS_TITLE;
  host.querySelector<HTMLElement>("#device-connections-body")!.textContent = DEVICE_CONNECTIONS_BODY;
  const confirm = host.querySelector<HTMLButtonElement>("#device-connections-confirm")!;
  confirm.querySelector("span")!.textContent = view.kind === "checking" ? DEVICE_CONNECTIONS_CHECKING : view.kind === "no-answer" ? DEVICE_CONNECTIONS_RETRY : DEVICE_CONNECTIONS_CONFIRM;
  const later = host.querySelector<HTMLButtonElement>("#device-connections-later")!;
  const error = host.querySelector<HTMLElement>("#device-connections-error")!;
  if (view.kind === "checking") {
    confirm.disabled = true;
    confirm.toggleAttribute("aria-busy", true);
  }
  if (view.kind === "no-answer") {
    error.textContent = DEVICE_CONNECTIONS_NO_ANSWER;
    error.hidden = false;
  }
  const events = new AbortController();
  let ended = false;
  const stop = (): void => {
    ended = true;
    events.abort();
  };
  /** Turns both buttons off while a ceremony runs, and back on when it failed. */
  const busy = (on: boolean): void => {
    confirm.disabled = on;
    later.disabled = on;
    confirm.toggleAttribute("aria-busy", on);
  };
  confirm.addEventListener("click", () => {
    // No passkey before the server has said it needs one, even if the button were somehow pressed.
    if (ended || confirm.disabled || view.kind === "checking") return;
    if (view.kind === "no-answer") {
      stop();
      hooks.retry();
      return;
    }
    error.hidden = true;
    error.textContent = "";
    busy(true);
    void hooks.confirm().then((result) => {
      if (ended) return;
      if (result.ok) {
        stop();
        hooks.done();
        return;
      }
      busy(false);
      error.textContent = result.message;
      error.hidden = false;
      confirm.focus({ preventScroll: true });
    });
  }, { signal: events.signal });
  later.addEventListener("click", (event) => {
    if (ended) return;
    stop();
    hooks.finish(event.detail === 0);
  }, { signal: events.signal });
  confirm.focus({ preventScroll: true });
  return stop;
}
