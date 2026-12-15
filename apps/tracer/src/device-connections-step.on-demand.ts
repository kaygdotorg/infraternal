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
 * Words say "device", never host or machine (D469), and name no keys or certificates (TASTE "Human words").
 */
import { BRAND_MARK, KEY_MARK } from "./auth-marks";

/** The card's title: the same words the terminal sends the person to look for. */
export const DEVICE_CONNECTIONS_TITLE = "Set up device connections";
/** What the passkey touch is for, in one plain line. */
export const DEVICE_CONNECTIONS_BODY = "Confirm with your passkey so this server can connect to your devices, starting with the computer it runs on.";
/** The primary button's words. */
export const DEVICE_CONNECTIONS_CONFIRM = "Confirm with passkey";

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
}

/**
 * Draw the card in `host`. A press of "Confirm with passkey" runs `hooks.confirm`; while it runs both buttons are off,
 * so a second press can't start a second ceremony. Returns a function that ends the card: after it no press does
 * anything, and a ceremony still running calls neither `done` nor shows its error.
 */
export function mountDeviceConnectionsStep(host: HTMLElement, hooks: DeviceConnectionsStepHooks): () => void {
  host.innerHTML = `<section class="auth-screen" aria-label="${DEVICE_CONNECTIONS_TITLE}">
    <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="device-connections-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <h1 id="device-connections-title"></h1>
      <p class="auth-lede" id="device-connections-body"></p>
      <p class="auth-error-line" id="device-connections-error" role="alert" hidden></p>
      <button class="auth-primary auth-login" id="device-connections-confirm" type="button">${KEY_MARK}<span></span></button>
      <button class="auth-text-button" id="device-connections-later" type="button">Not now</button>
    </section>
  </section>`;
  host.querySelector<HTMLElement>("#device-connections-title")!.textContent = DEVICE_CONNECTIONS_TITLE;
  host.querySelector<HTMLElement>("#device-connections-body")!.textContent = DEVICE_CONNECTIONS_BODY;
  const confirm = host.querySelector<HTMLButtonElement>("#device-connections-confirm")!;
  confirm.querySelector("span")!.textContent = DEVICE_CONNECTIONS_CONFIRM;
  const later = host.querySelector<HTMLButtonElement>("#device-connections-later")!;
  const error = host.querySelector<HTMLElement>("#device-connections-error")!;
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
    if (ended || confirm.disabled) return;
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
