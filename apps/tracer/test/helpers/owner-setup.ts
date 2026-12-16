/**
 * The last step of a browser spec's first-run owner setup: press "Open infraternal" and wait until the app opens
 * (#801, D26 amended 2026-12-12).
 *
 * Since D26 was amended, the new owner stays pending until the server's roster genesis finishes. Meanwhile the setup
 * card stays up and its button carries the setup line: busy with "Finishing server setup…", or "Continue" when the
 * browser wants a fresh press for the signer's passkey prompt. The app (`.sh-root`) opens only once setup has finished,
 * so a spec can no longer wait for the shell straight after "Open infraternal". Every spec that drives the real
 * first-run path calls {@link openInfraternalAfterSetup} instead, so the flow lives in one place.
 *
 * After the genesis, a server whose device connections are not set up yet first shows "Set up device connections"
 * (#1073), and then setup's last step asks for the server's computer's join link (#901 G4). These specs are about
 * neither, so the helper presses "Not now" on whichever shows, as a person who does them later would.
 * {@link reachOwnDeviceStep} confirms the passkey step and stops on the last step instead, for the specs that are.
 *
 * Use it with the `Page` that has just ticked the recovery-key checkbox (`.auth-check`):
 *
 * ```ts
 * await page.locator(".auth-check").click();
 * await openInfraternalAfterSetup(page);
 * ```
 */
import type { Page } from "playwright/test";
import { SETUP_CONTINUE, SETUP_FINISH } from "../../src/roster-setup";

/**
 * How long {@link openInfraternalAfterSetup} waits for the app by default, in milliseconds. A genesis takes seconds;
 * this leaves room for a slow CI host without hiding a setup that never finishes.
 */
export const OWNER_SETUP_SHELL_MS = 60_000;

/** How many times the helper presses "Continue" at most, as a person would before giving up. */
const MAX_CONTINUE_PRESSES = 2;

/** How often the helper looks at the card again while it waits, in milliseconds. */
const POLL_MS = 250;

/**
 * How long one press on the device connections card may wait for its button to be still and enabled, in
 * milliseconds. The card's entry animation is 240 ms; past this the press is dropped and the next pass looks again.
 */
const CLICK_MS = 2_000;

/** Pages that already log their setup lines, so attaching twice does not print every line twice. */
const logged = new WeakSet<Page>();

/**
 * Sends the page's errors, warnings, uncaught exceptions and `ROSTER_*` console lines to the test log, so a setup that
 * never finishes says why. A spec may call it right after it creates the page, to catch lines from earlier steps too;
 * {@link openInfraternalAfterSetup} calls it as well. Calling it again for the same page does nothing.
 */
export function logSetupConsole(page: Page): void {
  if (logged.has(page)) return;
  logged.add(page);
  page.on("console", (message) => {
    const text = message.text();
    if (message.type() === "error" || message.type() === "warning" || /^ROSTER_/.test(text)) console.log(`page ${message.type()}: ${text}`);
  });
  page.on("pageerror", (error) => { console.log(`page error: ${error.message}`); });
}

/**
 * Presses "Open infraternal" on the setup card and waits until the app (`.sh-root`) is visible.
 *
 * While it waits, it presses "Continue" when the card offers it, at most twice, as a person would. It never presses
 * "Finish setup": the card shows that only after its quiet attempts gave up, which is a failure here, so it throws at
 * once. If the app does not open within `timeoutMs`, it throws too. Either error names the card's `#setup-line` text
 * and `#setup-next` label, plus how many times it pressed "Continue".
 *
 * It resolves as soon as `.sh-root` is visible; a spec that needs more (a terminal, a window) waits for that after.
 *
 * @param page the page whose setup card shows the saved recovery key, with its checkbox ticked.
 * @param timeoutMs how long to wait for the app; defaults to {@link OWNER_SETUP_SHELL_MS}.
 */
export async function openInfraternalAfterSetup(page: Page, timeoutMs: number = OWNER_SETUP_SHELL_MS): Promise<void> {
  await waitPastSetup(page, timeoutMs, false);
}

/**
 * Like {@link openInfraternalAfterSetup}, but stops on setup's last step, "Add your server's computer" (#901 G4),
 * and resolves once its card shows. On the way it confirms "Set up device connections" with the page's passkey if
 * that card shows (#1073), so the page needs a virtual authenticator that supports PRF on such a server.
 */
export async function reachOwnDeviceStep(page: Page, timeoutMs: number = OWNER_SETUP_SHELL_MS): Promise<void> {
  await waitPastSetup(page, timeoutMs, true);
}

/**
 * Presses "Not now" on setup's last step, "Add your server's computer" (#901 G4), once it shows. For specs that press
 * "Open infraternal" themselves and are not about that step.
 */
export async function skipOwnDeviceStep(page: Page): Promise<void> {
  await page.locator("#own-device-later").click();
}

/** Presses "Open infraternal" and follows the setup line; `stopAtStep` stops on the last step instead of the app. */
async function waitPastSetup(page: Page, timeoutMs: number, stopAtStep: boolean): Promise<void> {
  logSetupConsole(page);
  await page.getByRole("button", { name: "Open infraternal" }).click();
  const shell = page.locator(".sh-root");
  const step = page.locator("#own-device-later");
  const connectionsLater = page.locator("#device-connections-later");
  const connectionsConfirm = page.locator("#device-connections-confirm");
  const button = page.locator("#setup-next");
  const deadline = Date.now() + timeoutMs;
  let presses = 0;
  let gaveUp = false;
  while (Date.now() < deadline) {
    if (!stopAtStep && await shell.isVisible()) return;
    if (await step.isVisible()) {
      if (stopAtStep) return;
      await step.click();
      continue;
    }
    if (await connectionsLater.isVisible()) {
      // The helper checks the button it is about to press, never its neighbour: while the page asks the server whether
      // device connections need the passkey, the card shows "Checking device connections" with Confirm off and Not now
      // on, and a ceremony in flight turns both off (#1112). The click is bounded too, because the card is drawn
      // again when the answer arrives: a press aimed at the old button looks again on the next pass instead of
      // waiting out the test.
      const target = stopAtStep ? connectionsConfirm : connectionsLater;
      if (await target.isEnabled({ timeout: POLL_MS }).catch(() => false)) await target.click({ timeout: CLICK_MS }).catch(() => undefined);
      // sleep: the passkey ceremony ends on the authenticator's own timing, with nothing the helper can await here.
      await page.waitForTimeout(POLL_MS);
      continue;
    }
    // Every read here is bounded: a locator read waits for its element up to the test's whole timeout, and the card
    // (with `#setup-next`) leaves the page as setup finishes, before `.sh-root` shows. An unbounded read there would
    // wait out the test instead of looking for the shell again.
    const label = (await button.textContent({ timeout: POLL_MS }).catch(() => null))?.trim();
    // "Finish setup" means the quiet attempts gave up; waiting longer cannot open the app, so fail now.
    if (label === SETUP_FINISH) { gaveUp = true; break; }
    if (label === SETUP_CONTINUE && presses < MAX_CONTINUE_PRESSES && await button.isEnabled({ timeout: POLL_MS }).catch(() => false)) {
      console.log(`setup line: pressing ${SETUP_CONTINUE}`);
      await button.click();
      presses += 1;
    }
    // sleep: the setup line changes on the page's own retry timers, with no event a test can await; poll it every POLL_MS until the shell opens or the deadline passes.
    await page.waitForTimeout(POLL_MS);
  }
  const line = await page.locator("#setup-line").textContent({ timeout: POLL_MS }).catch(() => null);
  const label = await button.textContent({ timeout: POLL_MS }).catch(() => null);
  const why = gaveUp ? `the setup card offers "${SETUP_FINISH}"` : `the ${stopAtStep ? "last step" : "shell"} did not open within ${timeoutMs} ms of "Open infraternal"`;
  throw new Error(`${why}; setup line ${JSON.stringify(line)}, button ${JSON.stringify(label)}, ${SETUP_CONTINUE} presses ${presses}`);
}
