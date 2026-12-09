// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The setup page: choose the infraternal server this extension works with (#580, kayg 2026-12-08).
 *
 * The toolbar button opens it until a server is chosen and allowed, with the address of the tab the person was on
 * filled in (`#<origin>` in the page address). It is also the extension's options page, for changing the server.
 *
 * It is the product's sign-in screen, built from the same parts: the glyph-field backdrop (`mountFaultyTerminal`), the
 * scheme (`createAuthScheme`), the keyboard focus ring (`installFocusRing`) and the sign-in card's stylesheets, so the
 * two cannot drift (owner 2026-12-09, #784).
 *
 * Flow, in what the person sees:
 * 0. A server is chosen and allowed: **Connected**, with **Open infraternal** and **Change server**, which shows the
 *    address form below.
 * 1. "Server address", filled in when known, and **Allow and open**.
 * 2. The press asks the browser for access to that one HTTPS origin. The request is the first thing the press does:
 *    browsers only show the prompt during the press itself, so nothing is awaited before it.
 * 3. Allowed: the choice is saved, the worker puts the page bridge into that server's open tabs, and infraternal opens
 *    in this tab. The status line says so. Refused: the status line says that nothing changed and why.
 *
 * Changing to another server forgets the old one (its access, its page script and the link key), so a key made for
 * one server is never offered to another. The worker does the key part when it sees the choice change.
 */
import { extension } from "./browser";
import { suggestedServer } from "./channel";
import { deploymentFor, ensureBridge, forgetDeployment, parseServerAddress, readDeployment, saveDeployment } from "./deployment";
import { BRAND_MARK } from "../../tracer/src/auth-marks";
import { createAuthScheme } from "../../../packages/ui/src/auth-scheme";
import { BACKDROP_START_MS } from "../../../packages/ui/src/backdrop-start";
import { mountFaultyTerminal, type FaultyTerminal } from "../../../packages/ui/src/faulty-terminal";
import { installFocusRing } from "../../../packages/ui/src/focus-ring";
import { connectedServer, openTarget, type SetupApi } from "./setup-view";

// The product's mark on the card, the same glyph as on the sign-in card. A fixed string, never page input.
document.querySelector("#mark")!.outerHTML = BRAND_MARK;
installFocusRing();

/** The sign-in backdrop behind the card, once started. Its glyphs follow the scheme. */
let backdrop: FaultyTerminal | undefined;
/**
 * The page's scheme, the sign-in one with no saved theme: the system decides. scheme.js painted it before the first
 * paint without listening; this is the page's one listener, which keeps the backdrop in step.
 */
const scheme = createAuthScheme();
scheme.use((now) => backdrop?.setLight(now));
setTimeout(() => {
  // The scheme as it is now: the system may have switched during the wait.
  backdrop = mountFaultyTerminal(document.querySelector<HTMLCanvasElement>("#faulty-field")!, scheme.isLight());
}, BACKDROP_START_MS);

/** The browser calls behind what the page shows and where Open goes (setup-view.ts). */
const pairing: SetupApi = {
  read: readDeployment,
  allowed: (chosen) => extension.permissions.contains(chosen.grant),
  bridge: ensureBridge,
};

/** The address form; its submit is the press that may ask the browser for access. */
const form = document.querySelector<HTMLFormElement>("#setup")!;
/** The "Connected" view, shown instead of the form while a server is chosen and allowed. */
const connected = document.querySelector<HTMLElement>("#connected")!;
/** The server address field. */
const field = document.querySelector<HTMLInputElement>("#server")!;
/** The one-sentence answer above the button: waiting, allowed, or what went wrong. */
const status = document.querySelector<HTMLElement>("#status")!;
/** Which server is chosen now, and whether it is allowed. */
const current = document.querySelector<HTMLElement>("#current")!;

/**
 * One plain sentence in the notice row above the button, as the product's sign-in shows its answers and errors.
 * `tone` (neutral, done, or a problem) is kept on the element for tests and assistive tooling.
 */
function say(text: string, tone: "plain" | "ok" | "warn" = "plain"): void {
  status.textContent = text;
  status.dataset.tone = tone;
}

/** Shows which server is chosen now and whether the browser allows it. */
async function showCurrent(): Promise<void> {
  const chosen = await readDeployment();
  if (!chosen) { current.textContent = "No server chosen yet."; return; }
  const allowed = await extension.permissions.contains(chosen.grant);
  // The address in its own element, as text: it is the person's input, never markup.
  const address = document.createElement("b");
  address.className = "setup-origin";
  address.textContent = chosen.origin;
  if (allowed) current.replaceChildren("Works with ", address, ".");
  else current.replaceChildren("Chosen: ", address, ". Not allowed yet: press the button to allow it.");
}

/** Shows the address form instead of the Connected view. */
function showForm(): void {
  connected.hidden = true;
  form.hidden = false;
}

/** The address the toolbar passed in (`#<origin>`): the tab the person was on, or the server chosen before. */
field.value = suggestedServer(location.hash);
// Any failure on the way shows the form: the card is never left blank.
void (async () => {
  const saved = await readDeployment();
  if (!field.value && saved) field.value = saved.origin;
  await showCurrent();
  // Chosen and allowed, and no other server suggested: this browser is connected. Otherwise, the form.
  const chosen = await connectedServer(pairing, field.value);
  if (!chosen) { showForm(); return; }
  document.querySelector("#connected-origin")!.textContent = new URL(chosen.origin).host;
  connected.hidden = false;
})().catch(showForm);

// The pairing is read again at the press: another tab may have changed or removed it since this page loaded.
document.querySelector("#open")!.addEventListener("click", () => {
  void openTarget(pairing).then((target) => {
    if (target) { location.assign(target); return; }
    showForm();
    void showCurrent().catch(() => undefined);
    field.focus();
  });
});

document.querySelector("#change")!.addEventListener("click", () => {
  showForm();
  field.focus();
  field.select();
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const origin = parseServerAddress(field.value);
  if (!origin) { say("Enter your server's HTTPS address, for example ssh.example.org.", "warn"); field.focus(); return; }
  const wanted = deploymentFor(origin);
  // The prompt must be requested inside the press: no await before this call.
  const asked = extension.permissions.request(wanted.grant);
  say(`Waiting for your browser to allow ${origin}…`);
  void asked.then(async (allowed) => {
    if (!allowed) { say(`Not allowed. infraternal cannot see ${origin} until you allow it. Nothing changed.`, "warn"); return; }
    const before = await readDeployment();
    if (before && before.origin !== origin) {
      // Keep a grant the new choice still needs (Firefox grants one host across ports).
      if (before.grant.origins[0] === wanted.grant.origins[0]) await extension.storage.local.remove("deployment");
      else await forgetDeployment(before);
    }
    // The same server again is not a change: saving it would tell the worker the choice changed and drop the link.
    if (before?.origin !== origin) await saveDeployment(origin);
    // Register the page script before this tab navigates, so the first infraternal page already has the bridge. The
    // worker does the same on its own; if this attempt fails, the open page still finds the extension when it does.
    await ensureBridge().catch(() => undefined);
    say(`Allowed. Opening ${origin}…`, "ok");
    await showCurrent();
    location.assign(new URL("/?browser-extension", origin).href);
  }).catch(() => say("Your browser did not answer. Try again.", "warn"));
});
