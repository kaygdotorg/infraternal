// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The screens a person meets while this server moves to a new address (D478 as amended M1-M5, #784). Loaded on demand:
 * most page loads never see a move.
 *
 * - {@link mountHandoff}: on the OLD address during the move. The browser hands its sign-in to the new address with no
 *   tap and the card names the new address (M4). With nothing to hand over, it says where to sign in instead.
 * - {@link mountMoved}: on the OLD address after the move ended. It names the new address and links to it; nothing else.
 * - {@link receiveHandoff}: on the NEW address, the code from the fragment. The fragment is cleared before any request.
 * - {@link mountMovePasskey}: on the NEW address, the required new passkey (M2). No "Later", no banner: the app opens only
 *   after the passkey exists.
 *
 * The cards reuse the sign-in card, its buttons, the shared key/value list and the status line; only the words are new.
 * What wakes up: nothing polls. The handoff runs one request and one navigation.
 */
import { createKeyValueList } from "../../../packages/ui/src/kv-list";
import { statusLine } from "../../../packages/ui/src/status-line";
import { addMovePasskey, AuthError } from "./auth";
import { BRAND_MARK } from "./auth-marks";
import { swapCard } from "./auth-motion";
import { HANDOFF_FRAGMENT, handoffUrl, redeemHandoff, startHandoff } from "./move-client";
import { safeAuthMessage } from "./onboarding";

/** The host part of an origin, for sentences: `https://a.example.org` gives `a.example.org`. */
export function hostOf(origin: string): string {
  try { return new URL(origin).host; } catch { return origin; }
}

/** Draws one move card and returns its parts. `title`, `eyebrow` and `lede` are set as text, never as markup. */
function card(host: HTMLElement, eyebrow: string, title: string, lede: string): { body: HTMLElement; footer: HTMLElement } {
  swapCard(host, 0, () => {
    host.innerHTML = `<section class="auth-screen" aria-labelledby="move-title"><section class="auth-card auth-signin ui-overlay-surface">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <p class="auth-eyebrow"></p><h1 id="move-title"></h1><p class="auth-lede"></p>
      <div class="auth-move-body"></div>
      <div class="auth-note"><div><p class="auth-message" id="auth-error" role="alert"></p></div></div>
      <div class="auth-footer"></div>
    </section></section>`;
  });
  host.querySelector(".auth-eyebrow")!.textContent = eyebrow;
  host.querySelector("h1")!.textContent = title;
  host.querySelector(".auth-lede")!.textContent = lede;
  return { body: host.querySelector<HTMLElement>(".auth-move-body")!, footer: host.querySelector<HTMLElement>(".auth-footer")! };
}

/** The address pair, as two facts in the shared list. */
function addressPair(host: HTMLElement, from: string, to: string): void {
  const list = createKeyValueList("Addresses");
  list.set([{ key: "From", value: hostOf(from) }, { key: "To", value: hostOf(to), mark: "ok" }], true);
  host.append(list.root);
}

/** A link styled as the primary button, so it opens like any link (new tab, long press) and needs no script. */
function openLink(footer: HTMLElement, origin: string): void {
  const link = document.createElement("a");
  link.className = "auth-primary";
  link.href = `${origin}/`;
  link.rel = "noopener";
  const label = document.createElement("span");
  label.textContent = `Open ${hostOf(origin)}`;
  link.append(label);
  footer.append(link);
}

/**
 * On the old address during the move: hands this browser's sign-in to `to` with no tap (D478, M4). The card names the
 * new address while the one request runs, then the page leaves. A browser with no live sign-in here gets the same card
 * with a link instead: it signs in on the new address with its old passkey.
 */
export async function mountHandoff(host: HTMLElement, from: string, to: string): Promise<void> {
  const { body, footer } = card(host, "this server moved", "Moving to a new address", `This server now lives at ${hostOf(to)}. Your sign-in moves there by itself.`);
  addressPair(body, from, to);
  const status = document.createElement("div");
  status.setAttribute("role", "status");
  status.className = "auth-move-status";
  body.append(status);
  const line = statusLine(status);
  line.set("idle", "Moving your sign-in…");
  try {
    const handoff = await startHandoff();
    const target = handoffUrl(handoff.to, handoff.code);
    line.set("ok", `Moved. Opening ${hostOf(handoff.to)}`);
    // `replace`: the old address leaves no history entry that would hand off a spent code again.
    location.replace(target);
  } catch (error: unknown) {
    const signedOut = error instanceof AuthError && (error.status === 401 || error.status === 403);
    line.set(signedOut ? "idle" : "error", signedOut
      ? `Sign in on ${hostOf(to)}. Your passkey for ${hostOf(from)} still works there until the move ends.`
      : safeAuthMessage(error));
    openLink(footer, to);
  }
}

/** On the old address after the move ended: only the new address and a link to it. */
export function mountMoved(host: HTMLElement, to: string): void {
  const { body, footer } = card(host, "this server moved", `This server moved to ${hostOf(to)}`, "Open the new address and sign in there. Update your bookmarks.");
  const list = createKeyValueList("New address");
  list.set([{ key: "Address", value: hostOf(to), mark: "ok" }], true);
  body.append(list.root);
  openLink(footer, to);
}

/**
 * Reads a handoff code from the fragment and removes the fragment from the address bar and history at once, before any
 * request, so the code never sits in history, a bookmark or a screenshot. Returns undefined when there is none.
 */
export function takeHandoffCode(): string | undefined {
  const match = HANDOFF_FRAGMENT.exec(location.hash);
  if (!match) return undefined;
  history.replaceState(history.state, "", location.pathname + location.search);
  return match[1];
}

/**
 * On the new address: spends the handoff code. Success means this browser now has a sign-in here; the caller then shows
 * whatever the session needs (the M2 passkey card first). A spent or expired code is not an error for the person: they
 * sign in with a passkey, as on any other day.
 */
export async function receiveHandoff(code: string): Promise<boolean> {
  try {
    await redeemHandoff(code);
    return true;
  } catch {
    return false;
  }
}

/**
 * The required passkey for the new address (D478 M2). The card has one button and no way around it. The button costs two
 * taps: the old passkey unlocks the account key (the browser keeps no key between sign-ins), then the new passkey is made
 * and the key is wrapped for it. `done` runs once the passkey exists.
 */
export function mountMovePasskey(host: HTMLElement, userId: string, from: string, to: string, done: () => void): void {
  const { body, footer } = card(host, hostOf(to), "Make a passkey for this address",
    `This server moved from ${hostOf(from)}. Make a passkey for ${hostOf(to)} to continue. Use your old passkey first, then make the new one.`);
  const list = createKeyValueList("What happens");
  list.set([
    { wide: true, key: "", value: `Tap 1: your passkey for ${hostOf(from)}.` },
    { wide: true, key: "", value: `Tap 2: your new passkey for ${hostOf(to)}.` },
  ], true);
  body.append(list.root);
  const button = document.createElement("button");
  button.className = "auth-primary";
  button.type = "button";
  const label = document.createElement("span");
  label.textContent = "Make passkey";
  button.append(label);
  footer.append(button);
  const error = host.querySelector<HTMLElement>("#auth-error")!;
  button.addEventListener("click", () => {
    if (button.disabled) return;
    button.disabled = true;
    error.textContent = "";
    void addMovePasskey(userId).then(done, (failure: unknown) => {
      button.disabled = false;
      error.textContent = safeAuthMessage(failure);
    });
  });
}
