// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the invited person sees (#643 mockup, `?mock=1&proto=clusters&people=1&join=…`): the same card as first-run
 * setup, without the token step. Open the link, check who invited you, make a passkey, save the recovery words, done.
 * The other values of `join` show the three ways a link can refuse.
 *
 * It borrows the sign-in page's classes, backdrop and recovery-word list so it cannot drift from the real screens.
 * Nothing is registered: the passkey step only waits, and the recovery words are an invented, fixed list.
 */
import { loading } from "../../../../../../packages/ui/src/countup";
import { tick } from "../../../../../../packages/ui/src/tick";
import { createKeyValueList, type KeyValueList } from "../../../../../../packages/ui/src/kv-list";
import { swapCard } from "../../../auth-motion";
import { BRAND_MARK, KEY_MARK } from "../../../auth-marks";
import { useAuthScheme } from "../../../auth-scheme";
import { onDemand } from "../../../on-demand";
import { recoveryWords } from "../../../recovery-words";

/** How a link can open: working, used up or run out, no room left, or opened by a browser that is signed in. */
export type JoinState = "invite" | "gone" | "full" | "signed-in";

/** True for the values `?join=` accepts. */
export const isJoinState = (value: string | null): value is JoinState =>
  value === "invite" || value === "gone" || value === "full" || value === "signed-in";

/** The invented invite every state is about. */
const INVITE = { server: "ssh.example.net", by: "kayg", username: "priya", role: "a member" };

/** Twenty-four ordinary words in alphabetical order, plainly not anyone's key. */
const WORDS = "amber anchor apple arch atlas autumn badge banner basil beacon birch bridge brook cabin candle canyon cedar cherry cliff clover comet coral cotton crane".split(" ");

/** How long the mockup pretends the passkey prompt is open. */
const PASSKEY_WAIT = 700;

/** The three steps after the link opens, with their title and the sentence under it. */
const STEPS = [
  { title: `${INVITE.by} invited you`, lede: `Join ${INVITE.server} as ${INVITE.role}.` },
  { title: "Create your passkey", lede: "Face ID, Touch ID or a security key. No password, ever. Your SSH keys are sealed with it, so only your devices can open them." },
  { title: "Save your recovery key", lede: "If you ever lose your passkeys, these 24 words get you back in. Store them somewhere safe and offline." },
] as const;

/** The one-card refusals: what happened, what to do, and the way on. */
const REFUSALS: Record<Exclude<JoinState, "invite">, { title: string; lede: string; action: string }> = {
  gone: { title: "This invite no longer works", lede: "It was used, cancelled or ran out. Ask the person who sent it for a new link.", action: "Go to sign in" },
  full: { title: "This server is full", lede: `All 6 places are taken. Ask ${INVITE.by} to free one, then open the link again.`, action: "Try again" },
  "signed-in": { title: "You're already signed in", lede: `This invite is for ${INVITE.username}, and this browser is signed in as ${INVITE.by}. Sign out first, or open the link in another browser.`, action: "Sign out" },
};

/** The two rules the screen adds to the sign-in styles: room between the username row and the name field. */
const JOIN_STYLES = ".pp-join .ui-kv { margin: 0 0 1rem; } .pp-join .auth-hint { color: var(--fg-2); font-size: var(--ui-size-label); line-height: 1.5; }";

/** Where every way out of this screen leads in the mockup: the owner's People window. */
function backToPeople(): void {
  const url = new URL(location.href);
  url.searchParams.delete("join");
  url.searchParams.set("at", "people.everyone");
  location.assign(url);
}

/**
 * Covers the app with the invited person's screen in `state` and returns the function that removes it. The app behind
 * is hidden, as a signed-out browser would have none.
 */
export function mountJoin(app: HTMLElement, state: JoinState): () => void {
  const host = document.createElement("main");
  host.className = "pp-join";
  const style = document.createElement("style");
  style.textContent = JOIN_STYLES;
  // Unseen and unreachable, but still laid out: the app's parts measure themselves and fail on `display: none`.
  app.inert = true;
  app.style.opacity = "0";
  app.after(host, style);
  let light = useAuthScheme();
  let canvas = document.querySelector<HTMLCanvasElement>("#faulty-field");
  if (!canvas) {
    canvas = document.createElement("canvas");
    canvas.id = "faulty-field";
    canvas.setAttribute("aria-hidden", "true");
    app.before(canvas);
  }
  const field = canvas;
  let destroyBackdrop: (() => void) | undefined, gone = false, timer: number | undefined;
  void onDemand(() => import("../../../faulty-backdrop.on-demand")).then(({ mountFaultyTerminal }) => {
    if (gone) return;
    field.style.opacity = "1";
    const backdrop = mountFaultyTerminal(field, light);
    useAuthScheme((next) => { light = next; backdrop?.setLight(next); });
    destroyBackdrop = () => backdrop?.destroy();
  }).catch(() => undefined);

  let step = 0, saved = false, displayName = "", facts: KeyValueList | undefined;
  const dispose = (): void => {
    gone = true;
    window.clearTimeout(timer);
    facts?.dispose();
    destroyBackdrop?.();
    host.remove();
    style.remove();
    app.inert = false;
    app.style.opacity = "";
  };

  /** A card with one message and one way on. */
  const message = (title: string, lede: string, action: string, run: () => void): void => {
    swapCard(host, 0, () => {
      host.innerHTML = `<section class="auth-screen" aria-label="Invite"><section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="join-title">
        <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
        <h1 id="join-title"></h1><p class="auth-lede" role="status"></p>
        <button class="auth-primary auth-login" type="button"><span></span></button></section></section>`;
      host.querySelector("h1")!.textContent = title;
      host.querySelector(".auth-lede")!.textContent = lede;
      const next = host.querySelector<HTMLButtonElement>("button")!;
      next.querySelector("span")!.textContent = action;
      next.addEventListener("click", run);
    });
  };

  if (state !== "invite") {
    const refusal = REFUSALS[state];
    message(refusal.title, refusal.lede, refusal.action, backToPeople);
    return dispose;
  }

  host.innerHTML = `<section class="auth-screen" aria-label="Join infraternal">
    <section class="auth-card ui-overlay-surface" aria-labelledby="join-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <ol class="auth-steps" aria-label="Progress"></ol>
      <div class="auth-viewport"></div>
      <div class="auth-footer"></div>
    </section>
  </section>`;
  const card = host.querySelector<HTMLElement>(".auth-card")!;
  const steps = host.querySelector<HTMLOListElement>(".auth-steps")!;
  const viewport = host.querySelector<HTMLElement>(".auth-viewport")!;
  const footer = host.querySelector<HTMLElement>(".auth-footer")!;
  // The viewport follows the pane's height, so the card glides between steps as setup's does.
  const fit = new ResizeObserver(() => { const pane = viewport.firstElementChild as HTMLElement | null; if (pane) viewport.style.height = `${pane.offsetHeight}px`; });

  const draw = (direction: "forward" | "back" | "none"): void => {
    steps.innerHTML = STEPS.map((_, i) => `<li class="${i < step ? "is-done" : i === step ? "is-current" : ""}">
      <button class="auth-dot" type="button" disabled aria-label="Step ${i + 1}${i < step ? ", done" : ""}" ${i === step ? 'aria-current="step"' : ""}>${i < step ? '<span class="tick-host"></span>' : `<span>${i + 1}</span>`}</button>
      ${i < STEPS.length - 1 ? '<span class="auth-step-bar"></span>' : ""}</li>`).join("");
    steps.querySelectorAll<HTMLElement>(".tick-host").forEach((element) => tick(element, true));
    const pane = document.createElement("div");
    pane.className = "auth-pane";
    pane.dataset.direction = direction;
    pane.innerHTML = `<p class="auth-eyebrow">step ${step + 1} of ${STEPS.length}</p><h1 id="join-title"></h1><p class="auth-lede"></p><div class="auth-pane-body"></div>`;
    pane.querySelector("h1")!.textContent = STEPS[step]!.title;
    pane.querySelector(".auth-lede")!.textContent = STEPS[step]!.lede;
    viewport.replaceChildren(pane);
    fit.disconnect();
    fit.observe(pane);
    const body = pane.querySelector<HTMLElement>(".auth-pane-body")!;
    footer.innerHTML = `<button class="auth-back" type="button" ${step === 1 ? "" : "hidden"}>← back</button>
      <button class="auth-primary" type="button">${step === 1 ? KEY_MARK : ""}<span></span><span class="busy-count" hidden aria-live="off"></span></button>`;
    const next = footer.querySelector<HTMLButtonElement>(".auth-primary")!;
    next.querySelector("span")!.textContent = step === 0 ? "Continue" : step === 1 ? "Create passkey" : "Open infraternal";
    footer.querySelector(".auth-back")!.addEventListener("click", () => { step = 0; draw("back"); });
    facts?.dispose();
    facts = undefined;
    if (step === 0) {
      facts = createKeyValueList("Your account");
      facts.set([{ key: "Username", value: INVITE.username }]);
      body.append(facts.root);
      body.insertAdjacentHTML("beforeend", `
        <label class="auth-label" for="join-name">display name</label>
        <input id="join-name" class="auth-input" type="text" autocomplete="name" maxlength="64" placeholder="Priya Nair">
        <p class="auth-hint">You sign in as ${INVITE.username}. ${INVITE.by} chose it; the display name is yours.</p>`);
      const input = body.querySelector<HTMLInputElement>("input")!;
      input.value = displayName;
      input.addEventListener("input", () => { displayName = input.value; });
      input.addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); next.click(); } });
      next.addEventListener("click", () => { step = 1; draw("forward"); });
    } else if (step === 1) {
      next.addEventListener("click", () => {
        next.disabled = true;
        next.querySelector("span")!.textContent = "Creating passkey";
        const waiting = loading(next.querySelector<HTMLElement>(".busy-count")!, 400);
        timer = window.setTimeout(() => { waiting.done(); step = 2; draw("forward"); }, PASSKEY_WAIT);
      });
    } else {
      next.disabled = !saved;
      recoveryWords(body, WORDS, saved, (value) => { saved = value; next.disabled = !value; }, (instant) => card.toggleAttribute("data-no-motion", instant));
      next.addEventListener("click", () => {
        fit.disconnect();
        message(`You're in, ${displayName.trim() || INVITE.username}`, "Your own canvas opens here. The mockup stops at this card.", "Back to People", backToPeople);
      });
    }
  };
  draw("none");
  return () => { fit.disconnect(); dispose(); };
}
