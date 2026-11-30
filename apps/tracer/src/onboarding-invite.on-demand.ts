// SPDX-License-Identifier: AGPL-3.0-only
/** Join a Community server using the approved invite and the same recovery controls as first-run setup. */
import { AuthError, logout, previewInvite, registerInvitedPerson } from "./auth";
import { BRAND_MARK, KEY_MARK } from "./auth-marks";
import { safeAuthMessage } from "./onboarding";
import { recoveryWords } from "./recovery-words";
import { createKeyValueList } from "../../../packages/ui/src/kv-list";
import { tick } from "../../../packages/ui/src/tick";

/** Remove the link from the address once the person joins or leaves the invite. */
function forgetInvite(): void {
  history.replaceState(history.state, "", location.pathname + location.search);
}

/** Draw the sign-in card for people who open a Community invite link. */
export async function mountInvitedPerson(host: HTMLElement, token: string, joined: (user: string) => void): Promise<void> {
  host.innerHTML = `<section class="auth-screen pp-join" aria-label="Join infraternal">
    <section class="auth-card ui-overlay-surface" aria-labelledby="join-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <ol class="auth-steps" aria-label="Progress" hidden></ol>
      <div class="auth-pane"><h1 id="join-title">Checking your invite</h1><p class="auth-lede"></p><div class="auth-pane-body"></div></div>
      <div class="auth-footer">
        <button class="auth-back" type="button" hidden>← back</button>
        <button class="auth-primary" type="button" hidden><span></span></button>
      </div>
      <p class="auth-message" role="alert"></p>
    </section>
  </section>`;
  const title = host.querySelector<HTMLElement>("#join-title")!;
  const lede = host.querySelector<HTMLElement>(".auth-lede")!;
  const body = host.querySelector<HTMLElement>(".auth-pane-body")!;
  const alert = host.querySelector<HTMLElement>(".auth-message")!;
  const steps = host.querySelector<HTMLOListElement>(".auth-steps")!;
  const next = host.querySelector<HTMLButtonElement>(".auth-primary")!;
  const back = host.querySelector<HTMLButtonElement>(".auth-back")!;

  /** Show a named action and handle errors without losing the current page. */
  function action(label: string, run: () => Promise<void> | void, mark = ""): void {
    next.hidden = false;
    next.disabled = false;
    next.innerHTML = `${mark}<span></span>`;
    next.querySelector("span")!.textContent = label;
    next.onclick = async () => {
      next.disabled = true;
      alert.textContent = "";
      try { await run(); }
      catch (error: unknown) {
        alert.textContent = safeAuthMessage(error);
        next.disabled = false;
      }
    };
  }

  /** Replace the wizard with a message and one way forward. */
  function refusal(error: unknown): void {
    steps.hidden = true;
    back.hidden = true;
    body.replaceChildren();
    alert.textContent = "";
    if (error instanceof AuthError && error.code === "invite_signed_in") {
      title.textContent = "You're already signed in";
      lede.textContent = "Sign out first, or open the link in another browser.";
      action("Sign out", async () => { await logout(); location.reload(); });
      return;
    }
    if (error instanceof AuthError && error.code === "people_full") {
      title.textContent = "This server is full";
      lede.textContent = "Ask the person who invited you to free a place, then try this link again.";
      action("Try again", () => location.reload());
      return;
    }
    if (error instanceof AuthError && [400, 401, 404].includes(error.status ?? 0)) {
      title.textContent = "This invite no longer works";
      lede.textContent = "It was used, cancelled or ran out. Ask the person who sent it for a new link.";
      action("Go to sign in", () => { forgetInvite(); location.reload(); });
      return;
    }
    title.textContent = "Couldn't check your invite";
    lede.textContent = safeAuthMessage(error);
    action("Try again", () => location.reload());
  }

  const invite = await previewInvite(token).catch((error: unknown) => { refusal(error); return undefined; });
  if (!invite) return;
  let name = "";

  /** Set the active progress dot and replace the body of the auth card. */
  function step(index: number, heading: string, intro: string): void {
    steps.hidden = false;
    steps.innerHTML = [0, 1, 2].map((i) => `<li class="${i < index ? "is-done" : i === index ? "is-current" : ""}">
      <button class="auth-dot" type="button" disabled aria-label="Step ${i + 1}" ${i === index ? 'aria-current="step"' : ""}>${i < index ? '<span class="tick-host"></span>' : `<span>${i + 1}</span>`}</button>
      ${i < 2 ? '<span class="auth-step-bar"></span>' : ""}</li>`).join("");
    steps.querySelectorAll<HTMLElement>(".tick-host").forEach((host) => tick(host, true));
    title.textContent = heading;
    lede.textContent = intro;
    body.replaceChildren();
  }

  /** Show the fixed username and allow the invited person to choose a display name. */
  function details(): void {
    if (!invite) return;
    step(0, `${invite.inviter || "An admin"} invited you`, `Join ${location.host} as ${invite.admin ? "an admin" : "a member"}.`);
    back.hidden = true;
    const facts = createKeyValueList("Your account");
    facts.set([{ key: "Username", value: invite.username }]);
    body.append(facts.root);
    body.insertAdjacentHTML("beforeend", `<label class="auth-label" for="join-name">display name</label>
      <input id="join-name" class="auth-input" type="text" autocomplete="name" maxlength="64">`);
    const field = body.querySelector<HTMLInputElement>("input")!;
    field.value = name;
    field.addEventListener("input", () => { name = field.value; });
    field.addEventListener("keydown", (event) => { if (event.key === "Enter") next.click(); });
    action("Continue", () => { facts.dispose(); passkey(); });
  }

  /** Ask for a fresh authenticator and commit only after the recovery words are saved. */
  function passkey(): void {
    step(1, "Create your passkey", "Use Face ID, Touch ID or a security key. Your passkey protects your account key.");
    back.hidden = false;
    back.onclick = details;
    action("Create passkey", async () => {
      back.disabled = true;
      next.querySelector("span")!.textContent = "Creating passkey";
      try {
        const user = await registerInvitedPerson(token, name, (words, finish) => new Promise<void>((resolve, reject) => {
          back.hidden = true;
          step(2, "Save your recovery key", "If you lose your passkeys, these 24 words get you back in. Store them somewhere safe and offline.");
          action("Open infraternal", async () => {
            try { await finish(); resolve(); }
            catch (error: unknown) { reject(error); }
          });
          next.disabled = true;
          recoveryWords(body, words.split(/\s+/), false, (saved) => { next.disabled = !saved; },
            (instant) => host.querySelector(".auth-card")?.toggleAttribute("data-no-motion", instant));
        }));
        forgetInvite();
        joined(user);
      } catch (error: unknown) {
        if (error instanceof AuthError && (error.code === "invite_signed_in" || error.code === "people_full")) {
          refusal(error);
          return;
        }
        if (error instanceof AuthError && error.status === 401) {
          // A rejected credential can also mean the invite was used while this tab waited.
          try { await previewInvite(token); } catch (gone: unknown) { refusal(gone); return; }
        }
        passkey();
        alert.textContent = safeAuthMessage(error);
      } finally { back.disabled = false; }
    }, KEY_MARK);
  }

  details();
}
