// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Community invite card (#643): it floats over the People window it belongs to and dims it
 * (TASTE: a flow is its own card over its window). Two steps, built from the add-host card's parts:
 *
 * 1. Who: the username the inviter picks and one of two roles, with what that role can do.
 * 2. Send: the link, shown once, with a code to scan and the phone's share sheet.
 *
 * Creating a link requires a passkey tap. Escape, Cancel, Done and the backdrop close the card.
 */
import { createCapsuleTabs, type CapsuleTabs } from "../../../../../packages/ui/src/capsule-tabs";
import { createKeyValueList, type KeyValueList } from "../../../../../packages/ui/src/kv-list";
import { PaneStepper } from "../../../../../packages/ui/src/pane-stepper";
import { KEY_MARK } from "../../auth-marks";
import type { CoreScreen } from "../../core-screen";
import type { PeopleLink } from "../../auth";
import { safeAuthMessage, validUsername } from "../../onboarding";
import { el } from "../dom";
import type { GivenRole, PeopleModel } from "./model";
import { inviteQr } from "./qr";
import { MESH_EFFECT, ROLE_EFFECT, ROLE_NAME } from "./words";

/** The rule for a username, shown before the first wrong key (the same rule as first-run setup). */
const USERNAME_RULE = "2 to 32 lowercase letters, digits, _ or -. It's the name they sign in with, and they can't change it.";

/** An open card. */
export interface InviteCard {
  close(): void;
}

/** What the card needs: the window body it covers, the model, and where to say what happened. */
export interface InviteCardOptions {
  /** The People window's body: the card is centred in it and dims it. */
  boundary: HTMLElement;
  core: CoreScreen;
  model: PeopleModel;
  /** Opens on the second step with a fresh link for an invite that already exists ("New link"). */
  renewed?: { username: string; link: PeopleLink };
  /** Called once the card has gone, so the window can put the focus back. */
  onClose(): void;
}

/** Makes one footer button in the add-host card's style. */
function button(label: string, primary: boolean, icon = ""): HTMLButtonElement {
  const b = el("button", `ui-button ${primary ? "ah-primary" : "ah-secondary"}`);
  b.type = "button";
  b.dataset.button = primary ? "primary" : "secondary";
  b.innerHTML = `${icon}<span></span>`;
  b.querySelector("span")!.textContent = label;
  return b;
}

/** Opens the card over `options.boundary` and returns its handle. */
export function openInviteCard(options: InviteCardOptions): InviteCard {
  const { boundary, core, model } = options;
  const returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const root = el("div", "ah ah-overlay pp-flow");
  root.dataset.ownsEscape = "";
  root.innerHTML = `
    <div class="ah-stage">
      <div class="ah-scrim"></div>
      <section class="ah-float ui-overlay-surface" role="dialog" aria-modal="true" aria-label="Invite someone" tabindex="-1">
        <div class="ah-scroll" data-canvas-scroll><div class="pp-steps"></div></div>
        <footer class="ah-foot"></footer>
      </section>
    </div>`;
  boundary.append(root);
  // The window's own words are blurred while the card is over them, so none can be read through its glass (TASTE).
  boundary.dataset.ppFlow = "";
  const dialog = root.querySelector<HTMLElement>("[role=dialog]")!;
  const footer = root.querySelector<HTMLElement>(".ah-foot")!;
  const scroller = root.querySelector<HTMLElement>(".ah-scroll")!;
  const stepper = new PaneStepper(root.querySelector<HTMLElement>(".pp-steps")!);
  const events = new AbortController();
  const overflow = new ResizeObserver(() => dialog.classList.toggle("is-overflowing", scroller.scrollHeight > scroller.clientHeight + 1));
  overflow.observe(scroller);
  overflow.observe(root.querySelector<HTMLElement>(".pp-steps")!);

  let tabs: CapsuleTabs | undefined, links: KeyValueList | undefined, busy = false, gone = false;
  const close = (): void => {
    if (gone) return;
    gone = true;
    events.abort();
    overflow.disconnect();
    tabs?.dispose();
    links?.dispose();
    root.remove();
    delete boundary.dataset.ppFlow;
    if (returnFocus?.isConnected) returnFocus.focus({ preventScroll: true });
    options.onClose();
  };

  /** Step 1: who to invite and as what. */
  const who = (): void => {
    const pane = el("form", "pp-pane");
    pane.id = "pp-invite";
    pane.noValidate = true;
    pane.innerHTML = `
      <h2 class="ah-title">Invite someone</h2>
      <label class="pp-label" for="pp-username">Username</label>
      <input id="pp-username" class="ah-input" type="text" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="32" placeholder="priya" aria-describedby="pp-rule">
      <p class="pp-hint" id="pp-rule"></p>
      <span class="pp-label">Role</span>
      <div class="pp-roles"></div>
      <p class="pp-effect" aria-live="polite"></p>
      <p class="pp-hint pp-mesh"></p>
      <p class="ah-error" role="alert" hidden></p>`;
    pane.querySelector("#pp-rule")!.textContent = USERNAME_RULE;
    pane.querySelector(".pp-mesh")!.textContent = MESH_EFFECT;
    const input = pane.querySelector<HTMLInputElement>("input")!;
    const effect = pane.querySelector<HTMLElement>(".pp-effect")!;
    const error = pane.querySelector<HTMLElement>(".ah-error")!;
    tabs = createCapsuleTabs(
      (["member", "admin"] as const).map((id) => ({ id, label: ROLE_NAME[id] })), "member",
      (id) => { effect.textContent = ROLE_EFFECT[id as GivenRole]; }, "Role");
    effect.textContent = ROLE_EFFECT.member;
    pane.querySelector(".pp-roles")!.append(tabs.root);
    const cancel = button("Cancel", false);
    const create = button("Create link", true, KEY_MARK);
    create.type = "submit";
    create.setAttribute("form", pane.id);
    create.disabled = true;
    footer.replaceChildren(cancel, create);
    cancel.addEventListener("click", close);
    input.addEventListener("input", () => {
      input.value = input.value.toLowerCase().replace(/\s+/g, "");
      create.disabled = !validUsername(input.value);
      error.hidden = true;
      input.removeAttribute("aria-invalid");
    });
    pane.addEventListener("submit", async (event) => {
      event.preventDefault();
      const username = input.value;
      if (!validUsername(username) || busy) return;
      const role = tabs!.selected as GivenRole;
      busy = true;
      create.disabled = cancel.disabled = true;
      input.readOnly = true;
      create.querySelector("span")!.textContent = "Waiting for your passkey";
      try {
        const link = await model.invite(username, role);
        if (root.isConnected) send(username, link, 1);
      } catch (reason: unknown) {
        error.textContent = safeAuthMessage(reason);
        error.hidden = false;
        input.setAttribute("aria-invalid", "true");
        input.focus({ preventScroll: true });
        scroller.scrollTop = scroller.scrollHeight;
      } finally {
        busy = false;
        cancel.disabled = create.disabled = false;
        input.readOnly = false;
        create.querySelector("span")!.textContent = "Create link";
      }
    });
    stepper.show(pane, 0);
    // A phone opens on the whole form: the keyboard waits for a tap (TASTE: the keyboard opens only for a real field).
    if (!matchMedia("(pointer: coarse)").matches) input.focus({ preventScroll: true });
    else dialog.focus({ preventScroll: true });
  };

  /** Step 2: the link, once. */
  const send = (username: string, invite: PeopleLink, direction: 0 | 1): void => {
    const { link, qr } = invite;
    const pane = el("div", "pp-pane");
    pane.innerHTML = `
      <h2 class="ah-title"></h2>
      <p class="ah-lede">The link works once, for 24 hours. It's shown only now.</p>
      <div class="pp-qr"></div>
      <div class="pp-link"></div>
      <p class="pp-hint pp-copy-fine">Click the link to copy it.</p>
      <p class="pp-hint pp-copy-touch">Double-tap the link to copy it.</p>`;
    pane.querySelector("h2")!.textContent = `Send this to ${username}`;
    pane.querySelector(".pp-qr")!.append(inviteQr(qr));
    links?.dispose();
    links = createKeyValueList("Invite link");
    links.set([{ key: "Link", value: link, copy: link, wide: true }]);
    pane.querySelector(".pp-link")!.append(links.root);
    const share = button("Share link", false);
    share.classList.add("pp-share");
    share.addEventListener("click", async () => {
      try { await navigator.share({ url: link }); }
      catch (error: unknown) {
        if (!(error instanceof DOMException && error.name === "AbortError")) {
          core.toast.show({ message: "Could not share the invite link. Copy it instead.", tone: "error" });
        }
      }
    });
    const done = button("Done", true);
    done.addEventListener("click", close);
    footer.replaceChildren(...(navigator.canShare?.({ url: link }) ? [share] : []), done);
    stepper.show(pane, direction);
    scroller.scrollTop = 0;
    done.focus({ preventScroll: true });
  };

  root.querySelector(".ah-scrim")!.addEventListener("click", () => { if (!busy) close(); }, { signal: events.signal });
  root.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || event.defaultPrevented) return;
    event.preventDefault();
    event.stopPropagation();
    if (!busy) close();
  }, { signal: events.signal });

  if (options.renewed) send(options.renewed.username, options.renewed.link, 0); else who();
  return { close };
}
