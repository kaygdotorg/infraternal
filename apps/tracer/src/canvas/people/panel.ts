// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The inside of the Settings, People window (#643; admins only, D187): how many places are taken, the invite
 * button (or why there is none), the people, and the invites still open.
 *
 * A person's row opens in place: their role as a two-way choice, and what it allows. The owner's row stays
 * closed, since nothing about it can change here. Rows are patched in place when the roster changes, so a choice keeps
 * gliding while its row's words update.
 */
import { createCapsuleTabs, type CapsuleTabs } from "../../../../../packages/ui/src/capsule-tabs";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { createKeyValueList } from "../../../../../packages/ui/src/kv-list";
import { mountRowAsk, type RowAsk } from "../../../../../packages/ui/src/row-confirm";
import { heading } from "../../../../../packages/ui/src/settings-panels";
import { hueOffset, initial } from "../../../../../packages/ui/src/sidebar-foot";
import type { CoreScreen } from "../../core-screen";
import type { PeopleLink } from "../../auth";
import { safeAuthMessage } from "../../onboarding";
import { el } from "../dom";
import { PLACES, type GivenRole, type Invite, type PeopleModel, type Person } from "./model";
import { openInviteCard, type InviteCard } from "./invite-card";
import { FULL_LINE, ROLE_EFFECT, ROLE_NAME, inviteLine, placesLine } from "./words";

/** The invite button's plus sign, on the product's 24 px icon grid like the three below. */
const PLUS = '<path d="M12 5v14M5 12h14"/>';
/** Says a person's row opens. */
const CHEVRON = '<path d="m8 10 4 4 4-4"/>';
/** Marks an open invite: a link nobody has used yet. */
const LINK = '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>';
/** "New link": a clockwise arrow. */
const RENEW = '<path d="M19.5 12a7.5 7.5 0 1 1-2.4-5.5"/><path d="M19.5 4.5v4h-4"/>';

/** One drawn row, patched in place while its person or invite stays in the list. */
interface Row<T> {
  readonly root: HTMLLIElement;
  update(value: T): void;
  dispose(): void;
}

/** The mounted window: `invite` opens the card (the palette uses it), `dispose` takes everything down. */
export interface PeoplePanel {
  invite(): void;
  dispose(): void;
}

/** Wraps inner SVG markup in the product's 24 px icon frame. */
const svg = (inner: string): string => `<svg viewBox="0 0 24 24" aria-hidden="true">${inner}</svg>`;

/** Draws the People window into `pane` from the roster. */
export function renderPeople(pane: HTMLElement, core: CoreScreen, model: PeopleModel): PeoplePanel {
  const root = el("div", "ui-sp pp-root");
  const places = createKeyValueList("Places");
  const action = el("div", "pp-action");
  const inviteButton = el("button", "ui-button pp-invite-button");
  inviteButton.type = "button";
  inviteButton.dataset.button = "primary";
  inviteButton.innerHTML = `${svg(PLUS)}<span>Invite someone</span>`;
  const full = el("p", "pp-full", FULL_LINE);
  const people = el("ul", "ui-sp-devices pp-list");
  people.setAttribute("aria-label", "People");
  const openSection = el("section", "pp-open");
  const invites = el("ul", "ui-sp-devices pp-list");
  invites.setAttribute("aria-label", "Open invites");
  openSection.append(heading("Open invites"), invites);
  root.append(places.root, action, people, openSection);
  pane.append(root);

  let card: InviteCard | undefined;
  /** The window body the card covers; the pane itself scrolls, so the card hangs on its frame. */
  const boundary = (): HTMLElement => pane.closest<HTMLElement>(".ui-window-body") ?? pane;
  const show = (renewed?: { username: string; link: PeopleLink }): void => {
    card?.close();
    const opened = openInviteCard({ boundary: boundary(), core, model, ...(renewed ? { renewed } : {}), onClose: () => { if (card === opened) card = undefined; } });
    card = opened;
  };
  inviteButton.addEventListener("click", () => show());

  /** The username whose row is open. One at a time keeps the list short on a phone. */
  let opened: string | undefined;

  const personRow = (first: Person): Row<Person> => {
    let person = first;
    const li = el("li", "pp-person");
    li.innerHTML = `
      <button type="button" class="pp-line">
        <span class="ui-sp-kind" aria-hidden="true"><span class="ui-sidebar-avatar pp-avatar"></span></span>
        <span class="ui-sp-names"><span class="ui-sp-name"></span><span class="ui-sp-sub"></span></span>
        <span class="pp-role"></span><span class="pp-chevron" aria-hidden="true">${svg(CHEVRON)}</span>
      </button>
      <div class="pp-reveal"><div class="pp-reveal-in"><div class="pp-detail">
        <div class="pp-roles"></div>
        <p class="pp-effect" aria-live="polite"></p>
        <div class="pp-facts"></div>
        <div class="pp-danger-line" hidden>
          <button type="button" class="pp-danger"><span class="pp-danger-name"></span><span class="pp-danger-hint">Signs them out, closes their terminals and takes their machines off the mesh.</span></button>
        </div>
      </div></div></div>`;
    const line = li.querySelector<HTMLButtonElement>(".pp-line")!;
    const reveal = li.querySelector<HTMLElement>(".pp-reveal")!;
    const facts = createKeyValueList(`About ${first.username}`);
    li.querySelector(".pp-facts")!.append(facts.root);
    let tabs: CapsuleTabs | undefined;
    let removal: RowAsk | undefined;
    const dangerLine = li.querySelector<HTMLElement>(".pp-danger-line")!;
    const danger = li.querySelector<HTMLButtonElement>(".pp-danger")!;
    const dangerName = li.querySelector<HTMLElement>(".pp-danger-name")!;
    if (model.remove && first.role !== "owner" && !first.you) {
      const remove = model.remove;
      dangerLine.hidden = false;
      danger.addEventListener("click", (event) => {
        const target = person;
        removal?.close();
        removal = mountRowAsk(dangerLine, danger, {
          label: `Remove ${target.name}?`, question: `Remove ${target.name}?`, shortQuestion: "Remove them?",
          alignTo: dangerName, effect: "They lose access to this server and their machines leave the mesh.",
          confirmLabel: "Remove", cancelLabel: "Keep", keyboard: event.detail === 0,
          onCancel: () => { removal = undefined; },
          onConfirm: () => {
            removal = undefined;
            void remove(target).then(
              () => core.toast.show({ message: `${target.name} was removed.`, tone: "ok" }),
              (error: unknown) => core.toast.show({ message: safeAuthMessage(error), tone: "error" }),
            );
          },
        });
      });
    }
    if (first.role !== "owner") {
      tabs = createCapsuleTabs(
        (["member", "admin"] as const).map((id) => ({ id, label: ROLE_NAME[id] })), first.role,
        (id) => {
          const target = person;
          void model.setRole(target, id as GivenRole).then(() => {
            core.toast.show({ message: `${target.name} is now ${id === "admin" ? "an admin" : "a member"}.`, tone: "ok" });
          }, (error: unknown) => {
            if (person.role !== "owner") tabs?.select(person.role, true);
            core.toast.show({ message: safeAuthMessage(error), tone: "error" });
          });
        }, `Role of ${first.username}`);
      li.querySelector(".pp-roles")!.append(tabs.root);
    } else {
      // The chevron keeps its column, hidden, so every role ends on the same edge.
      line.dataset.fixed = "";
      line.setAttribute("aria-disabled", "true");
      reveal.remove();
    }
    line.addEventListener("click", (event) => {
      if (person.role === "owner") return;
      opened = opened === person.username ? undefined : person.username;
      li.toggleAttribute("data-instant", event.detail === 0);
      paint();
    });
    return {
      root: li,
      update(value) {
        person = value;
        const avatar = li.querySelector<HTMLElement>(".pp-avatar")!;
        avatar.textContent = initial(value.name);
        avatar.style.setProperty("--ui-avatar-hue", String(hueOffset(value.name)));
        li.querySelector(".ui-sp-name")!.textContent = value.name;
        const handle = value.you ? "You" : value.name === value.username ? "" : value.username;
        li.querySelector(".ui-sp-sub")!.textContent = handle;
        li.querySelector(".pp-role")!.textContent = ROLE_NAME[value.role];
        if (value.role === "owner") return;
        const isOpen = opened === value.username;
        li.toggleAttribute("data-open", isOpen);
        line.setAttribute("aria-expanded", String(isOpen));
        reveal.inert = !isOpen;
        if (!isOpen) { removal?.close(); removal = undefined; }
        if (tabs && tabs.selected !== value.role) tabs.select(value.role, true);
        li.querySelector(".pp-effect")!.textContent = value.caPending
          ? "Can unlock the server after their next sign-in and passkey confirmation."
          : ROLE_EFFECT[value.role];
        facts.set([{ key: "Username", value: value.username }]);
        dangerName.textContent = `Remove ${value.name}`;
      },
      dispose() { removal?.close(); tabs?.dispose(); facts.dispose(); li.remove(); },
    };
  };

  const inviteRow = (first: Invite): Row<Invite> => {
    let invite = first;
    const li = el("li", "pp-pending");
    li.innerHTML = `
      <div class="pp-line">
        <span class="ui-sp-kind" aria-hidden="true">${svg(LINK)}</span>
        <span class="ui-sp-names"><span class="ui-sp-name"></span><span class="ui-sp-sub"></span></span>
        <span class="ui-sp-actions"></span>
      </div>`;
    const line = li.querySelector<HTMLElement>(".pp-line")!;
    const actions = li.querySelector<HTMLElement>(".ui-sp-actions")!;
    let ask: RowAsk | undefined;
    const iconButton = (label: string, icon: string, run: (event: MouseEvent) => void): void => {
      const b = el("button", "ui-window-action");
      b.type = "button";
      b.setAttribute("aria-label", label);
      b.dataset.tip = label;
      b.innerHTML = svg(icon);
      b.addEventListener("click", run);
      actions.append(b);
    };
    iconButton("New link", RENEW, () => {
      const target = invite;
      void model.renew(target).then((link) => show({ username: target.username, link }),
        (error: unknown) => core.toast.show({ message: safeAuthMessage(error), tone: "error" }));
    });
    iconButton("Cancel invite", ICONS.close, (event) => {
      ask?.close();
      ask = mountRowAsk(li, line, {
        label: `Cancel the invite for ${invite.username}?`, question: `Cancel ${invite.username}'s invite?`, shortQuestion: "Cancel it?",
        alignTo: li.querySelector(".ui-sp-name"), effect: "The link stops working and the place is free again.",
        confirmLabel: "Cancel invite", cancelLabel: "Keep", keyboard: event.detail === 0,
        onCancel: () => { ask = undefined; },
        onConfirm: () => {
          ask = undefined;
          const name = invite.username;
          void model.cancel(invite).then(
            () => core.toast.show({ message: `The invite for ${name} was cancelled.`, tone: "ok" }),
            (error: unknown) => core.toast.show({ message: safeAuthMessage(error), tone: "error" }),
          );
        },
      });
    });
    return {
      root: li,
      update(value) {
        invite = value;
        li.querySelector(".ui-sp-name")!.textContent = value.username;
        li.querySelector(".ui-sp-sub")!.textContent = inviteLine(value.role, value.expiresIn);
      },
      dispose() { ask?.close(); li.remove(); },
    };
  };

  const personRows = new Map<string, Row<Person>>(), inviteRows = new Map<string, Row<Invite>>();
  /** Brings one list in step with the roster without rebuilding the rows that stay. */
  function sync<T extends { id: string }>(list: HTMLElement, rows: Map<string, Row<T>>, values: readonly T[], make: (value: T) => Row<T>): void {
    for (const [key, row] of rows) if (!values.some((v) => v.id === key)) { row.dispose(); rows.delete(key); }
    values.forEach((value, index) => {
      let row = rows.get(value.id);
      if (!row) { row = make(value); rows.set(value.id, row); }
      if (list.children[index] !== row.root) list.insertBefore(row.root, list.children[index] ?? null);
      row.update(value);
    });
  }
  function paint(): void {
    const taken = model.taken(), isFull = taken >= PLACES;
    places.set([{ key: "Places taken", value: placesLine(taken), meter: (taken / PLACES) * 100, ...(isFull ? { mark: "warn" as const } : {}) }]);
    const wanted = isFull ? full : inviteButton;
    if (action.firstChild !== wanted) action.replaceChildren(wanted);
    sync(people, personRows, model.people(), personRow);
    sync(invites, inviteRows, model.invites(), inviteRow);
    openSection.hidden = model.invites().length === 0;
  }
  paint();
  const stop = model.onChange(paint);

  return {
    invite() { if (model.taken() < PLACES) show(); },
    dispose() {
      stop();
      card?.close();
      for (const row of [...personRows.values(), ...inviteRows.values()]) row.dispose();
      places.dispose();
      root.remove();
    },
  };
}
