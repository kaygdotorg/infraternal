// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Secrets section of the signed-in shell: vaults, the items in a vault, and one item's fields.
 *
 * Three pages, all on shared parts (the grouped list, the key/value list, the window's capsule actions):
 * - Vaults: one row per vault; a row opens that vault's items beside it.
 * - Items: the items of one vault; a row opens the item beside it. A row's menu copies its first two fields.
 * - Item: its fields, read first, in the shared field list (`packages/ui/src/item-fields.ts`, D455/D471): each field has a menu
 *   with Copy, Reveal, Show large, Show as QR, Edit and Delete; Reveal in the window shows every masked value; Edit turns the
 *   fields into inputs with Save and Cancel in the window's actions, on the page on a phone, and on Return and Escape.
 *
 * It reads a {@link VaultSource} only. The section shows only once its source has said a host stores vaults for this account
 * (`locked` or `ready`, {@link secretsVisibility}): while the real source still asks, and when it says `unavailable`, there is
 * no Secrets entry, and a Secrets window already open (a link, a restored layout) closes instead of saying "not available".
 * So a server without vaults, or one that cannot relay the owner calls yet (#830), shows nothing and no placeholder data
 * (see secrets-source.ts). Nothing here runs on a timer: the pages redraw
 * when the source tells them it changed (a one-time-code row has its own 30-second clock, only while it is drawn).
 *
 * Secrets on screen: no value of a hidden field is in a list row, and a new item opens with every field masked. A "Show
 * large" or "Show as QR" view closes with the item's window, and the QR one covers itself when the app loses focus.
 */
import { AuthError } from "../../auth";
import { createGroupedList, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { writeClipboard } from "../../../../../packages/ui/src/copy-feedback";
import { ICONS } from "../../../../../packages/ui/src/icons";
import { isSecretType, type ItemField } from "../../../../../packages/ui/src/item-field-types";
import { createItemFields } from "../../../../../packages/ui/src/item-fields";
import { createKeyValueList, type KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import type { RowAction } from "../../../../../packages/ui/src/row-menu";
import type { ToastController } from "../../../../../packages/ui/src/toast";
import type { CapsuleAction } from "../../../../../packages/ui/src/toolbar-capsule";
import { el } from "../../canvas/dom";
import { lineIcon } from "../../canvas/views/icons";
import type { NavigationTarget } from "../index";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { sectionHeading } from "./section-heading";
import { USE_EVENTS } from "./secrets-idle-lock";
import { DRAFT_ITEM, loginFromDraft, newLoginFields } from "./secrets-new";
import { SecretsMessage, itemByRef, vaultById, type Vault, type VaultItem, type VaultSource } from "./secrets-source";

/** True in the preview build only (build.ts `define`); a production build drops every branch it guards. */
declare const __CLUSTERS_PREVIEW__: boolean;

/**
 * Whether the Secrets section may show, read each time the shell builds its navigation. It shows from the first time the source
 * is `locked` or `ready` (a host answered that it stores vaults) and stays while the source loads, locks or errs after that,
 * so an unlock or a retry does not make the section blink. It never shows before that, so the first `loading` (the source still
 * asking whether any host stores vaults) cannot flash an entry that then turns out to lead nowhere. It hides whenever the source
 * says `unavailable`.
 */
export function secretsVisibility(source: VaultSource): () => boolean {
  let answered = false;
  return () => {
    const state = source.status();
    if (state === "locked" || state === "ready") answered = true;
    // A source that turned unavailable must answer again before the section comes back, so a later probe's `loading` cannot
    // flash it.
    if (state === "unavailable") answered = false;
    return answered;
  };
}

/**
 * Closes a Secrets window when its source says `unavailable`, now or later: the section is hidden then, and a window left open
 * from a link or a restored layout would only say that Secrets are not available. The close waits for the mount to finish.
 */
function closeWhenUnavailable(context: ViewContext, source: VaultSource): () => void {
  const check = (): void => {
    // The close replaces the address instead of adding one: Back must not lead to a window that only closes again.
    if (source.status() === "unavailable") queueMicrotask(() => { if (!context.signal.aborted) context.close(true); });
  };
  check();
  return source.onChange(check);
}

/** What {@link leaveHiddenSecrets} needs of the shell: where the person is, and a way to take them elsewhere. */
export interface SecretsExitShell {
  activeSection(): string | undefined;
  goInstead(section: string): void;
}

/** Where a person lands when Secrets goes away under them: the section the shell opens when nothing else is asked for. */
export const SECRETS_EXIT_SECTION = "console";

/**
 * Takes the person out of the Secrets section whenever its source says `unavailable` while that section is on screen: a link
 * to `#/secrets`, a restored layout, or windows that were open when the source changed. The section is hidden then and its
 * windows close (closeWhenUnavailable), so staying would leave an empty place whose "Open the default windows" opens a
 * Secrets window that closes again. The move replaces the address, so Back does not return there.
 *
 * Returns the check; the caller runs it after every change of the source and of the shell (a later `#/secrets` arrives as a
 * shell change). The move waits for a microtask, because the check runs inside the shell's own change callback.
 */
export function leaveHiddenSecrets(shell: SecretsExitShell, source: VaultSource): () => void {
  let pending = false;
  const stranded = (): boolean => source.status() === "unavailable" && shell.activeSection() === "secrets";
  return () => {
    if (pending || !stranded()) return;
    pending = true;
    queueMicrotask(() => {
      // Cleared whatever the move does, so a move that throws cannot stop every later check.
      try {
        if (stranded()) shell.goInstead(SECRETS_EXIT_SECTION);
      } finally {
        pending = false;
      }
    });
  };
}

/** True for an event the browser made from real input; the only test of that a page has. */
export const browserMade = (event: Event): boolean => event.isTrusted;

/**
 * Tells `activity` about every use inside this Secrets window, its header included, until the window closes: a press, a
 * key, or text arriving without one, as iOS dictation and a long-press paste do (`USE_EVENTS` in `secrets-idle-lock.ts`).
 * The idle lock listens there (`secrets-idle-wire.ts`, #830, D503): a person working in Secrets keeps them unlocked, and
 * a press anywhere else in the shell does not.
 *
 * Only events the browser marks as real input (`isTrusted`) are passed on, for every type. A script on the page, an
 * extension's content script included, can dispatch key, pointer, input and paste events at will, and those are never
 * marked. The mark is not proof for text, though: in Chromium a script can make a trusted `input` with `execCommand`
 * (`insertText` then `delete` on a focused field). That is why the idle lock counts a text event only shortly after a
 * real press or key (`TEXT_USE_BOUND_MS` in `secrets-idle-lock.ts`), so such a script cannot keep Secrets open for ever.
 *
 * `isReal` is a test seam and nothing else: a test cannot build an event whose `isTrusted` is true, so it passes its own
 * predicate to show the real-input path. The product never passes it, and it defaults to {@link browserMade}.
 */
export function reportUses(
  context: Pick<ViewContext, "body" | "signal">, activity: EventTarget | undefined, isReal: (event: Event) => boolean = browserMade,
): void {
  if (!activity) return;
  const root = context.body.closest(".ui-window") ?? context.body;
  for (const type of USE_EVENTS) {
    root.addEventListener(type, (event) => {
      if (isReal(event)) activity.dispatchEvent(new Event(type));
    }, { capture: true, passive: true, signal: context.signal });
  }
}

/**
 * Registers the section's three pages and their deep links: `#/secrets`, `#/secrets/vault/<id>`, `#/secrets/vault/<id>/<item>`.
 * `activity`, when given, hears each press, key or entered text inside a Secrets window (see {@link reportUses}).
 */
export function registerSecrets(registry: WindowRegistry, source: VaultSource, toast: ToastController, activity?: EventTarget): void {
  const visible = secretsVisibility(source);
  registry.register({
    section: "secrets", kind: "vaults", title: "Secrets", icon: lineIcon(ICONS.secrets), route: suffixRoute([]),
    navigation: () => visible() ? "" : undefined,
    mount: (context) => { reportUses(context, activity); return mountList(context, source, toast, "vaults", ""); },
  });
  registry.register({
    section: "secrets", kind: "items", list: "vaults", title: "Vault", icon: lineIcon(ICONS.vault), route: suffixRoute(["vault"], "required"),
    mount: (context) => { reportUses(context, activity); return mountList(context, source, toast, "items", context.target.ref); },
  });
  registry.register({
    section: "secrets", kind: "item", list: "items", title: "Secret", icon: lineIcon(ICONS.key),
    // An item's list is its own vault's: the part of its reference before the slash.
    listRef: (ref) => ref.slice(0, Math.max(0, ref.indexOf("/"))),
    route: {
      format: (ref) => ["vault", ...ref.split("/")],
      parse: (parts) => parts.length === 3 && parts[0] === "vault" && parts[1] && parts[2] ? `${parts[1]}/${parts[2]}` : undefined,
    },
    mount: (context) => { reportUses(context, activity); return mountItem(context, source, toast); },
  });
}

/** The vaults as rows of the sidebar, under Secrets. */
export function secretsNavigation(source: VaultSource): NavigationTarget[] {
  if (source.status() !== "ready") return [];
  return source.vaults().map((vault) => ({ target: { section: "secrets", kind: "items", ref: vault.id }, label: vault.name, icon: ICONS.vault }));
}

/**
 * The words of a refused save: the source's own when it gave them in the person's words (a {@link SecretsMessage}, such as
 * another device having changed the vault first), else that nothing changed. Any other error's text is never shown: it is
 * the code's reason, not the person's.
 */
const saveRefusal = (error: unknown): string => (error instanceof SecretsMessage ? error.message : "Couldn’t save. Nothing changed.");
/**
 * The toast for a refused Unlock: the refusal's own words when they are written for the person (a {@link SecretsMessage},
 * which a module that could not start is too, or an {@link AuthError} from the passkey step), else that Secrets stay locked.
 * Any other error's words are never shown: they may name the code's internals.
 */
const unlockRefusal = (error: unknown): string => (error instanceof SecretsMessage || error instanceof AuthError ? error.message : "Secrets stay locked.");

/** Copies a value and says so in a toast: the row's menu, where the key/value list's own confirmation is not on screen. */
function copyValue(toast: ToastController, label: string, value: string): void {
  void writeClipboard(value, { legacy: true }).then((ok) => toast.show(ok ? { message: `${label} copied.`, tone: "ok" } : { message: `Couldn’t copy the ${label.toLowerCase()}.`, tone: "error" }));
}

/** A field whose value may stand in a list, unasked: not secret (hidden, a code's setup key) and not a file. */
const plainField = (field: ItemField): boolean => !isSecretType(field.type) && field.type !== "file";

/**
 * The words under an item's name in a list: its first plain field for a sign-in, else that it is a note. Fields can be put in
 * any order, so the first field may be a hidden one; its value never stands in the list.
 */
const itemDetail = (item: VaultItem): string => item.kind === "login" ? item.fields.find(plainField)?.value ?? "" : "Note";

/**
 * The first two copyable fields as copy actions, in the row menu of an item. A code's setup key and a file are not copied from
 * a list: the code itself is copied from the item, where it is on screen.
 */
function copyActions(source: VaultSource, vaultId: string, item: VaultItem, toast: ToastController): RowAction[] {
  return item.fields.filter((field) => field.type !== "otp" && field.type !== "file").slice(0, 2).map((field, index) => ({
    id: `copy-${index}`, label: `Copy ${field.key.toLowerCase()}`, icon: ICONS.copy,
    run: () => {
      // A value that cannot be read (the vault closed meanwhile, the module refused) copies nothing and says so.
      let value: string;
      try { value = valueOf(source, vaultId, item.id, field); } catch {
        toast.show({ message: `Couldn’t copy the ${field.key.toLowerCase()}.`, tone: "error" });
        return;
      }
      copyValue(toast, field.key, value);
    },
  }));
}

/**
 * A field's value as stored. A source that keeps secret values out of its lists (`reveal`) is asked for that one value, at
 * the moment it is shown, copied or edited; otherwise the list already carries it.
 */
function valueOf(source: VaultSource, vaultId: string, itemId: string, field: ItemField): string {
  return source.reveal && isSecretType(field.type) ? source.reveal(vaultId, itemId, field.id) : field.value;
}

/**
 * The copy actions of the item `itemRef` ("vault/item") for its row menu in a vault's list, or none. Exported for its test:
 * the actions hold the values they copy, so they come only from a source that is ready, whatever it still keeps in memory.
 */
export function itemListCopyActions(source: VaultSource, itemRef: string, toast: ToastController): RowAction[] {
  const found = source.status() === "ready" ? itemByRef(source, itemRef) : undefined;
  return found ? copyActions(source, found.vault.id, found.item, toast) : [];
}

/**
 * The row of a Secrets list that `target` shows, or "" when it shows none of them. The vaults list's rows are vaults (an
 * `items` page names its vault), and a vault's list rows are its items (an `item` page's ref is `<vault>/<item>`), so an item of
 * another vault is not a row here.
 */
export function listRowOf(kind: "vaults" | "items", ref: string, target: WindowTarget): string {
  if (kind === "vaults") return target.kind === "items" ? target.ref : "";
  // Only a reference with a vault part before its slash: with none, `slice(0, -1)` would compare a cut-off copy of the reference.
  const slash = target.ref.indexOf("/");
  return target.kind === "item" && slash > 0 && target.ref.slice(0, slash) === ref ? target.ref.slice(slash + 1) : "";
}

/** A list's choice: the row the shell last named, whether its page is open beside the list, and the row holding the keys. */
export interface ListChoice { chosen: string; open: boolean; keys: string }

/**
 * What a list does when the shell names the page beside it: `next` is the row that page shows ("" when it shows none of this
 * list's rows) and `open` whether a page is open there at all. A new choice, or one whose page opens, takes the keys; anything
 * else leaves them where the person has them now. A page that shows none of the rows keeps the last choice but fills nothing.
 */
export function chooseRow(before: ListChoice, next: string, open: boolean): ListChoice {
  const moved = next !== "" && next !== before.chosen;
  const chosen = next || before.chosen;
  const chosenOpen = open && next !== "";
  // `chosenOpen`, not `open`: a page open beside the list that shows none of its rows is no reason to pull the keys back.
  return { chosen, open: chosenOpen, keys: moved || chosenOpen ? chosen : before.keys };
}

/**
 * The line a ready list of `count` vaults shows above its rows, or "" for none. When `source` cannot make vaults for a reason
 * the person should know (`createOff`, #830), New vault is not drawn (TASTE "No control looks dead without a reason") and
 * this line says why, under "No vaults yet." on an empty list and alone above a list that has vaults.
 */
export function vaultListNote(count: number, source: Pick<VaultSource, "createVault" | "createOff">): string {
  const off = source.createVault ? "" : source.createOff ?? "";
  if (count) return off;
  return off ? `No vaults yet. ${off}` : "No vaults yet.";
}

/** One list page: every vault, or the items of the vault named by `ref`. A tap on a phone and a press or arrow on a wide screen both open the row beside. */
function mountList(context: ViewContext, source: VaultSource, toast: ToastController, kind: "vaults" | "items", ref: string): MountedView {
  const { body, signal } = context;
  const heading = sectionHeading(context, kind === "vaults" ? "Secrets" : "Vault");
  const status = el("p");
  status.setAttribute("role", "status");
  const retry = el("button", "ui-btn ui-btn-quiet", "Try again");
  retry.type = "button";
  retry.addEventListener("click", () => { status.textContent = "Loading your secrets…"; retry.hidden = true; source.retry(); }, { signal });
  /** The page a row opens. An item's reference is its vault and its own id, so a row of the items list adds the vault. */
  const child = (id: string): WindowTarget => kind === "vaults" ? { section: "secrets", kind: "items", ref: id } : { section: "secrets", kind: "item", ref: `${ref}/${id}` };
  const open = (id: string): void => context.open(child(id), "follow");
  const rowOf = (target: WindowTarget): string => listRowOf(kind, ref, target);
  /** The list's choice as the shell last said (it outranks the first row for the keys), and whether its page is open beside. */
  let chosen = "";
  let chosenOpen = false;
  const list = createGroupedList({
    label: kind === "vaults" ? "Vaults" : "Secrets in this vault", stage: context.stage,
    // A row is filled only while its page is open beside the list (the shell says which through setChosen).
    fillMarkedOnly: true,
    onSelect: (id, from) => { if (from === "pointer" || !matchMedia("(max-width: 639px)").matches) open(id); },
    onOpen: open, onExit: (direction) => { if (direction === "right" && list.selected) open(list.selected); },
    actions: (id) => {
      return [{ id: "open", label: kind === "vaults" ? "Open vault" : "Show details", icon: ICONS.next, run: () => open(id) },
        ...(kind === "items" ? itemListCopyActions(source, `${ref}/${id}`, toast) : [])];
    },
  });
  /** Unlock: shown only while Secrets are locked on this device. The passkey tap itself is the source's (D151, D419). */
  const unlock = el("button", "ui-btn ui-btn-primary", "Unlock");
  unlock.type = "button";
  unlock.addEventListener("click", () => {
    // Unavailable while its passkey prompt is open: a second tap would ask again.
    if (unlock.disabled) return;
    unlock.disabled = true;
    void source.unlock?.().catch((error: unknown) => toast.show({ message: unlockRefusal(error), tone: "error" })).finally(() => { unlock.disabled = false; });
  }, { signal });
  /** New vault, when the account has none yet: the only way in, so the window's actions leave it out (TASTE: one door). */
  const firstVault = el("button", "ui-btn ui-btn-primary", "New vault");
  firstVault.type = "button";
  firstVault.addEventListener("click", () => { void startNewVault(); }, { signal });
  /** Where the name of a new vault is typed, above the list. */
  const naming = el("div", "sh-secrets-new-vault");
  naming.hidden = true;
  let renaming: { finish(commit: boolean): void } | undefined;
  /**
   * The vault row the list had selected when New vault opened. While the new vault is being named the list shows no selected row,
   * so the only choice on the page is the form's own (a tinted vault row beside a chosen host reads as two selections, #830 r2);
   * the row comes back when the form goes.
   */
  let held = "";
  /** Asks for the new vault's name in place; Enter or leaving the field makes it and opens it, Escape or an empty name does nothing. */
  async function startNewVault(): Promise<void> {
    if (!source.createVault || renaming) return;
    // The S3 mockup (#830, D452): New vault with a "Store on" choice. Preview build only, and only with `?storage=`; the
    // import sits inside the flag's block so a production build drops it and its chunks.
    if (__CLUSTERS_PREVIEW__) {
      if (new URLSearchParams(location.search).has("storage")) {
        const [{ vaultStoragePreview }, { startNewVaultForm }] = await Promise.all([import("./vault-storage-preview"), import("./new-vault-mockup.on-demand")]);
        const storage = vaultStoragePreview();
        if (storage && !signal.aborted && !renaming) {
          firstVault.hidden = true;
          held = list.selected;
          renaming = startNewVaultForm({
            after: naming, stage: context.stage, storage,
            create: (name) => source.createVault!(name),
            created: open,
            refused: () => toast.show({ message: "Couldn’t make the vault. Nothing changed.", tone: "error" }),
            openHost: (ref) => context.open({ section: "mesh", kind: "node", ref }, "beside"),
            closed: () => { renaming = undefined; update(); },
          });
          update();
          return;
        }
      }
    }
    const { beginInlineRename } = await import("../../../../../packages/ui/src/inline-rename.on-demand");
    if (signal.aborted) return;
    naming.hidden = false;
    firstVault.hidden = true; // the field takes the button's place while the name is typed
    held = list.selected;
    renaming = beginInlineRename({
      value: "", label: "Vault name", placeholder: "Vault name",
      place: (input) => naming.replaceChildren(input),
      commit: (value) => {
        const name = value.trim();
        if (!name) return;
        void source.createVault!(name).then(open, (error: unknown) => toast.show({ message: error instanceof SecretsMessage ? error.message : "Couldn’t make the vault. Nothing changed.", tone: "error" }));
      },
      close: () => { naming.replaceChildren(); naming.hidden = true; renaming = undefined; update(); },
    });
    update();
  }
  signal.addEventListener("abort", () => renaming?.finish(false));
  body.append(status, unlock, firstVault, naming, retry, list.root);
  /**
   * Reads only the source; when the vault goes away its rows go at once. `keys` moves the keys to that row (a new choice from the
   * shell); otherwise they stay where the person left them.
   */
  const update = (keys = ""): void => {
    const state = source.status();
    retry.hidden = state !== "error";
    unlock.hidden = state !== "locked" || !source.unlock;
    firstVault.hidden = Boolean(renaming) || !(kind === "vaults" && state === "ready" && !source.vaults().length && source.createVault);
    // Only a ready source names its vaults: a locked one may still hold them in memory, and its name must go with its rows.
    const vault: Vault | undefined = state === "ready" && kind === "items" ? vaultById(source, ref) : undefined;
    const items: ListItem[] = state !== "ready" ? [] : kind === "vaults"
      ? source.vaults().map((entry) => ({ id: entry.id, title: entry.name, ...(entry.problem ?? entry.shared ? { detail: entry.problem ?? entry.shared! } : {}), trailing: String(entry.items.length), icon: ICONS.vault }))
      : (vault?.items ?? []).map((item) => ({ id: item.id, title: item.name, detail: itemDetail(item), icon: item.kind === "login" ? ICONS.key : ICONS.note }));
    if (kind === "items") { context.setTitle(vault?.name ?? "Vault", "Secrets"); heading(vault?.name ?? "Vault"); }
    status.textContent = state === "loading" ? "Loading your secrets…"
      : state === "locked" ? "Secrets are locked on this device."
      // The window closes at once (closeWhenUnavailable); until then it says nothing.
      : state === "unavailable" ? ""
        : state === "error" ? "Couldn’t load your secrets. Try again."
          : kind === "items" && !vault ? "This vault is unavailable."
            : kind === "items" && vault?.problem ? vault.problem
            : kind === "vaults" ? vaultListNote(items.length, source)
              : !items.length ? "Nothing in this vault yet." : "";
    context.setActions(state !== "ready" ? [] : kind === "vaults"
      ? source.createVault && source.vaults().length ? [{ id: "new-vault", label: "New vault", icon: ICONS.plus, run: () => { void startNewVault(); } }] : []
      : vault && !vault.problem && source.createItem ? [{ id: "new-login", label: "New login", icon: ICONS.plus, run: () => context.open({ section: "secrets", kind: "item", ref: `${vault.id}/${DRAFT_ITEM}` }, "follow") }] : []);
    status.hidden = status.textContent === "";
    const selection = renaming ? "" : keys || held || list.selected || chosen || items[0]?.id || "";
    if (!renaming) held = "";
    list.set(items.length ? [{ id: kind, items }] : [], selection);
    list.mark(!renaming && chosenOpen ? chosen : "");
  };
  const off = source.onChange(() => update());
  const offUnavailable = closeWhenUnavailable(context, source);
  update();
  return {
    focus: list.focus,
    // Repainted through `update`, not `list.select`: select scrolls the row into view, which would also slide the window strip
    // sideways when the shell, not the person, moved the choice.
    setChosen(target, open) {
      const next = target ? rowOf(target) : "";
      if (next === chosen && open === chosenOpen) return;
      const after = chooseRow({ chosen, open: chosenOpen, keys: list.selected }, next, open);
      chosen = after.chosen;
      chosenOpen = after.open;
      update(after.keys);
    },
    dispose: () => { off(); offUnavailable(); list.dispose(); },
  };
}

/** One item: its fields in the shared field list, its record as facts, with Reveal, Add field and Edit in the window's actions. */
function mountItem(context: ViewContext, source: VaultSource, toast: ToastController): MountedView {
  const { body, target, signal } = context;
  const heading = sectionHeading(context, "Secret");
  const status = el("p");
  status.setAttribute("role", "status");
  let saving = false;
  /**
   * A new login not stored yet (`<vault>/+new`): it opens in Edit with a generated password; Save stores it and the window
   * turns into the stored item, Cancel closes the window and nothing is kept.
   */
  const draftVault = target.ref.endsWith(`/${DRAFT_ITEM}`) ? target.ref.slice(0, -DRAFT_ITEM.length - 1) : undefined;
  const draft: VaultItem | undefined = draftVault === undefined ? undefined : { id: DRAFT_ITEM, name: "New login", kind: "login", changed: "Not saved", fields: newLoginFields() };
  /**
   * The item this page shows, only while the source is `ready`: the draft, or the stored item its reference names. Any other
   * status (locked, loading, failed) shows nothing, even when the source still holds the vaults in memory: the page then
   * drops the fields, their reveals and any open view.
   */
  const current = (): { vault: Vault; item: VaultItem } | undefined => {
    if (source.status() !== "ready") return undefined;
    if (!draft) return itemByRef(source, target.ref);
    const vault = vaultById(source, draftVault!);
    return vault ? { vault, item: draft } : undefined;
  };
  /**
   * Stores an item's new field list and owns what follows: on success the `done` words and a redraw from the source (a
   * source that does not tell its listeners is still shown right); on a refusal an error, and nothing on screen changes.
   * A draft is created instead, and the window turns into the stored item. `name` is the item's new name from the Name field,
   * when there is one. Resolves true when it was kept.
   */
  const store = async (next: readonly ItemField[], done = "Saved. The old version is in the history.", name?: string): Promise<boolean> => {
    const found = current();
    if (!found || saving) return false;
    if (draft) {
      if (!source.createItem) return false;
      saving = true;
      try {
        const id = await source.createItem(found.vault.id, loginFromDraft(next, name));
        toast.show({ message: "Saved.", tone: "ok" });
        if (!signal.aborted) context.replaceTarget({ section: "secrets", kind: "item", ref: `${found.vault.id}/${id}` });
        return true;
      } catch (error) {
        toast.show({ message: saveRefusal(error), tone: "error" });
        return false;
      } finally { saving = false; }
    }
    if (!source.save) return false;
    saving = true;
    try {
      await source.save(found.vault.id, found.item.id, next, name !== found.item.name ? name : undefined);
      toast.show({ message: done, tone: "ok" });
      // The window may have closed while the save was in flight: a closed page is not drawn again, or its one-time codes
      // would keep a renewal timer for the rest of the session.
      if (!signal.aborted) render();
      return true;
    } catch (error) {
      toast.show({ message: saveRefusal(error), tone: "error" });
      return false;
    } finally { saving = false; }
  };
  /**
   * Cancel and Save on the page while editing: a phone's window keeps few actions in view, so they would be a menu away (J1911).
   * The field list places the bar under its card, so Record keeps its group gap below it while an edit is open (#928).
   */
  const editBar = el("div", "sh-edit-bar");
  editBar.hidden = true;
  const cancel = el("button", "ui-btn ui-btn-secondary", "Cancel");
  const save = el("button", "ui-btn ui-btn-primary", "Save");
  for (const button of [cancel, save]) button.type = "button";
  editBar.append(cancel, save);
  const fields = createItemFields({
    stage: context.stage,
    // A field deleted from its menu is a save of its own: the row goes, and the toast says so, only once it is stored.
    deleteField: (next) => { void store(next, "Field deleted. The old version is in the history."); },
    onState: () => render(),
    canEdit: Boolean(draft ? source.createItem : source.save),
    // Edit starts with a Name field (D495); a new login that is left unnamed is named from its website.
    canRename: true,
    namePlaceholder: draft ? "Taken from the website" : "Name",
    // A source that keeps secrets out of its lists is asked for one value at the moment the person asks for it (Reveal,
    // Copy, a view, the one-time code, Edit), never for the whole item when it draws. A draft holds what was typed.
    ...(source.reveal && !draft ? {
      resolve: (field: ItemField) => {
        const found = current();
        if (!found) throw new SecretsMessage("This secret is unavailable.");
        return source.reveal!(found.vault.id, found.item.id, field.id);
      },
    } : {}),
    onRevealFailed: () => toast.show({ message: "Couldn’t read this secret. Try again.", tone: "error" }),
    actions: editBar,
  });
  const facts = createKeyValueList("Record");
  body.append(status, fields.root, facts.root);

  /** Leaves the edit without keeping anything, and gives the focus back to the page. */
  const cancelEdit = (): void => {
    if (draft) { context.close(); return; }
    fields.stopEdit(false);
    context.focus();
  };
  /** Keeps the edit when the source takes it; a refusal leaves the edit open with the person's values. */
  const saveEdit = async (): Promise<void> => {
    const next = draft && !fields.edited() ? draft.fields : fields.edited();
    if (!next || !(await store(next, undefined, fields.editedName())) || signal.aborted) return;
    if (draft) return; // the window now shows the stored item
    fields.stopEdit(true);
    context.focus();
  };
  cancel.addEventListener("click", cancelEdit, { signal });
  save.addEventListener("click", () => { void saveEdit(); }, { signal });
  // Escape cancels the edit and Return in a one-line field saves it (owner, 2026-12-01, Secrets). A full-screen field view
  // and the menus answer their own Escape first; a note's Return is a new line.
  body.addEventListener("keydown", (event) => {
    if (!fields.editing || event.defaultPrevented || event.isComposing) return;
    if ((event.target as Element).closest(".ui-field-view")) return;
    if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); cancelEdit(); }
    else if (event.key === "Enter" && event.target instanceof HTMLInputElement && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
      event.preventDefault();
      void saveEdit();
    }
  }, { signal });

  /** The actions the window shows: Cancel and Save while editing, else Reveal (when something is masked), Add field and Edit (when the source can save). */
  const actions = (found: { item: VaultItem } | undefined): CapsuleAction[] => {
    if (!found) return [];
    if (fields.editing) return [
      { id: "cancel", label: "Cancel", icon: ICONS.close, run: cancelEdit },
      { id: "save", label: "Save", icon: ICONS.check, run: () => { void saveEdit(); } },
    ];
    return [
      ...(fields.hasHidden ? [{ id: "reveal", label: fields.allRevealed ? "Hide" : "Reveal", icon: ICONS.eye, pressed: fields.allRevealed, run: () => { fields.setRevealed(!fields.allRevealed); render(); } }] : []),
      ...(source.save ? [
        { id: "add-field", label: "Add field", icon: ICONS.plus, run: (button: HTMLButtonElement, from: "pointer" | "keyboard") => fields.addField(button, from) },
        { id: "edit", label: "Edit", icon: ICONS.edit, run: () => fields.startEdit() },
      ] : []),
    ];
  };

  /** True while this page's Unlock waits for its passkey tap. */
  let unlocking = false;
  function render(): void {
    const found = current();
    context.setTitle(found?.item.name ?? "Secret", found?.vault.name ?? "Secrets");
    heading(found?.item.name ?? "Secret");
    context.setIcon(lineIcon(found?.item.kind === "note" ? ICONS.note : ICONS.key));
    status.textContent = source.status() === "loading" ? "Loading this secret…"
      : source.status() === "locked" ? "Secrets are locked on this device."
        // An unavailable source closes the window (closeWhenUnavailable); until then it says nothing.
        : found || source.status() === "unavailable" ? "" : "This secret is unavailable.";
    status.hidden = status.textContent === "";
    if (found) {
      // The key is the item's reference, so another item (even one of the same name) starts masked and closes any open view.
      // The fields go as listed, secret values empty: the list reads one only when the person asks (`resolve` above).
      fields.set(found.item.fields, { key: target.ref, item: draft ? "" : found.item.name, heading: found.item.kind === "login" ? "Sign-in" : "Note" });
    } else {
      // set() with another key ends an edit without drawing the old fields again (a Cancel would redraw them first).
      fields.set([], { key: "", item: "", heading: "" });
    }
    fields.root.hidden = !found;
    editBar.hidden = !fields.editing;
    const rows: KeyValueRow[] = found ? [
      { group: "Record", key: "Vault", value: found.vault.name },
      { group: "Record", key: "Changed", value: found.item.changed },
    ] : [];
    facts.set(rows);
    facts.root.hidden = !found;
    // A link to an item opened while Secrets are locked gets its own Unlock, so the person need not go back to the list. It is
    // unavailable while its passkey prompt is open, and a press that still reaches it then is ignored.
    context.setActions(source.status() === "locked" && source.unlock
      ? [{ id: "unlock", label: "Unlock", icon: ICONS.unlock, disabled: unlocking, run: () => {
        if (unlocking) return;
        unlocking = true;
        render();
        void source.unlock!().catch((error: unknown) => toast.show({ message: unlockRefusal(error), tone: "error" })).finally(() => { unlocking = false; if (!signal.aborted) render(); });
      } }]
      : actions(found));
  }
  const off = source.onChange(render);
  const offUnavailable = closeWhenUnavailable(context, source);
  render();
  if (draft && current()) {
    fields.startEdit("user");
    // A new login is filled in, not renamed: the caret goes to the username's value, not its field name.
    fields.root.querySelector<HTMLInputElement>(".ui-field-edit input.ui-field-input:not(.ui-field-name)")?.focus({ preventScroll: true });
  }
  return { dispose: () => { off(); offUnavailable(); fields.dispose(); facts.dispose(); } };
}
