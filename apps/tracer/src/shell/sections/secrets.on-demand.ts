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
 * It reads a {@link VaultSource} only. A source that says `unavailable` hides the section, so a server without
 * vaults shows nothing and no placeholder data (see secrets-source.ts). Nothing here runs on a timer: the pages redraw
 * when the source tells them it changed (a one-time-code row has its own 30-second clock, only while it is drawn).
 *
 * Secrets on screen: no value of a hidden field is in a list row, and a new item opens with every field masked. A "Show
 * large" or "Show as QR" view closes with the item's window, and the QR one covers itself when the app loses focus.
 */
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
import { DRAFT_ITEM, loginFromDraft, newLoginFields } from "./secrets-new";
import { itemByRef, vaultById, type Vault, type VaultItem, type VaultSource } from "./secrets-source";

/** True in the preview build only (build.ts `define`); a production build drops every branch it guards. */
declare const __CLUSTERS_PREVIEW__: boolean;

/** Registers the section's three pages and their deep links: `#/secrets`, `#/secrets/vault/<id>`, `#/secrets/vault/<id>/<item>`. */
export function registerSecrets(registry: WindowRegistry, source: VaultSource, toast: ToastController): void {
  registry.register({
    section: "secrets", kind: "vaults", title: "Secrets", icon: lineIcon(ICONS.secrets), route: suffixRoute([]),
    navigation: () => source.status() === "unavailable" ? undefined : "",
    mount: (context) => mountList(context, source, toast, "vaults", ""),
  });
  registry.register({
    section: "secrets", kind: "items", list: "vaults", title: "Vault", icon: lineIcon(ICONS.vault), route: suffixRoute(["vault"], "required"),
    mount: (context) => mountList(context, source, toast, "items", context.target.ref),
  });
  registry.register({
    section: "secrets", kind: "item", list: "items", title: "Secret", icon: lineIcon(ICONS.key),
    // An item's list is its own vault's: the part of its reference before the slash.
    listRef: (ref) => ref.slice(0, Math.max(0, ref.indexOf("/"))),
    route: {
      format: (ref) => ["vault", ...ref.split("/")],
      parse: (parts) => parts.length === 3 && parts[0] === "vault" && parts[1] && parts[2] ? `${parts[1]}/${parts[2]}` : undefined,
    },
    mount: (context) => mountItem(context, source, toast),
  });
}

/** The vaults as rows of the sidebar, under Secrets. */
export function secretsNavigation(source: VaultSource): NavigationTarget[] {
  if (source.status() !== "ready") return [];
  return source.vaults().map((vault) => ({ target: { section: "secrets", kind: "items", ref: vault.id }, label: vault.name, icon: ICONS.vault }));
}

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
function copyActions(item: VaultItem, toast: ToastController): RowAction[] {
  return item.fields.filter((field) => field.type !== "otp" && field.type !== "file").slice(0, 2).map((field, index) => ({
    id: `copy-${index}`, label: `Copy ${field.key.toLowerCase()}`, icon: ICONS.copy, run: () => copyValue(toast, field.key, field.value),
  }));
}

/**
 * The copy actions of the item `itemRef` ("vault/item") for its row menu in a vault's list, or none. Exported for its test:
 * the actions hold the values they copy, so they come only from a source that is ready, whatever it still keeps in memory.
 */
export function itemListCopyActions(source: VaultSource, itemRef: string, toast: ToastController): RowAction[] {
  const found = source.status() === "ready" ? itemByRef(source, itemRef) : undefined;
  return found ? copyActions(found.item, toast) : [];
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
    unlock.disabled = true;
    void source.unlock?.().catch(() => toast.show({ message: "Secrets stay locked.", tone: "error" })).finally(() => { unlock.disabled = false; });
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
        void source.createVault!(name).then(open, () => toast.show({ message: "Couldn’t make the vault. Nothing changed.", tone: "error" }));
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
      ? source.vaults().map((entry) => ({ id: entry.id, title: entry.name, ...(entry.shared ? { detail: entry.shared } : {}), trailing: String(entry.items.length), icon: ICONS.vault }))
      : (vault?.items ?? []).map((item) => ({ id: item.id, title: item.name, detail: itemDetail(item), icon: item.kind === "login" ? ICONS.key : ICONS.note }));
    if (kind === "items") { context.setTitle(vault?.name ?? "Vault", "Secrets"); heading(vault?.name ?? "Vault"); }
    status.textContent = state === "loading" ? "Loading your secrets…"
      : state === "locked" ? "Secrets are locked on this device."
      : state === "unavailable" ? "Secrets are not available for this account."
        : state === "error" ? "Couldn’t load your secrets. Try again."
          : kind === "items" && !vault ? "This vault is unavailable."
            : !items.length ? kind === "vaults" ? "No vaults yet." : "Nothing in this vault yet." : "";
    context.setActions(state !== "ready" ? [] : kind === "vaults"
      ? source.createVault && source.vaults().length ? [{ id: "new-vault", label: "New vault", icon: ICONS.plus, run: () => { void startNewVault(); } }] : []
      : vault && source.createItem ? [{ id: "new-login", label: "New login", icon: ICONS.plus, run: () => context.open({ section: "secrets", kind: "item", ref: `${vault.id}/${DRAFT_ITEM}` }, "follow") }] : []);
    status.hidden = status.textContent === "";
    const selection = renaming ? "" : keys || held || list.selected || chosen || items[0]?.id || "";
    if (!renaming) held = "";
    list.set(items.length ? [{ id: kind, items }] : [], selection);
    list.mark(!renaming && chosenOpen ? chosen : "");
  };
  const off = source.onChange(() => update());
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
    dispose: () => { off(); list.dispose(); },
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
      } catch {
        toast.show({ message: "Couldn’t save. Nothing changed.", tone: "error" });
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
    } catch {
      toast.show({ message: "Couldn’t save. Nothing changed.", tone: "error" });
      return false;
    } finally { saving = false; }
  };
  const fields = createItemFields({
    stage: context.stage,
    // A field deleted from its menu is a save of its own: the row goes, and the toast says so, only once it is stored.
    deleteField: (next) => { void store(next, "Field deleted. The old version is in the history."); },
    onState: () => render(),
    canEdit: Boolean(draft ? source.createItem : source.save),
    // Edit starts with a Name field (D495); a new login that is left unnamed is named from its website.
    canRename: true,
    namePlaceholder: draft ? "Taken from the website" : "Name",
  });
  /** Cancel and Save on the page while editing: a phone's window keeps few actions in view, so they would be a menu away (J1911). */
  const editBar = el("div", "sh-edit-bar");
  editBar.hidden = true;
  const cancel = el("button", "ui-btn ui-btn-secondary", "Cancel");
  const save = el("button", "ui-btn ui-btn-primary", "Save");
  for (const button of [cancel, save]) button.type = "button";
  editBar.append(cancel, save);
  const facts = createKeyValueList("Record");
  body.append(status, fields.root, editBar, facts.root);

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

  function render(): void {
    const found = current();
    context.setTitle(found?.item.name ?? "Secret", found?.vault.name ?? "Secrets");
    heading(found?.item.name ?? "Secret");
    context.setIcon(lineIcon(found?.item.kind === "note" ? ICONS.note : ICONS.key));
    status.textContent = source.status() === "loading" ? "Loading this secret…"
      : source.status() === "locked" ? "Secrets are locked on this device." : found ? "" : "This secret is unavailable.";
    status.hidden = status.textContent === "";
    if (found) {
      // The key is the item's reference, so another item (even one of the same name) starts masked and closes any open view.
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
    // A link to an item opened while Secrets are locked gets its own Unlock, so the person need not go back to the list.
    context.setActions(source.status() === "locked" && source.unlock
      ? [{ id: "unlock", label: "Unlock", icon: ICONS.unlock, run: () => { void source.unlock!().catch(() => toast.show({ message: "Secrets stay locked.", tone: "error" })); } }]
      : actions(found));
  }
  const off = source.onChange(render);
  render();
  if (draft && current()) {
    fields.startEdit("user");
    // A new login is filled in, not renamed: the caret goes to the username's value, not its field name.
    fields.root.querySelector<HTMLInputElement>(".ui-field-edit input.ui-field-input:not(.ui-field-name)")?.focus({ preventScroll: true });
  }
  return { dispose: () => { off(); fields.dispose(); facts.dispose(); } };
}
