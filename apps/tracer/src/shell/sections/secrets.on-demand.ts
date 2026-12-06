// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Secrets section of the signed-in shell: vaults, the items in a vault, and one item's fields.
 *
 * Three pages, all on shared parts (the grouped list, the key/value list, the window's capsule actions):
 * - Vaults: one row per vault; a row opens that vault's items beside it.
 * - Items: the items of one vault; a row opens the item beside it. A row's menu copies its first two fields.
 * - Item: its fields, read first. Reveal shows masked values; Edit turns them into a form with Save and Cancel.
 *
 * It reads a {@link VaultSource} only. A source that says `unavailable` hides the section, so a server without
 * vaults shows nothing and no placeholder data (see secrets-source.ts). Nothing here runs on a timer: the pages redraw
 * when the source tells them it changed.
 */
import { createGroupedList, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { writeClipboard } from "../../../../../packages/ui/src/copy-feedback";
import { ICONS } from "../../../../../packages/ui/src/icons";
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
import { itemByRef, SECRET_MASK, vaultById, type Vault, type VaultItem, type VaultSource } from "./secrets-source";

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

/** The words under an item's name in a list: its first field for a sign-in, else that it is a note. */
const itemDetail = (item: VaultItem): string => item.kind === "login" ? item.fields[0]?.value ?? "" : "Note";

/** The first two fields as copy actions, in the row menu of an item. */
function copyActions(item: VaultItem, toast: ToastController): RowAction[] {
  return item.fields.slice(0, 2).map((field, index) => ({
    id: `copy-${index}`, label: `Copy ${field.key.toLowerCase()}`, icon: ICONS.copy, run: () => copyValue(toast, field.key, field.value),
  }));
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
  const list = createGroupedList({
    label: kind === "vaults" ? "Vaults" : "Secrets in this vault", stage: context.stage,
    onSelect: (id, from) => { if (from === "pointer" || !matchMedia("(max-width: 639px)").matches) open(id); },
    onOpen: open, onExit: (direction) => { if (direction === "right" && list.selected) open(list.selected); },
    actions: (id) => {
      const found = kind === "items" ? itemByRef(source, `${ref}/${id}`) : undefined;
      return [{ id: "open", label: kind === "vaults" ? "Open vault" : "Show details", icon: ICONS.next, run: () => open(id) },
        ...(found ? copyActions(found.item, toast) : [])];
    },
  });
  body.append(status, retry, list.root);
  /** Reads only the source; when the vault goes away its rows go at once. */
  const update = (): void => {
    const state = source.status();
    retry.hidden = state !== "error";
    const vault: Vault | undefined = kind === "items" ? vaultById(source, ref) : undefined;
    const items: ListItem[] = state !== "ready" ? [] : kind === "vaults"
      ? source.vaults().map((entry) => ({ id: entry.id, title: entry.name, ...(entry.shared ? { detail: entry.shared } : {}), trailing: String(entry.items.length), icon: ICONS.vault }))
      : (vault?.items ?? []).map((item) => ({ id: item.id, title: item.name, detail: itemDetail(item), icon: item.kind === "login" ? ICONS.key : ICONS.note }));
    if (kind === "items") { context.setTitle(vault?.name ?? "Vault", "Secrets"); heading(vault?.name ?? "Vault"); }
    status.textContent = state === "loading" ? "Loading your secrets…"
      : state === "unavailable" ? "Secrets are not available for this account."
        : state === "error" ? "Couldn’t load your secrets. Try again."
          : kind === "items" && !vault ? "This vault is unavailable."
            : !items.length ? kind === "vaults" ? "No vaults yet." : "Nothing in this vault yet." : "";
    status.hidden = status.textContent === "";
    list.set(items.length ? [{ id: kind, items }] : [], list.selected || items[0]?.id || "");
  };
  const off = source.onChange(update);
  update();
  return { focus: list.focus, dispose: () => { off(); list.dispose(); } };
}

/** One item: its fields as facts, with Reveal and Edit in the window's actions. */
function mountItem(context: ViewContext, source: VaultSource, toast: ToastController): MountedView {
  const { body, target, signal } = context;
  const heading = sectionHeading(context, "Secret");
  const status = el("p");
  status.setAttribute("role", "status");
  const facts = createKeyValueList("Secret details");
  body.append(status, facts.root);
  let revealed = false;
  /** The inputs of the edit form, one per field; undefined when not editing. */
  let inputs: HTMLInputElement[] | undefined;
  let saving = false;

  const stopEditing = (): void => {
    inputs = undefined;
    body.querySelector(".sh-edit")?.remove();
    render();
  };
  const finishSave = async (): Promise<void> => {
    const found = itemByRef(source, target.ref);
    if (!inputs || !found || !source.save || saving) return;
    const values = inputs.map((input) => input.value);
    saving = true;
    try {
      await source.save(found.vault.id, found.item.id, values);
      toast.show({ message: "Saved. The old version is in the history.", tone: "ok" });
      stopEditing();
    } catch {
      toast.show({ message: "Couldn’t save. Nothing changed.", tone: "error" });
    } finally { saving = false; render(); }
  };
  const startEditing = (): void => {
    const found = itemByRef(source, target.ref);
    if (!found || inputs) return;
    const form = el("form", "sh-edit ui-row-card");
    form.setAttribute("aria-label", `Edit ${found.item.name}`);
    inputs = found.item.fields.map((field) => {
      const row = el("label", "sh-edit-row ui-list-tint");
      const input = el("input", "sh-edit-input");
      input.value = field.value;
      input.type = field.secret && !revealed ? "password" : "text";
      input.autocomplete = "off";
      input.spellcheck = false;
      row.append(el("span", "sh-edit-key", field.key), input);
      form.append(row);
      return input;
    });
    form.addEventListener("submit", (event) => { event.preventDefault(); void finishSave(); }, { signal });
    form.addEventListener("keydown", (event) => {
      if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); stopEditing(); }
    }, { signal });
    facts.root.hidden = true;
    body.prepend(form);
    render();
    inputs[0]?.focus({ preventScroll: true });
  };

  /** The actions the window shows: Cancel and Save while editing, else Reveal (when something is masked) and Edit (when the source can save). */
  const actions = (found: { item: VaultItem } | undefined): CapsuleAction[] => {
    if (!found) return [];
    if (inputs) return [
      { id: "cancel", label: "Cancel", icon: ICONS.close, run: stopEditing },
      { id: "save", label: "Save", icon: ICONS.check, run: () => { void finishSave(); } },
    ];
    return [
      ...(found.item.fields.some((field) => field.secret) ? [{ id: "reveal", label: revealed ? "Hide" : "Reveal", icon: ICONS.eye, pressed: revealed, run: () => { revealed = !revealed; render(); } }] : []),
      ...(source.save ? [{ id: "edit", label: "Edit", icon: ICONS.edit, run: startEditing }] : []),
    ];
  };

  function render(): void {
    const found = itemByRef(source, target.ref);
    context.setTitle(found?.item.name ?? "Secret", found?.vault.name ?? "Secrets");
    heading(found?.item.name ?? "Secret");
    context.setIcon(lineIcon(found?.item.kind === "note" ? ICONS.note : ICONS.key));
    status.textContent = source.status() === "loading" ? "Loading this secret…" : found ? "" : "This secret is unavailable.";
    status.hidden = status.textContent === "";
    if (!found && inputs) { inputs = undefined; body.querySelector(".sh-edit")?.remove(); }
    const rows: KeyValueRow[] = found ? [
      ...found.item.fields.map((field): KeyValueRow => ({
        group: found.item.kind === "login" ? "Sign-in" : "Note", key: field.key,
        value: field.secret && !revealed ? SECRET_MASK : field.value, copy: field.value,
      })),
      { group: "Record", key: "Vault", value: found.vault.name },
      { group: "Record", key: "Changed", value: found.item.changed },
    ] : [];
    facts.set(rows);
    facts.root.hidden = !found || Boolean(inputs);
    context.setActions(actions(found));
  }
  const off = source.onChange(render);
  render();
  return { dispose: () => { off(); facts.dispose(); } };
}
