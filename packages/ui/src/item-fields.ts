// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The fields of a Secrets item (D455): the one list that shows them, edits them and puts them in order.
 *
 * Reading. One card of rows in the shared key/value look (`ui-kv`, `ui-row-card`). A press on a value copies it, as in every
 * fact list; the copy confirms in place. Each row has one menu (`row-menu.ts`: the "…" button, a right-click, a long press or
 * the menu key): Copy, Reveal or Hide, Show large, Show as QR, Edit, Delete. A hidden field shows eight dots until it is
 * revealed; a one-time code shows its live code with a ring that counts the seconds left (`otp-ring.ts`, `totp.ts`); a file
 * shows its name and size. A file has no Copy, Show large or QR (D471); it can be saved only where the page can fetch it.
 *
 * Editing. Edit turns the rows into inputs, led (where the page lets the item be renamed, D495) by a Name field for the item
 * itself; then each field has a name, a value that fits its type (a date picker for a date, a phone
 * keyboard for a phone) and a delete button. A row has no drag handle (D495): press and drag its name or its empty space to put
 * it in place, or press Alt and an arrow key in any of its inputs. Rows move only here, never in reading (D471). "Add field" at the end opens the types (File only where the page can store a file). Nothing is kept
 * until Save; Cancel returns every field, even a deleted one.
 *
 * Secrets on screen: a hidden field's value is written into the page only while it is revealed, and then only as the text on
 * screen, never in an attribute (a copy reads it from memory at the press), and a new item starts with
 * every field masked.
 *
 * Secrets in memory: a page whose source keeps secret values out of its lists passes `resolve`, and the list then holds a
 * secret value only from the moment the person asks for it. Reveal, Copy, Show large, Show as QR and Edit each read the one
 * value they need; a one-time code reads its setup key each time it makes a code and keeps only the code. Hide, another
 * item, a lock (the page sets no fields), the tab being hidden (`visibilitychange`, as the QR view covers itself) and the
 * end of the list drop what was read; a hidden tab masks a revealed edit input again and keeps what was typed. A value that cannot be read is never
 * stood in for: the action is refused and the page is told (`onRevealFailed`), so an edit never saves an empty string over
 * a secret it did not read. An open "Show large" or "Show as QR" view closes at once when the list shows another item, when
 * the tab is hidden, or when the list is disposed, so nothing secret outlives the page that showed it.
 *
 * What wakes up: nothing while idle. A code row watches the 30-second clock (`otp-ring.ts`) only while it is drawn.
 */
import { copyTextInPlace } from "./copy-feedback";
import { installCopyCells } from "./kv-list";
import { ICONS } from "./icons";
import { EASE_OUT } from "./motion";
import { openFieldView, type FieldView } from "./field-view";
import {
  FIELD_TYPES, MASK, copyText, displayValue, fieldType, hasCharacters, isSecretType, qrText, spacedCode,
  type FieldType, type ItemField,
} from "./item-field-types";
import { totpCode } from "./totp";
import { createOtpRing, watchOtp, type OtpRing } from "./otp-ring";
import { attachRowMenu, type RowAction, type RowMenu } from "./row-menu";
import type { WindowMenuItem } from "./window-menu.on-demand";

/** What the list needs from the page around it. */
export interface ItemFieldsOptions {
  /** The container that menus, confirmations and full-screen views float over. */
  stage: HTMLElement;
  /**
   * A field was deleted from its menu: `fields` is the list without it. The page stores it and says how that went (only a
   * stored delete may say it is done). The list itself does not change here: the row goes when the page sets the stored
   * fields again, so a refused delete leaves the row where it was and nothing is drawn twice.
   */
  deleteField(fields: ItemField[]): void;
  /** The page's capsule changed: Reveal, Edit and Add field read these. */
  onState(): void;
  /** Saves a file field's content to the device. Absent where the page cannot fetch files: then a file row has no Save. */
  saveFile?(field: ItemField): void;
  /** True where a new file can be attached and stored. Absent or false hides File from "Add field". */
  canAttachFiles?: boolean;
  /** True where this account may change the item: absent or false leaves out Edit and Delete from every field's menu. */
  canEdit?: boolean;
  /** True where the item's own name may be changed: Edit then starts with a Name field above the fields (D495). */
  canRename?: boolean;
  /** What the empty Name field says it will become, for an item that has no name yet. Default: "Name". */
  namePlaceholder?: string;
  /**
   * Reads one secret field's stored value (a hidden value or a one-time code's setup key) at the moment an action needs it.
   * Pass it when the fields given to `set` leave secret values empty; absent, the given values are used as they are. It may
   * throw: the action is then refused and {@link onRevealFailed} is called.
   */
  resolve?(field: ItemField): string;
  /** A secret value could not be read for an action the person asked for; the page says so (a toast). */
  onRevealFailed?(field: ItemField): void;
  /**
   * Page actions that end this group, such as Cancel and Save on a phone. They stand under the card, inside the list's root,
   * so they belong to the group: the next group on the page keeps its one group gap below them whether they are drawn,
   * hidden with the attribute, or hidden by a style rule. Placed between two groups instead, a bar hidden by a style rule
   * broke the shared neighbour rule and the next heading stood flush under the card (owner, 2026-12-12, #928). The page
   * owns the element and when it shows; the list only places it.
   */
  actions?: HTMLElement;
}

/** A built list of fields. */
export interface ItemFields {
  readonly root: HTMLElement;
  readonly editing: boolean;
  /** True when at least one hidden field exists. */
  readonly hasHidden: boolean;
  /** True when every hidden field is revealed. */
  readonly allRevealed: boolean;
  /**
   * Draws the fields of an item. `key` names the item uniquely (its vault and id), `item` is its name as shown. Another key
   * resets the reveals and ends an edit, so two items of one name never share a reveal; the same item's fields are ignored
   * while an edit is open (the person's unsaved work is not redrawn away).
   */
  set(fields: readonly ItemField[], meta: { key: string; item: string; heading: string }): void;
  /** Reveals or hides every hidden field. */
  setRevealed(on: boolean): void;
  /** Turns the rows into inputs; the field with `focusId` takes the focus. */
  startEdit(focusId?: string): void;
  /** The edited fields in their new order, without leaving the edit (for a save that may fail); undefined when not editing. */
  edited(): ItemField[] | undefined;
  /**
   * The item's name as typed in the Name field, trimmed; undefined when not editing, when the list cannot rename, or when the
   * field is empty (an empty name means "keep what there is", like a field with no name).
   */
  editedName(): string | undefined;
  /** Leaves editing; with `save` keeps and returns the edited fields, without it puts back the fields from before the edit. */
  stopEdit(save: boolean): ItemField[] | undefined;
  /** Opens the type menu under `anchor`; the chosen type adds a row that is being edited. */
  addField(anchor: HTMLElement, source: "pointer" | "keyboard"): void;
  /** Ends the list: closes an open view at once, stops the code clock and removes the rows. */
  dispose(): void;
}

/** The delete icon's bin. */
const TRASH = '<path d="M5 7h14M10 7V5h4v2M7 7l.8 12h8.4L17 7"/>';
/** The line icons of the field rows, by name. */
const ICON = {
  copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="2.5"/><path d="M15.5 8.5V6.5a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2"/>',
  eye: '<path d="M2.8 12S6 5.8 12 5.8 21.2 12 21.2 12 18 18.2 12 18.2 2.8 12 2.8 12z"/><circle cx="12" cy="12" r="2.8"/>',
  large: '<path d="M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8M20 16v2.5a1.5 1.5 0 0 1-1.5 1.5H16M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16"/><path d="M9 15V9h6v6z" stroke-width="0"/><path d="M9.5 14.5v-5h5v5z"/>',
  qr: '<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><path d="M14 14h2.5v2.5H14zM19 14v1M14 19h1M17.5 19H20v1"/>',
  edit: '<path d="M4.5 19.5l.9-3.9L16.4 4.6a2 2 0 0 1 2.8 2.8L8.2 18.4z"/><path d="M14.5 6.5l3 3"/>',
  save: '<path d="M12 4v11"/><path d="M7.5 10.5L12 15l4.5-4.5"/><path d="M4.5 15.5v2A2.5 2.5 0 0 0 7 20h10a2.5 2.5 0 0 0 2.5-2.5v-2"/>',
};

/** Makes an element with a class and, when given, plain text. */
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, className: string, text?: string): HTMLElementTagNameMap[K] => {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};
/** Wraps icon paths in a 24-unit SVG, hidden from the screen reader. */
const svg = (inner: string, className = ""): string => `<svg viewBox="0 0 24 24" aria-hidden="true"${className ? ` class="${className}"` : ""}>${inner}</svg>`;
/** A counter that gives every field row's controls a unique id. */
let counter = 0;
/** A new id for a field made here. */
const newId = (): string => `field-${Date.now().toString(36)}-${counter++}`;

/** Builds the list. The caller mounts `root` in the item's page. */
export function createItemFields(options: ItemFieldsOptions): ItemFields {
  const { stage } = options;
  /** The item's name, shown in views and used as a one-time code's account name. */
  let item = "";
  /** The item's unique key: a change of it is a change of item. */
  let itemKey: string | undefined;
  let fields: ItemField[] = [];
  let editing = false;
  const revealed = new Set<string>();
  /** The values of the revealed hidden fields, read at their Reveal and dropped at Hide: the only secrets kept while reading. */
  const values = new Map<string, string>();
  /** The secret values an open edit read at its start, for its inputs; dropped when the edit ends. */
  let editValues = new Map<string, string>();
  const root = el("div", "ui-kv ui-fields");
  const section = el("div", "ui-kv-section");
  section.setAttribute("role", "group");
  const heading = el("div", "ui-kv-group");
  const card = el("div", "ui-kv-rows ui-row-card");
  card.setAttribute("role", "list");
  heading.id = `ui-fields-${counter++}`;
  section.setAttribute("aria-labelledby", heading.id);
  section.append(heading, card);
  root.append(section);
  if (options.actions) root.append(options.actions);

  const byId = (id: string): ItemField | undefined => fields.find((field) => field.id === id);
  const hiddenOnes = (): ItemField[] => fields.filter((field) => field.type === "hidden");

  /** True when `field`'s value must be read through `resolve`: a secret type, on a page that keeps secrets out of its lists. */
  const lazy = (field: ItemField): boolean => Boolean(options.resolve) && isSecretType(field.type);
  /**
   * The stored value of `field`, read now when it is a secret the list does not hold; undefined when it cannot be read. Unless
   * `quiet`, a failed read is reported to the page.
   */
  const read = (field: ItemField, quiet = false): string | undefined => {
    if (!lazy(field)) return field.value;
    try { return options.resolve!(field); } catch {
      if (!quiet) options.onRevealFailed?.(field);
      return undefined;
    }
  };
  /** Reveals one hidden field: reads its value and keeps it until Hide. False when the value could not be read. */
  const reveal = (field: ItemField): boolean => {
    const value = read(field);
    if (value === undefined) return false;
    values.set(field.id, value);
    revealed.add(field.id);
    return true;
  };
  /** Hides one field or, without an id, every field, and drops what their reveals read. */
  const hide = (id?: string): void => {
    if (id === undefined) { revealed.clear(); values.clear(); } else { revealed.delete(id); values.delete(id); }
  };
  /**
   * Forgets every reveal whose field is gone or is no longer a hidden field (#830). Only a hidden field is ever revealed on
   * the page; a reveal kept past a type change would show a one-time code's setup key in the clear at the next Edit, or
   * unmask the field the moment it turns hidden again. Call it each time `fields` is replaced.
   */
  const forgetStaleReveals = (): void => {
    for (const id of [...revealed]) if (byId(id)?.type !== "hidden") hide(id);
  };

  /**
   * The tab was hidden (another tab, the app switcher, a locked phone): every revealed value is masked again and what its
   * reveal read is dropped, so a secret is never left in the clear on a page nobody is looking at (#830). No timer: the
   * browser says when. A plain switch back shows the item masked; nothing locks. An open full-screen view (Show large, Show
   * as QR) closes first, whatever is revealed: a one-time code's QR view holds its setup key without a page reveal, and
   * closing is what wipes the view's copy of the value.
   */
  const onHidden = (): void => {
    if (document.visibilityState !== "hidden") return;
    view?.close(true);
    if (!revealed.size) return;
    hide();
    // Mid-edit the inputs are masked in place, not redrawn: a redraw would put back the stored values over what was typed.
    if (editing) { for (const editor of editors.values()) if (editor.value instanceof HTMLInputElement && isSecretType(editor.field.type)) editor.value.type = "password"; }
    else drawRead();
    options.onState();
  };
  document.addEventListener("visibilitychange", onHidden);

  // ---- reading ---------------------------------------------------------------------------------------------------------

  /** Stops the watcher and forgets the rings of the rows that are drawn. */
  let stopClock: (() => void) | undefined;
  let rings: { ring: OtpRing; code: HTMLElement; cell: HTMLElement; field: ItemField }[] = [];

  const readRow = (field: ItemField): HTMLElement => {
    const row = el("div", "ui-kv-row ui-list-tint ui-field");
    row.dataset.id = field.id;
    row.dataset.type = field.type;
    row.setAttribute("role", "listitem");
    const key = el("button", "ui-kv-cell ui-kv-key");
    key.type = "button";
    key.dataset.copy = field.key;
    const keyText = el("span", "ui-kv-text", field.key);
    key.append(keyText);
    const end = el("div", "ui-field-end");
    const value = el("button", "ui-kv-cell ui-kv-value");
    value.type = "button";
    const run = el("span", "ui-kv-text");
    value.append(run);
    // A hidden value is never written into an attribute, revealed or not: its copy text is read from memory at the press
    // (`copyOf` below), so the page holds the value only as visible text while it is revealed.
    if (field.type !== "hidden") value.dataset.copy = copyText(field);
    value.setAttribute("aria-description", "Copies to the clipboard");
    if (field.type === "hidden") {
      const shown = revealed.has(field.id) && values.has(field.id);
      run.textContent = shown ? values.get(field.id)! : MASK;
      run.dataset.mono = shown ? "revealed" : "masked";
      if (!shown) value.setAttribute("aria-label", `${field.key}, hidden`);
    } else if (field.type === "otp") {
      const ring = createOtpRing();
      // The code is filled in by `renewCodes` as soon as Web Crypto answers (the same frame, in practice); until then a dash.
      const code = el("span", "ui-field-code", spacedCode(undefined));
      value.dataset.copy = "";
      run.append(code);
      run.dataset.mono = "code";
      end.append(value, ring.root);
      rings.push({ ring, code, cell: value, field });
    } else if (field.type === "file") {
      run.append(el("span", "ui-field-file-name", field.value), el("span", "ui-field-file-size", field.size ?? ""));
      // A file's name is not its content: the cell copies nothing.
      delete value.dataset.copy;
      value.removeAttribute("aria-description");
    } else {
      run.textContent = displayValue(field);
      if (field.type === "url") run.dataset.kind = "url";
      if (field.type === "note") { run.dataset.kind = "note"; row.dataset.long = ""; }
    }
    if (!end.contains(value)) end.append(value);
    const more = el("button", "ui-field-more");
    more.type = "button";
    more.setAttribute("aria-label", `Actions for ${field.key}`);
    more.setAttribute("aria-haspopup", "menu");
    more.innerHTML = svg(ICONS.more);
    end.append(more);
    row.append(key, end);
    return row;
  };

  /**
   * Writes the live code into every one-time-code row, at a new period. A row redrawn meanwhile is skipped. The setup key is
   * read for this one code and not kept; a key that cannot be read shows a dash (quietly: the clock is not an action).
   */
  const renewCodes = (): void => {
    const now = Date.now();
    for (const { ring, code, cell, field } of rings) {
      const key = read(field, true);
      if (key === undefined) { code.textContent = spacedCode(undefined); cell.dataset.copy = ""; continue; }
      void totpCode(key, now).then((made) => {
        if (!code.isConnected) return;
        code.textContent = spacedCode(made);
        cell.dataset.copy = copyText(field, made ?? "");
        ring.sync();
      });
    }
  };

  const drawRead = (): void => {
    stopClock?.();
    stopClock = undefined;
    rings = [];
    card.replaceChildren(...fields.map(readRow));
    if (rings.length) { renewCodes(); stopClock = watchOtp(renewCodes); }
  };

  /** Repaints one row in place (a reveal): the row keeps its menu and its place. */
  const repaintRow = (id: string): void => {
    const old = card.querySelector<HTMLElement>(`[data-id="${CSS.escape(id)}"]`);
    const field = byId(id);
    if (!old || !field) return;
    rings = rings.filter((entry) => entry.field.id !== id);
    const fresh = readRow(field);
    old.replaceWith(fresh);
    if (field.type === "otp") renewCodes();
  };

  // ---- the menu of a field ---------------------------------------------------------------------------------------------

  /** The full-screen view that is open now, if any: closed at once when the item changes or the list goes away. */
  let view: FieldView | undefined;
  /**
   * Opens a full-screen view of a field. A hidden field's reveal is shared with the page (one state, not two). A one-time
   * code's setup key is revealed for that one view only: its row shows the live code, so the page has no Hide for the key,
   * and a reveal kept in `revealed` would let the next QR view skip its cover with nothing on screen to undo it (D471).
   */
  const open = (field: ItemField, mode: "large" | "qr", opener: HTMLElement, source: "pointer" | "keyboard"): void => {
    view?.close(true);
    const shared = field.type === "hidden";
    // The view's own copy of the field. A hidden value comes in only at a reveal (the page's, or the view's cover); a code's
    // setup key is read now, since the view shows its live code at once.
    const shown: ItemField = { ...field, value: "" };
    if (shared && revealed.has(field.id) && values.has(field.id)) shown.value = values.get(field.id)!;
    else if (!shared) {
      const value = read(field);
      if (value === undefined) return;
      shown.value = value;
    }
    const opened: FieldView = openFieldView({
      stage, field: shown, item, mode, opener, source,
      revealed: shared && revealed.has(field.id),
      reveal: () => {
        if (!shared) return true;
        if (!reveal(field)) return false;
        shown.value = values.get(field.id)!;
        repaintRow(field.id); options.onState(); return true;
      },
      qrText: () => qrText(shown, item),
      // The view's copy of the value goes with the view.
      onClosed: () => { shown.value = ""; if (view === opened) view = undefined; },
    });
    view = opened;
  };

  const actionsOf = (row: HTMLElement): RowAction[] => {
    const field = byId(row.dataset.id ?? "");
    if (!field || editing) return [];
    const cell = row.querySelector<HTMLElement>(".ui-kv-value")!;
    const more = row.querySelector<HTMLElement>(".ui-field-more")!;
    const list: RowAction[] = [];
    if (field.type === "file") {
      const save = options.saveFile;
      if (save) list.push({ id: "save-file", label: "Save file…", icon: ICON.save, run: () => save(field) });
    } else {
      // A code copies the code on screen (the cell's own copy text), never its setup key.
      list.push({ id: "copy", label: field.type === "otp" ? "Copy code" : "Copy", icon: ICON.copy, run: () => {
        // A hidden value is read at the press and handed to the clipboard, never kept.
        const text = field.type === "otp" ? cell.dataset.copy ?? "" : read(field);
        if (text !== undefined) void copyTextInPlace(cell, field.type === "otp" ? text : copyText({ ...field, value: text }), false);
      } });
    }
    if (field.type === "hidden") {
      const on = revealed.has(field.id);
      list.push({ id: "reveal", label: on ? "Hide" : "Reveal", icon: ICON.eye, run: () => {
        if (on) hide(field.id); else if (!reveal(field)) return;
        repaintRow(field.id); options.onState();
      } });
    }
    if (hasCharacters(field.type)) {
      list.push(
        { id: "large", label: "Show large", icon: ICON.large, run: () => open(field, "large", more, "pointer") },
        { id: "qr", label: "Show as QR", icon: ICON.qr, run: () => open(field, "qr", more, "pointer") },
      );
    }
    if (options.canEdit) list.push(
      { id: "edit", label: "Edit", icon: ICON.edit, run: () => startEdit(field.id) },
      {
        id: "delete", label: "Delete field…", icon: TRASH, danger: true,
        confirm: { title: `Delete ${field.key}?`, question: "Delete field?", shortQuestion: "Delete?", effect: `${field.key} leaves this item. The old version stays in the history.`, confirmLabel: "Delete" },
        run: () => {
          // The rest of the item is stored as it is, so every other secret is read first; one that cannot be read stops the delete.
          const rest = complete(fields.filter((entry) => entry.id !== field.id));
          if (rest) options.deleteField(rest);
        },
      },
    );
    return list;
  };

  let menu: RowMenu | undefined = attachRowMenu(root, {
    stage,
    wheel: false,
    rowAt: (target) => (editing ? undefined : target.closest<HTMLElement>(".ui-field") ?? undefined),
    actions: actionsOf,
    anchorOf: (row) => row.querySelector<HTMLElement>(".ui-field-more") ?? row,
    labelOf: (row) => row.querySelector(".ui-kv-key .ui-kv-text"),
  });
  root.addEventListener("click", (event) => {
    const more = (event.target as Element).closest<HTMLElement>(".ui-field-more");
    const row = more?.closest<HTMLElement>(".ui-field");
    if (!more || !row || editing) return;
    event.stopPropagation();
    menu?.open(row, event.detail === 0 ? "keyboard" : "pointer");
  });
  /**
   * The copy text of a hidden field's value cell, read at the press; undefined for every other cell, and null (nothing to copy,
   * say so) when the value cannot be read.
   */
  const hiddenCopyOf = (cell: HTMLElement): string | null | undefined => {
    if (!cell.classList.contains("ui-kv-value")) return undefined;
    const field = byId(cell.closest<HTMLElement>(".ui-field")?.dataset.id ?? "");
    return field?.type === "hidden" ? read(field) ?? null : undefined;
  };
  /** `list` with every secret value read, for a save of the whole item; undefined when one cannot be read. */
  const complete = (list: readonly ItemField[]): ItemField[] | undefined => {
    const out: ItemField[] = [];
    for (const field of list) {
      const value = read(field);
      if (value === undefined) return undefined;
      out.push({ ...field, value });
    }
    return out;
  };
  // The shared copy gesture of every value: a click on desktop, a double tap on touch, Enter on a focused cell.
  const copyGesture = installCopyCells(root, () => undefined, hiddenCopyOf);

  // ---- editing ---------------------------------------------------------------------------------------------------------

  /**
   * The Name field of the item, above the field rows while editing. It is made once and kept across redraws of the rows, so a
   * Reveal pressed mid-edit does not throw away what was typed; it is not a field row, so it never drags or counts as one.
   */
  const nameInput = el("input", "ui-field-input");
  const nameRow = el("div", "ui-kv-row ui-list-tint ui-item-name");
  if (options.canRename) {
    nameInput.id = `ui-item-name-${counter++}`;
    nameInput.autocomplete = "off";
    nameInput.spellcheck = false;
    nameInput.placeholder = options.namePlaceholder ?? "Name";
    nameInput.setAttribute("aria-label", "Name");
    const label = el("label", "ui-field-kind", "Name");
    label.htmlFor = nameInput.id;
    nameRow.append(label, nameInput);
  }

  /** The inputs of the rows being edited, by field id. */
  let editors = new Map<string, { name: HTMLInputElement; value: HTMLInputElement | HTMLTextAreaElement | undefined; field: ItemField }>();

  const inputFor = (field: ItemField): HTMLInputElement | HTMLTextAreaElement | undefined => {
    if (field.type === "file") return undefined;
    const input = field.type === "note" ? el("textarea", "ui-field-input") : el("input", "ui-field-input");
    if (input instanceof HTMLTextAreaElement) input.rows = 3;
    else {
      // Every secret type is masked until revealed: a hidden value and a one-time code's setup key alike (D471).
      input.type = isSecretType(field.type) ? (revealed.has(field.id) ? "text" : "password") : field.type === "url" ? "url" : field.type === "email" ? "email" : field.type === "phone" ? "tel" : field.type === "date" ? "date" : "text";
      if (field.type === "phone") input.inputMode = "tel";
      if (field.type === "email") input.inputMode = "email";
    }
    input.value = editValues.get(field.id) ?? field.value;
    input.autocomplete = "off";
    input.spellcheck = false;
    input.setAttribute("autocapitalize", "off");
    input.setAttribute("aria-label", field.type === "otp" ? `Setup key of ${field.key}` : `Value of ${field.key}`);
    input.placeholder = field.type === "otp" ? "Setup key" : field.type === "date" ? "" : "Value";
    return input;
  };

  const editRow = (field: ItemField): HTMLElement => {
    const row = el("div", "ui-kv-row ui-list-tint ui-field ui-field-edit");
    row.dataset.id = field.id;
    row.dataset.type = field.type;
    row.setAttribute("role", "listitem");
    const name = el("input", "ui-field-input ui-field-name");
    name.value = field.key;
    name.placeholder = "Field name";
    name.autocomplete = "off";
    name.spellcheck = false;
    name.setAttribute("aria-label", "Field name");
    name.setAttribute("aria-description", "Drag to move this field, or hold Alt and press the arrow keys");
    const body = el("div", "ui-field-edit-body");
    const kind = el("span", "ui-field-kind", fieldType(field.type).label);
    const header = el("div", "ui-field-edit-head");
    header.append(name, kind);
    const value = inputFor(field);
    body.append(header);
    if (value) body.append(value);
    else body.append(el("span", "ui-field-file-line", `${field.value}${field.size ? `, ${field.size}` : ""}`));
    const remove = el("button", "ui-field-delete");
    remove.type = "button";
    remove.setAttribute("aria-label", `Delete ${field.key}`);
    remove.innerHTML = svg(TRASH);
    remove.addEventListener("click", () => {
      editors.delete(field.id);
      const height = row.getBoundingClientRect().height;
      const done = (): void => { row.remove(); };
      if (matchMedia("(prefers-reduced-motion: reduce)").matches) { done(); return; }
      row.style.overflow = "hidden";
      row.animate([{ height: `${height}px`, opacity: 1 }, { height: "0px", opacity: 0, paddingBlock: "0px" }], { duration: 160, easing: EASE_OUT, fill: "forwards" }).addEventListener("finish", done, { once: true });
    });
    row.append(body, remove);
    editors.set(field.id, { name, value, field });
    installDrag(row);
    return row;
  };

  const addRow = (): HTMLElement => {
    const row = el("button", "ui-kv-row ui-list-tint ui-field-add");
    row.type = "button";
    row.innerHTML = `${svg(ICONS.plus)}<span>Add field</span>`;
    row.addEventListener("click", (event) => addField(row, event.detail === 0 ? "keyboard" : "pointer"));
    return row;
  };

  /** The distance in pixels a mouse or pen must travel before a press on a row becomes a drag, so a plain click stays a click. */
  const DRAG_SLOP = 4;
  /** How long a finger must rest on a row before it picks the row up; a finger that moves sooner is scrolling the page. */
  const HOLD_MS = 200;
  /** How far a resting finger may drift while it waits, in pixels. */
  const HOLD_DRIFT = 8;

  /**
   * Makes an edit row reorderable without a handle. A press on the field's name or on the row's empty space, then a move,
   * lifts the row: it follows the pointer and the rows it passes make room, and it lands where it was released. A press on a
   * value input or a button never starts a drag, and a click on the name with no movement still focuses it. A mouse or pen
   * lifts after a few pixels; a finger lifts after a short rest, so a swipe along the list still scrolls it. Alt with the up or
   * down arrow in any input of the row moves it by one place, the way to reorder without a pointer.
   */
  function installDrag(row: HTMLElement): void {
    /** Moves the row one place and gives the focus back to the control that had it. */
    const move = (direction: -1 | 1): void => {
      const sibling = (direction < 0 ? row.previousElementSibling : row.nextElementSibling) as HTMLElement | null;
      if (!sibling || !sibling.classList.contains("ui-field-edit")) return;
      const focused = row.ownerDocument.activeElement as HTMLElement | null;
      if (direction < 0) card.insertBefore(row, sibling); else card.insertBefore(sibling, row);
      focused?.focus({ preventScroll: true });
    };
    row.addEventListener("keydown", (event) => {
      if (!event.altKey || event.ctrlKey || event.metaKey || (event.key !== "ArrowUp" && event.key !== "ArrowDown")) return;
      event.preventDefault();
      move(event.key === "ArrowUp" ? -1 : 1);
    });
    row.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || !event.isPrimary) return;
      const target = event.target as Element;
      // The title and the empty space drag; a value, a button or the delete control keeps its own press.
      if (target.closest("button, textarea, .ui-field-input:not(.ui-field-name)")) return;
      const name = row.querySelector<HTMLInputElement>(".ui-field-name");
      const nameHadFocus = name === row.ownerDocument.activeElement;
      const touch = event.pointerType === "touch";
      const startX = event.clientX, startY = event.clientY;
      let lifted = false;
      let hold: ReturnType<typeof setTimeout> | undefined;
      const doc = row.ownerDocument;
      const rows = [...card.querySelectorAll<HTMLElement>(":scope > .ui-field-edit")];
      const from = rows.indexOf(row);
      const rects = rows.map((entry) => entry.getBoundingClientRect());
      const height = rects[from]!.height;
      let slot = from;
      const lift = (): void => {
        lifted = true;
        row.setPointerCapture(event.pointerId);
        // A title that was not being edited does not take the caret just because it was grabbed.
        if (!nameHadFocus && name === doc.activeElement) name?.blur();
        doc.getSelection()?.removeAllRanges();
        row.dataset.dragging = "";
        root.dataset.reordering = "";
      };
      const follow = (e: PointerEvent): void => {
        if (e.pointerId !== event.pointerId) return;
        if (!lifted) {
          const far = Math.hypot(e.clientX - startX, e.clientY - startY);
          if (touch) { if (far > HOLD_DRIFT) stop(); return; }
          if (far < DRAG_SLOP) return;
          lift();
        }
        const lo = rects[0]!.top - rects[from]!.top, hi = rects[rects.length - 1]!.bottom - rects[from]!.bottom;
        const dy = Math.max(lo, Math.min(hi, e.clientY - startY));
        row.style.transform = `translateY(${dy}px)`;
        const centre = rects[from]!.top + dy + height / 2;
        // The row takes the place of every row whose middle it has passed, and no more.
        const mid = (index: number): number => rects[index]!.top + rects[index]!.height / 2;
        slot = from;
        while (slot < rects.length - 1 && centre >= mid(slot + 1)) slot += 1;
        while (slot > 0 && centre <= mid(slot - 1)) slot -= 1;
        rows.forEach((entry, index) => {
          if (entry === row) return;
          const shift = index > from && index <= slot ? -height : index < from && index >= slot ? height : 0;
          entry.style.transform = shift ? `translateY(${shift}px)` : "";
        });
      };
      /** A held finger that has lifted the row must not also scroll the page. */
      const keepStill = (e: TouchEvent): void => { if (lifted && e.cancelable) e.preventDefault(); };
      /** Ends the gesture: the listeners go, and a lifted row lands in its new place. */
      function stop(): void {
        clearTimeout(hold);
        doc.removeEventListener("pointermove", follow);
        doc.removeEventListener("pointerup", stop);
        doc.removeEventListener("pointercancel", stop);
        row.removeEventListener("touchmove", keepStill);
        if (!lifted) return;
        const before = row.getBoundingClientRect();
        // The DOM takes the new order; every transform is dropped, and the dragged row settles from where the pointer left it.
        if (slot !== from) {
          // Past the last field the row goes before "Add field", which always ends the card; never after it.
          const next = rows[slot > from ? slot + 1 : slot] ?? card.querySelector<HTMLElement>(".ui-field-add");
          card.insertBefore(row, next);
        }
        for (const entry of rows) entry.style.transform = "";
        delete row.dataset.dragging;
        delete root.dataset.reordering;
        const settled = row.getBoundingClientRect();
        if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
          row.animate([{ transform: `translateY(${before.top - settled.top}px)` }, { transform: "none" }], { duration: 160, easing: EASE_OUT });
        }
      }
      doc.addEventListener("pointermove", follow);
      doc.addEventListener("pointerup", stop);
      doc.addEventListener("pointercancel", stop);
      if (touch) {
        row.addEventListener("touchmove", keepStill, { passive: false });
        hold = setTimeout(lift, HOLD_MS);
      }
    });
  }

  const drawEdit = (): void => {
    stopClock?.();
    stopClock = undefined;
    rings = [];
    editors = new Map();
    card.replaceChildren(...(options.canRename ? [nameRow] : []), ...fields.map(editRow), addRow());
  };

  /** The fields as they were when the edit began: Cancel puts them back, added rows included. */
  let beforeEdit: ItemField[] = [];

  function startEdit(focusId?: string): void {
    if (editing) return;
    // An edit stores every field, so it reads every secret first; one that cannot be read refuses the edit rather than offer
    // an empty input that would be saved over the stored value.
    const got = new Map<string, string>();
    for (const field of fields) {
      if (!lazy(field)) continue;
      const value = read(field);
      if (value === undefined) return;
      got.set(field.id, value);
    }
    editValues = got;
    editing = true;
    beforeEdit = fields.slice();
    menu?.close();
    root.dataset.editing = "";
    nameInput.value = item;
    drawEdit();
    options.onState();
    const target = focusId ? editors.get(focusId) : [...editors.values()][0];
    target?.name.focus({ preventScroll: true });
  }

  /** The edited fields in their order on screen; a field with no name keeps its type's name. */
  function edited(): ItemField[] | undefined {
    if (!editing) return undefined;
    return [...card.querySelectorAll<HTMLElement>(":scope > .ui-field-edit")].flatMap((row) => {
      const editor = editors.get(row.dataset.id ?? "");
      if (!editor) return [];
      const next: ItemField = { ...editor.field, key: editor.name.value.trim() || fieldType(editor.field.type).label };
      if (editor.value) next.value = editor.value.value;
      return [next];
    });
  }

  /** The Name field's words, trimmed; see {@link ItemFields.editedName}. */
  function editedName(): string | undefined {
    if (!editing || !options.canRename) return undefined;
    return nameInput.value.trim() || undefined;
  }

  function stopEdit(save: boolean): ItemField[] | undefined {
    if (!editing) return undefined;
    const result = save ? edited() : undefined;
    editing = false;
    delete root.dataset.editing;
    if (result) {
      // The list keeps no secret it does not show: a revealed field takes its new value, the rest go back to empty.
      // Only a hidden field keeps a reveal: a one-time code's setup key is never held here.
      for (const field of result) if (field.type === "hidden" && lazy(field) && revealed.has(field.id)) values.set(field.id, field.value);
      fields = result.map((field) => (lazy(field) ? { ...field, value: "" } : field));
      forgetStaleReveals();
    } else fields = beforeEdit;
    // The edit's copy of the old values is done with either way: a saved edit must not keep the values it replaced.
    beforeEdit = [];
    editors = new Map();
    editValues = new Map();
    drawRead();
    options.onState();
    return result;
  }

  /** The types "Add field" offers: every one, less File where the page cannot store a file. */
  const addable = (): readonly (typeof FIELD_TYPES)[number][] => FIELD_TYPES.filter((entry) => entry.type !== "file" || options.canAttachFiles);

  /** Adds a row of a type to the end, in edit mode, and focuses its name. */
  const append = (type: FieldType): void => {
    const field: ItemField = { id: newId(), key: "", type, value: "" };
    if (!editing) startEdit();
    fields = [...fields, field];
    const row = editRow(field);
    card.insertBefore(row, card.querySelector(".ui-field-add"));
    row.animate([{ opacity: 0, transform: "translateY(-4px)" }, { opacity: 1, transform: "none" }], { duration: 160, easing: EASE_OUT });
    editors.get(field.id)?.name.focus({ preventScroll: false });
  };

  /** The open "Add field" menu or sheet; like the row menu it floats over the stage, outside this list. */
  let adder: { close(how: "pointer" | "keyboard"): void } | undefined;
  /**
   * Counts "Add field" requests. The menu's code arrives a promise turn after it is asked for: a close in that gap moves
   * the count on, so the late answer draws nothing over an item that has gone.
   */
  let adderTurn = 0;
  /** Closes the "Add field" menu or sheet, including one whose code is still on its way. */
  const closeAdder = (): void => {
    adderTurn += 1;
    // Forgotten before it closes: a close without motion calls back at once, and that callback must see a close of ours,
    // not the person dismissing the menu (which would hand the focus to Add field).
    const open = adder;
    adder = undefined;
    open?.close("keyboard");
  };

  function addField(anchor: HTMLElement, source: "pointer" | "keyboard"): void {
    closeAdder();
    const turn = adderTurn;
    const current = (): boolean => turn === adderTurn && root.isConnected;
    // A phone gets the sheet from the bottom edge (nine rows are too long for a floating menu above a tab bar); a desktop gets the menu.
    if (matchMedia("(max-width: 40rem)").matches) {
      const content = el("div", "ui-field-types");
      content.setAttribute("role", "menu");
      for (const entry of addable()) {
        const button = el("button", "ui-window-menu-item has-detail");
        button.type = "button";
        button.setAttribute("role", "menuitem");
        button.innerHTML = `${svg(entry.icon)}<span></span>`;
        const text = button.querySelector("span")!;
        text.textContent = entry.label;
        text.append(el("small", "ui-window-menu-detail", entry.hint));
        button.addEventListener("click", () => { closeAdder(); append(entry.type); });
        content.append(button);
      }
      void import("./bottom-sheet").then(({ openBottomSheet }) => {
        if (!current()) return;
        const sheet = openBottomSheet({ stage, label: "Add field", content, opener: anchor, focus: content.querySelector("button") ?? undefined, source, onClosed: () => { if (adder === sheet) adder = undefined; } });
        adder = sheet;
      });
      return;
    }
    // A pick moves the focus into the new field's name; the menu's close (a fade after a pointer pick) must not take it back.
    let picked = false;
    const items: WindowMenuItem[] = addable().map((entry) => ({ id: entry.type, label: entry.label, detail: entry.hint, icon: entry.icon, run: () => { picked = true; append(entry.type); } }));
    void import("./window-menu.on-demand").then(({ openWindowMenu }) => {
      if (!current()) return;
      const popover = openWindowMenu(stage, anchor, items, source, () => {
        // Focus goes back to Add field only when the person dismissed the menu: not after a pick, not after a close of ours.
        const dismissed = adder === popover && !picked;
        if (adder === popover) adder = undefined;
        if (dismissed && anchor.isConnected) anchor.focus({ preventScroll: true });
      }, { label: "Add field", align: "start" });
      adder = popover;
    });
  }

  return {
    root,
    get editing() { return editing; },
    get hasHidden() { return hiddenOnes().length > 0; },
    get allRevealed() { const hidden = hiddenOnes(); return hidden.length > 0 && hidden.every((field) => revealed.has(field.id)); },
    set(next, meta) {
      heading.textContent = meta.heading;
      // Another item (or none, when the vaults lock): nothing revealed, no half-made edit, and no view or field menu of the
      // last item left on the screen. The menu floats over the stage, outside this list, and its actions hold the old field.
      item = meta.item;
      if (meta.key !== itemKey) {
        // The edit ends here too, and forgets its copy of the old fields and its inputs: nothing of the last item is kept.
        itemKey = meta.key; hide(); editing = false; beforeEdit = []; editors = new Map(); editValues = new Map(); delete root.dataset.editing;
        view?.close(true); menu?.close(); closeAdder();
      }
      else if (editing) return;
      // The same item, written again (by this page or another device): a field may have changed type under its reveal.
      fields = next.map((field) => ({ ...field }));
      forgetStaleReveals();
      drawRead();
    },
    setRevealed(on) {
      // Hide forgets every reveal, not only the hidden fields listed now: nothing stays revealed that the page cannot show.
      if (on) { for (const field of hiddenOnes()) if (!revealed.has(field.id) && !reveal(field)) break; } else hide();
      if (editing) drawEdit(); else drawRead();
    },
    startEdit,
    edited,
    editedName,
    stopEdit,
    addField,
    dispose() {
      document.removeEventListener("visibilitychange", onHidden);
      view?.close(true);
      stopClock?.();
      copyGesture();
      menu?.dispose();
      menu = undefined;
      closeAdder();
      // Nothing of the item outlives the list: the closure forgets its fields, its codes' rings and what was revealed.
      beforeEdit = [];
      editors = new Map();
      fields = [];
      rings = [];
      hide();
      editValues = new Map();
      item = "";
      stopClock = undefined;
      root.remove();
    },
  };
}
