/** A shared single-choice dropdown for options that need styled labels. */
import { openAnchoredPopover } from "./anchored-popover";

/** One choice of a select; `fontFamily` draws its label in that face, `note` is a short plain word shown after the label in the list (not on the trigger). */
export interface SelectOption {
  id: string;
  label: string;
  fontFamily?: string;
  note?: string;
}

/** Builds a labelled trigger and a keyboard-accessible listbox using the shared overlay. */
export function createSelect(options: {
  label: string;
  stage: HTMLElement;
  choices: readonly SelectOption[];
  value: string;
  onChange(id: string): void;
  onOpen?(): void;
  /** Wraps the trigger in an inset-card row with its visible label. */
  inline?: boolean;
}) {
  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "ui-select";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  const value = document.createElement("span");
  const chevron = document.createElement("span");
  chevron.className = "ui-select-chevron";
  chevron.setAttribute("aria-hidden", "true");
  chevron.innerHTML = '<svg viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg>';
  trigger.append(value, chevron);
  let selected = options.value;
  let menu: ReturnType<typeof openAnchoredPopover> | undefined;
  /** Synchronises the trigger when the value also changes elsewhere. */
  const set = (id: string): void => {
    const choice = options.choices.find(item => item.id === id) ?? options.choices[0];
    if (!choice) return;
    selected = choice.id;
    value.textContent = choice.label;
    value.style.fontFamily = choice.fontFamily ?? "";
    trigger.setAttribute("aria-label", `${options.label}: ${choice.label}`);
  };
  set(selected);

  const open = (source: "pointer" | "keyboard", direction = 0): void => {
    if (menu) { menu.close(); return; }
    options.onOpen?.();
    const bounds = trigger.getBoundingClientRect();
    const viewportBottom = window.visualViewport?.height ?? window.innerHeight;
    const above = viewportBottom - bounds.bottom < Math.min(bounds.top, 320);
    const current = openAnchoredPopover({ stage: options.stage, anchor: trigger, label: options.label,
      className: "ui-select-list", align: "end", maxWidth: 320, ...(above ? { side: "above" } : {}),
    }, () => { if (menu === current) menu = undefined; });
    menu = current;
    const { root } = current;
    root.setAttribute("role", "listbox");
    const scroll = document.createElement("div");
    scroll.className = "ui-select-options";
    scroll.setAttribute("role", "presentation");
    root.append(scroll);
    const rows = options.choices.map(choice => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "ui-select-option";
      row.setAttribute("role", "option");
      row.setAttribute("aria-selected", String(choice.id === selected));
      row.style.fontFamily = choice.fontFamily ?? "";
      if (choice.note) {
        const name = document.createElement("span");
        name.textContent = choice.label;
        const note = document.createElement("span");
        note.className = "ui-select-note";
        note.textContent = choice.note;
        row.append(name, note);
      } else row.textContent = choice.label;
      row.tabIndex = -1;
      row.addEventListener("click", () => {
        set(choice.id);
        current.close();
        trigger.focus({ preventScroll: true });
        options.onChange(choice.id);
      });
      scroll.append(row);
      return row;
    });
    current.place();
    const focus = (index: number): void => {
      const row = rows[Math.max(0, Math.min(rows.length - 1, index))];
      if (!row) return;
      rows.forEach(item => { item.tabIndex = item === row ? 0 : -1; });
      row.focus({ preventScroll: true });
      row.scrollIntoView({ block: "nearest" });
    };
    const index = Math.max(0, options.choices.findIndex(choice => choice.id === selected));
    focus(index + direction);
    root.addEventListener("keydown", event => {
      const here = rows.indexOf(document.activeElement as HTMLButtonElement);
      if (event.key === "Tab") { current.close(); trigger.focus({ preventScroll: true }); return; }
      const next = event.key === "ArrowDown" ? here + 1 : event.key === "ArrowUp" ? here - 1
        : event.key === "Home" ? 0 : event.key === "End" ? rows.length - 1 : undefined;
      if (next !== undefined) {
        event.preventDefault();
        focus(next);
      }
    });
    if (source === "pointer") rows[index]?.scrollIntoView({ block: "nearest" });
  };
  trigger.addEventListener("click", event => open(event.detail ? "pointer" : "keyboard"));
  trigger.addEventListener("keydown", event => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    open("keyboard", event.key === "ArrowDown" ? 1 : -1);
  });

  let root: HTMLElement = trigger;
  if (options.inline) {
    root = document.createElement("div");
    root.className = "ui-select-row";
    const label = document.createElement("span");
    label.className = "ui-select-label";
    label.textContent = options.label;
    root.append(label, trigger);
  }
  return { root, trigger, set, dispose: () => { menu?.close(); root.remove(); } };
}
