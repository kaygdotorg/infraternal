// SPDX-License-Identifier: AGPL-3.0-only
/**
 * One setting as a row (issue #304): its name and value with a Reset that appears only when the value is not the default.
 * Ungrouped settings keep the explanatory copy and allowed range below the control. Grouped settings use one inline row and
 * return that copy as a note to place below the card.
 *
 *   Connection keys
 *   How often every machine swaps the keys that encrypt mesh traffic (WireGuard).
 *   [ 7 d ] (↺)
 *   Default 7 d · allowed 1 to 30 days
 *
 * Switch and choice rows omit the "Default …" caption by default because their options already speak for themselves (TASTE §4, #598).
 *
 * The default layout stays stacked because an ungrouped setting can be in a narrow pane. A shared grouped card opts into
 * the inline layout after its card has established a useful row width.
 *
 * The value control depends on the kind (`setting-value.ts`): a **typed** value (a duration, a count, a text) is a text field
 * in the setting's own unit; a **choice** is the shared segmented control; a **switch** is the shared switch. Only a typed
 * value can be wrong. Enter or leaving the field saves a valid value; a value that is out of range or not understood is
 * **refused inline**: the field turns to the danger colour, one plain sentence appears under the row saying what is allowed
 * and what is still in use, and nothing is saved. Escape, or Reset, puts the saved value back. A refusal slides in (height and
 * opacity, interruptible) and is read out to assistive technology. A choice and a switch save as soon as they are changed.
 *
 * Reset is an icon button with the shared warm tooltip ("Reset to 7 d", taken from its aria-label). It keeps its place when
 * it is not needed (it fades), so the control never moves when the value changes.
 *
 * Quiet by TASTE: no ring from the mouse (the shared focus-ring helper owns rings), no border change on selection, the
 * "found" highlight (⌘K jumped here) is a faint fill that fades, never an outline. Text is crisp at rest: nothing here
 * leaves a transform or will-change behind.
 */
import { createCapsuleTabs, type CapsuleTabs } from "./capsule-tabs";
import { enhanceSwitch, type UiSwitch } from "./switch";
import { captionFor, defaultValue, formatValue, isTyped, parseValue, type SettingValue, type ValueSpec } from "./setting-value";

/** The same value labels and defaults used by both a row and its Search entry. */
export const settingDisplay = { defaultValue, formatValue };

/** What a setting row needs: its id, plain title and help, the rules for its value, where it starts and what happens on a save. */
export interface SettingRowOptions {
  id: string;
  title: string;
  /** One line, plain words. */
  explain: string;
  /**
   * The help line for a value, when it says what the selected option means (a choice of presets). The line follows the value
   * on screen, saved or put in by `set`; `explain` is only the first paint's fallback.
   */
  explainFor?(value: SettingValue): string;
  spec: ValueSpec;
  /** The saved value to start from; the default when absent. */
  value?: SettingValue;
  /**
   * Whether the line "Default … · allowed …" is shown under the control. Typed settings (duration, number, text) default
   * to `true` so their allowed range stays visible; switch and choice rows default to `false` so captions like
   * "Default On", "Default System" and "Default Mine" do not add noise (TASTE §4, #211, #598).
   */
  caption?: boolean;
  /** Keeps the label and value control on one row and exposes help/range as `note` for placement below a grouped card. */
  layout?: "inline";
  /**
   * With `layout: "inline"`, `"inside"` keeps the help under the title inside the row: title and help on the left, the control on
   * the right, centred on them. When the row is too narrow for that, the control stays on the title's line and the help runs the
   * whole width under both: a control is never put below its help (owner, 2026-12-08). The range caption still goes in `note`.
   * A switch row that is not inline takes this layout by itself (see `createSettingRow`). From J1752c's shared row (6b0a8cf71).
   */
  help?: "inside";
  /**
   * The control is drawn but cannot change right now, for a reason outside the row (the host it acts on is offline). The row's
   * help must say why: a control that looks dead without a reason is a bug (TASTE "No control looks dead without a reason").
   * Switch rows only; `setDisabled` changes it later.
   */
  disabled?: boolean;
  /**
   * Called with a valid new value after it is saved. A store that can say no (a server) returns a promise: when it resolves to a
   * sentence, or fails, the row puts the previous value back and shows the sentence as a refusal, so the screen never keeps a
   * value that was not stored.
   */
  onSave?(value: SettingValue): void | Promise<string | void>;
}

/** A setting row on screen: its element, its value, and the ways to put a stored value in, highlight it and let it go. */
export interface SettingRow {
  readonly root: HTMLElement;
  /** Help and range for an inline row; the caller places this below the shared card. */
  readonly note?: HTMLElement;
  value(): SettingValue;
  /** Puts a value that came from the store on screen (not a save): a row is drawn before a server has answered. */
  set(value: SettingValue): void;
  /**
   * Takes the first stored value when the store answers a row that was drawn with its default. A slow store never wipes
   * what the person did: after they saved a value the answer is dropped, and while they have an unsaved draft in the
   * field the answer becomes the saved value without repainting the field, so Escape then shows the real stored value.
   * Returns whether the stored value was taken.
   */
  load(value: SettingValue): boolean;
  /** Quiet highlight that fades: how ⌘K shows which row it jumped to. */
  found(): void;
  /** Lets a switch row's control change again, or stops it (see `SettingRowOptions.disabled`). Other kinds ignore it. */
  setDisabled(disabled: boolean): void;
  dispose(): void;
}

/** The narrowest the words beside a control may be, in `em` of the row, before a help-inside row runs its help under both. */
const HELP_COLUMN_EM = 14;

/**
 * Fits an inline row to its width. A plain inline row stacks its control under its label only when the two cannot fit across the
 * card. A help-inside row never does that: when the words beside the control would be narrower than {@link HELP_COLUMN_EM}, it
 * marks itself `data-stacked`, which keeps the control on the title's line and runs the help under both (styles.css).
 */
function fitInlineRow(root: HTMLElement): () => void {
  const title = root.querySelector<HTMLElement>(".ui-setting-title")!;
  const control = root.querySelector<HTMLElement>(".ui-setting-control")!;
  const inside = root.dataset.help === "inside";
  const fit = (): void => {
    if (!root.isConnected) return;
    root.removeAttribute("data-stacked");
    const style = getComputedStyle(root);
    const inset = (Number.parseFloat(style.paddingInlineStart) || 0) + (Number.parseFloat(style.paddingInlineEnd) || 0);
    const gap = Number.parseFloat(style.columnGap) || 0;
    const available = root.clientWidth - inset;
    const words = inside ? HELP_COLUMN_EM * (Number.parseFloat(style.fontSize) || 16) : title.scrollWidth;
    const needsStack = words + gap + control.scrollWidth > available + 1;
    root.toggleAttribute("data-stacked", needsStack);
  };
  const observer = new ResizeObserver(fit);
  observer.observe(root);
  observer.observe(title);
  observer.observe(control);
  fit();
  void document.fonts?.ready.then(fit);
  return () => observer.disconnect();
}

/** Counter-clockwise arrow: back to the default. */
export const RESET_ICON = '<path d="M4.5 12a7.5 7.5 0 1 0 2.4-5.5"/><path d="M4.5 4.5v4h4"/>';

/**
 * The event that asks a row on screen to show its "found" highlight. A page that reaches a row only through the DOM (a deep link
 * that lands on a row drawn by another module) dispatches it on the row's root instead of holding the row's handle.
 */
export const SETTING_FOUND_EVENT = "ui-setting-found";

/** Gives each row its own element ids, so its label and help can be read out with its field. */
let serial = 0;

/** Builds a setting row with its control and Reset; inline rows return their help and range for a note below the card. */
export function createSettingRow(options: SettingRowOptions): SettingRow {
  const { spec } = options;
  const n = ++serial;
  let saved: SettingValue = options.value ?? defaultValue(spec);
  const root = document.createElement("div");
  root.className = "ui-setting";
  root.dataset.setting = options.id;
  root.dataset.kind = spec.kind;
  root.innerHTML = `
    <div class="ui-setting-names">
      <label class="ui-setting-title" id="ui-setting-${n}-title"></label>
      <span class="ui-setting-explain" id="ui-setting-${n}-explain"></span>
      <span class="ui-setting-caption"></span>
    </div>
    <div class="ui-setting-control">
      <button type="button" class="ui-setting-reset" data-shown="false" inert><svg viewBox="0 0 24 24" aria-hidden="true">${RESET_ICON}</svg></button>
    </div>
    <div class="ui-setting-refusal" aria-hidden="true"><div><p id="ui-setting-${n}-refusal" role="status"></p></div></div>`;
  const q = <T extends HTMLElement>(selector: string): T => root.querySelector<T>(selector)!;
  q(".ui-setting-title").textContent = options.title;
  const explain = q<HTMLElement>(".ui-setting-explain");
  explain.textContent = options.explain;
  const caption = q<HTMLElement>(".ui-setting-caption");
  if (options.caption ?? isTyped(spec)) caption.textContent = captionFor(spec);
  else caption.remove();
  let note: HTMLElement | undefined;
  // A switch is small, so a switch row always has its help beside the switch rather than the switch under its help (owner, 2026-12-08:
  // "look at how row descriptions look when on a narrower layout"). Typed and choice rows keep the stacked layout unless asked.
  const inline = options.layout === "inline" || spec.kind === "switch";
  const inside = options.help === "inside" || (options.layout !== "inline" && spec.kind === "switch");
  if (inline) {
    root.dataset.layout = "inline";
    note = document.createElement("div");
    note.className = "ui-setting-note";
    if (inside) root.dataset.help = "inside";
    else note.append(explain);
    if (caption.parentElement) note.append(caption);
  }
  const reset = q<HTMLButtonElement>(".ui-setting-reset");
  const control = q<HTMLElement>(".ui-setting-control");
  const refusal = q<HTMLElement>(".ui-setting-refusal");
  const refusalText = q<HTMLElement>(".ui-setting-refusal p");
  const defaultText = formatValue(spec, defaultValue(spec));
  reset.setAttribute("aria-label", `Reset to ${defaultText}`);

  const cleanups: Array<() => void> = [];
  /** The control puts `value` on screen without saving it. */
  let paintControl: (value: SettingValue) => void;
  let input: HTMLInputElement | undefined;
  /** The switch's checkbox, for `setDisabled`; undefined for every other kind. */
  let switchBox: HTMLInputElement | undefined;

  const paintReset = (): void => {
    const changed = saved !== defaultValue(spec);
    reset.dataset.shown = String(changed);
    reset.toggleAttribute("inert", !changed);
  };
  const refuse = (message: string | undefined): void => {
    root.toggleAttribute("data-invalid", message !== undefined);
    input?.setAttribute("aria-invalid", String(message !== undefined));
    refusal.setAttribute("aria-hidden", String(message === undefined));
    // The text stays while it slides away, so the row does not collapse on an empty box.
    if (message !== undefined) refusalText.textContent = message;
  };
  const show = (): void => {
    paintControl(saved);
    if (options.explainFor) explain.textContent = options.explainFor(saved);
    refuse(undefined);
    paintReset();
  };
  /** True once the person saved a value (typed and committed, picked, switched or reset): a late `load` must not undo it. */
  let savedByPerson = false;
  /** True while the field holds text the person typed that is not the saved value, or a refused value. */
  let drafting = (): boolean => false;
  const save = (value: SettingValue): void => {
    savedByPerson = true;
    const before = saved;
    saved = value;
    show();
    const outcome = options.onSave?.(saved);
    if (!(outcome instanceof Promise)) return;
    const undo = (message: string): void => {
      if (saved !== value) return;
      saved = before;
      paintControl(saved);
      if (options.explainFor) explain.textContent = options.explainFor(saved);
      paintReset();
      refuse(message);
    };
    outcome.then((message) => { if (typeof message === "string") undo(message); }, () => undo("Couldn't save this setting. Keeping the previous value."));
  };

  if (isTyped(spec)) {
    input = document.createElement("input");
    input.className = "ui-setting-input ui-setting-field";
    input.id = `ui-setting-${n}`;
    input.type = "text";
    input.inputMode = spec.kind === "text" ? "text" : "numeric";
    input.autocomplete = "off";
    input.setAttribute("autocapitalize", "none");
    input.spellcheck = false;
    input.setAttribute("aria-describedby", `ui-setting-${n}-explain ui-setting-${n}-refusal`);
    q<HTMLLabelElement>(".ui-setting-title").htmlFor = input.id;
    control.prepend(input);
    const field = input;
    paintControl = (value) => { field.value = formatValue(spec, value); };
    drafting = () => field.value !== formatValue(spec, saved) || root.hasAttribute("data-invalid");
    const commit = (): void => {
      const parsed = parseValue(spec, field.value, saved);
      if (!parsed.ok) { refuse(parsed.message); return; }
      save(parsed.value);
    };
    // Typing shows a refusal as soon as the text cannot be a valid value, without saving; a valid draft clears it.
    const onInput = (): void => { const parsed = parseValue(spec, field.value, saved); refuse(parsed.ok ? undefined : parsed.message); };
    const onKey = (event: KeyboardEvent): void => {
      if (event.key === "Enter") { event.preventDefault(); commit(); }
      else if (event.key === "Escape" && (field.value !== formatValue(spec, saved) || root.hasAttribute("data-invalid"))) { event.stopPropagation(); show(); }
    };
    // Leaving the field with a valid draft saves it; with a refused one, the refusal stays until the person fixes it or presses Escape.
    const onBlur = (): void => { const parsed = parseValue(spec, field.value, saved); if (parsed.ok && parsed.value !== saved) commit(); else if (parsed.ok) show(); };
    const onFocus = (): void => field.select();
    field.addEventListener("input", onInput);
    field.addEventListener("keydown", onKey);
    field.addEventListener("blur", onBlur);
    field.addEventListener("focus", onFocus);
    cleanups.push(() => { field.removeEventListener("input", onInput); field.removeEventListener("keydown", onKey); field.removeEventListener("blur", onBlur); field.removeEventListener("focus", onFocus); });
  } else if (spec.kind === "choice") {
    const tabs: CapsuleTabs = createCapsuleTabs(spec.options.map((o) => ({ id: o.id, label: o.label })), String(saved), (id) => save(id), options.title);
    tabs.root.classList.add("ui-setting-field");
    control.prepend(tabs.root);
    paintControl = (value) => tabs.select(String(value), true);
    cleanups.push(() => tabs.dispose());
  } else {
    const label = document.createElement("label");
    label.className = "ui-setting-field ui-setting-switch";
    label.innerHTML = '<input type="checkbox">';
    const box = label.querySelector<HTMLInputElement>("input")!;
    box.setAttribute("aria-label", options.title);
    box.setAttribute("aria-describedby", `ui-setting-${n}-explain`);
    const toggle: UiSwitch = enhanceSwitch(box);
    box.disabled = options.disabled === true;
    switchBox = box;
    control.prepend(label);
    paintControl = (value) => toggle.set(value === true);
    const onChange = (): void => save(box.checked);
    box.addEventListener("change", onChange);
    cleanups.push(() => { box.removeEventListener("change", onChange); toggle.dispose(); });
  }

  const onReset = (): void => save(defaultValue(spec));
  reset.addEventListener("click", onReset);
  show();
  const stopFit = inline ? fitInlineRow(root) : undefined;

  let foundTimer = 0;
  /** Restarts the fading fill; both `found()` and `SETTING_FOUND_EVENT` land here. */
  const found = (): void => {
    root.removeAttribute("data-found");
    void root.offsetWidth; // restart the fade when ⌘K jumps to the same row twice
    root.setAttribute("data-found", "");
    window.clearTimeout(foundTimer);
    foundTimer = window.setTimeout(() => root.removeAttribute("data-found"), 1800);
  };
  root.addEventListener(SETTING_FOUND_EVENT, found);
  cleanups.push(() => root.removeEventListener(SETTING_FOUND_EVENT, found));
  return {
    root,
    ...(note?.childElementCount ? { note } : {}),
    value: () => saved,
    set(value) { saved = value; show(); },
    load(value) {
      if (savedByPerson) return false;
      if (!drafting()) { saved = value; show(); return true; }
      // Keep the person's draft on screen; only the saved value, its explanation and the reset button follow the store.
      saved = value;
      if (options.explainFor) explain.textContent = options.explainFor(saved);
      paintReset();
      return true;
    },
    found,
    setDisabled(disabled) { if (switchBox) switchBox.disabled = disabled; },
    dispose() {
      window.clearTimeout(foundTimer);
      stopFit?.();
      for (const stop of cleanups) stop();
      reset.removeEventListener("click", onReset);
      root.remove();
      note?.remove();
    },
  };
}
