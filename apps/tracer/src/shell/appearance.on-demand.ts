// SPDX-License-Identifier: AGPL-3.0-only
/** Applies display preferences for the app shell's lifetime. */
import { isAccent } from "../../../../packages/ui/src/accent-picker";
import { DEFAULT_TERMINAL_FONT_ID, fontById, INTERFACE_WEIGHTS_ATTR, uiWeights, type MonoFont } from "../../../../packages/ui/src/fonts";
import { loadUiFont, uiFontStack } from "../../../../packages/ui/src/ui-fonts";
import { glassColours } from "../../../../packages/ui/src/glass-rules.on-demand";
import { THEMES } from "../../../../packages/ui/src/themes";
import { DEFAULT_SHELL_APPEARANCE, lookBridge, themeStore } from "../canvas/themes/controller";

/** Shared row slots whose text can be a number with optional units. */
const NUMBER_SLOTS = ".ui-grouped-trailing, .ui-kv-text, .ui-inbox-count, .ui-slider-value";
/** Names containing digits keep the interface font. */
const NUMERIC_VALUE = /^(?:(?:Today|Yesterday)\s+)?:?\d[\d.,:/]*\s?(?:%|°|ms|s|min|h|days?|B|KiB|MiB|GiB)?$/;

/** Shell typography roles and their approved defaults. Terminal fonts live in the account theme. */
export const ROLES = [
  { id: "interface", label: "Interface", property: "--font-ui", standard: DEFAULT_SHELL_APPEARANCE.interface },
  { id: "terminal", label: "Terminal", property: "", standard: DEFAULT_TERMINAL_FONT_ID },
  { id: "headings", label: "Headings", property: "--sh-heading-font", standard: DEFAULT_SHELL_APPEARANCE.headings },
  { id: "numbers", label: "Numbers", property: "--sh-number-font", standard: DEFAULT_SHELL_APPEARANCE.numbers },
] as const;

/** Marks numeric values when shared rows change. The observer only visits changed nodes. */
function watchNumbers(stage: HTMLElement): () => void {
  /** Gives the numbers font to a slot only while its whole value is numeric. */
  const mark = (slot: Element): void => {
    slot.toggleAttribute("data-num", NUMERIC_VALUE.test(slot.textContent?.trim() ?? ""));
  };
  for (const slot of stage.querySelectorAll(NUMBER_SLOTS)) mark(slot);
  const observer = new MutationObserver((changes) => {
    for (const { target, addedNodes } of changes) {
      const container = (target instanceof Element ? target : target.parentElement)?.closest(NUMBER_SLOTS);
      if (container) mark(container);
      for (const node of addedNodes) {
        if (!(node instanceof Element)) continue;
        if (node.matches(NUMBER_SLOTS)) mark(node);
        for (const slot of node.querySelectorAll(NUMBER_SLOTS)) mark(slot);
      }
    }
  });
  observer.observe(stage, { childList: true, characterData: true, subtree: true });
  return () => {
    observer.disconnect();
    for (const slot of stage.querySelectorAll("[data-num]")) slot.removeAttribute("data-num");
  };
}

/**
 * The four text-weight tokens every shell text role reads. The page outside the shell takes them from the account's terminal
 * font (applyFontVars in main.ts); inside the shell they come from the interface font, see {@link interfaceWeights}.
 */
const WEIGHT_TOKENS = ["--fw-secondary", "--fw-body", "--fw-label", "--fw-title"] as const;

/**
 * The weight tokens for the interface font. Each family has its own weights (fonts.ts, `uiWeights`), so the shell's text must
 * take the weights of the family it is drawn in. They came from the terminal font before, which only matched while both fonts
 * were Maple Mono NF: with Cascadia Code as the terminal default every shell row, label and title fell 100 lighter (#691).
 */
function interfaceWeights(font: MonoFont): [(typeof WEIGHT_TOKENS)[number], string][] {
  const weights = uiWeights(font);
  return [["--fw-secondary", String(weights.secondary)], ["--fw-body", String(weights.body)], ["--fw-label", String(weights.label)], ["--fw-title", String(weights.title)]];
}

/** Applies the shell's display preferences on mount and when the user changes them. */
export function mountShellAppearance(stage: HTMLElement): () => void {
  const rootStyle = document.documentElement.style;
  // What the shell overwrites on the root, kept so leaving the shell puts the page's own values back.
  const fontStyles = [...ROLES.flatMap(({ property }) => property ? [property] : []), ...WEIGHT_TOKENS].map((property) => [property, rootStyle.getPropertyValue(property)] as const);
  // The interface font owns the weights while the shell is mounted: a terminal font picked or previewed meanwhile changes only its family.
  document.documentElement.setAttribute(INTERFACE_WEIGHTS_ATTR, "");
  const store = themeStore();
  const look = lookBridge();
  /** Takes the person's accent off the root: every surface draws the theme's accent again. */
  const clearAccent = (): void => {
    document.documentElement.removeAttribute("data-accent-user");
    for (const name of ["--accent-user", "--accent-user-soft", "--accent-user-fg"]) rootStyle.removeProperty(name);
  };
  /**
   * Puts the person's accent everywhere the accent is drawn (owner, 2026-12-08: "make sure accent colour is the same throughout!").
   * It is repaired to 4.5:1 over the theme's page colour and written once, on the root, as `--accent-user` (and its soft fill and text
   * colour) with `data-accent-user`. The style sheet (styles.css, "The person's accent") then makes every element's `--accent` that
   * colour, so a window, a floating card or a popover that sets its own `--accent` from the theme (the glass and gradient answers)
   * cannot bring the theme's accent back. Without a choice of their own, nothing is written and each surface keeps the theme's.
   */
  const applyAccent = (): void => {
    const accent = look?.shellAppearance().accent ?? DEFAULT_SHELL_APPEARANCE.accent;
    const theme = THEMES[store?.selected().colors ?? "ink"] ?? THEMES.ink!;
    if (isAccent(accent)) {
      const colour = glassColours.repair(accent, theme.bg, 4.5);
      const text = glassColours.contrast(colour, "#000000") >= 4.5 ? "#000000" : "#ffffff";
      rootStyle.setProperty("--accent-user", colour);
      rootStyle.setProperty("--accent-user-soft", `color-mix(in oklab, ${colour} 16%, transparent)`);
      rootStyle.setProperty("--accent-user-fg", text);
      document.documentElement.setAttribute("data-accent-user", "");
    } else clearAccent();
  };
  /** Applies a saved font using the same stack and font loader as the product. */
  const apply = (): void => {
    for (const { id, property, standard } of ROLES) {
      if (id === "terminal") continue;
      const font = fontById(look?.shellAppearance()[id]) ?? fontById(standard)!;
      void loadUiFont(font).catch(() => undefined);
      rootStyle.setProperty(property, uiFontStack(font));
      if (id === "interface") for (const [token, weight] of interfaceWeights(font)) rootStyle.setProperty(token, weight);
    }
    applyAccent();
  };
  const stopNumbers = watchNumbers(stage);
  apply();
  const offTheme = store?.onChange(applyAccent);
  const offAppearance = look?.onShellAppearance(apply);
  return () => {
    offAppearance?.();
    offTheme?.();
    stopNumbers();
    for (const [property, value] of fontStyles) {
      if (value) rootStyle.setProperty(property, value);
      else rootStyle.removeProperty(property);
    }
    document.documentElement.removeAttribute(INTERFACE_WEIGHTS_ATTR);
    clearAccent();
  };
}
