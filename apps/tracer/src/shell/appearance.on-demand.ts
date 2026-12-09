// SPDX-License-Identifier: AGPL-3.0-only
/** Applies display preferences for the app shell's lifetime. */
import { isAccent } from "../../../../packages/ui/src/accent-picker";
import { DEFAULT_TERMINAL_FONT_ID, fontById } from "../../../../packages/ui/src/fonts";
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

/** Applies the shell's display preferences on mount and when the user changes them. */
export function mountShellAppearance(stage: HTMLElement): () => void {
  const rootStyle = document.documentElement.style;
  const fontStyles = ROLES.flatMap(({ property }) => property ? [[property, rootStyle.getPropertyValue(property)] as const] : []);
  const store = themeStore();
  const look = lookBridge();
  /** Repairs the selected accent over the shell's plain surface. Its glass surfaces use the theme solver. */
  const applyAccent = (): void => {
    const accent = look?.shellAppearance().accent ?? DEFAULT_SHELL_APPEARANCE.accent;
    const theme = THEMES[store?.selected().colors ?? "ink"] ?? THEMES.ink!;
    if (isAccent(accent)) {
      const colour = glassColours.repair(accent, theme.bg, 4.5);
      const text = glassColours.contrast(colour, "#000000") >= 4.5 ? "#000000" : "#ffffff";
      stage.style.setProperty("--accent", colour);
      stage.style.setProperty("--accent-soft", `color-mix(in oklab, ${colour} 16%, transparent)`);
      stage.style.setProperty("--accent-fg", text);
    } else {
      stage.style.removeProperty("--accent");
      stage.style.removeProperty("--accent-soft");
      stage.style.removeProperty("--accent-fg");
    }
  };
  /** Applies a saved font using the same stack and font loader as the product. */
  const apply = (): void => {
    for (const { id, property, standard } of ROLES) {
      if (id === "terminal") continue;
      const font = fontById(look?.shellAppearance()[id]) ?? fontById(standard)!;
      void loadUiFont(font).catch(() => undefined);
      rootStyle.setProperty(property, uiFontStack(font));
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
    stage.style.removeProperty("--accent");
    stage.style.removeProperty("--accent-soft");
    stage.style.removeProperty("--accent-fg");
  };
}
