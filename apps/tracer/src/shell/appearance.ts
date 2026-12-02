// SPDX-License-Identifier: AGPL-3.0-only
/** Applies display preferences for the app shell's lifetime. */
import { isAccent } from "../../../../packages/ui/src/accent-picker";
import { fontById, loadFont, uiFontStack } from "../../../../packages/ui/src/fonts";
import { readLocal } from "../../../../packages/ui/src/local-pref";
import { contrast, repair } from "../../../../packages/ui/src/theme-audit";
import { THEMES } from "../../../../packages/ui/src/themes";
import { themeStore } from "../canvas/themes/controller";

/** Shared row slots whose text can be a number with optional units. */
const NUMBER_SLOTS = ".ui-grouped-trailing, .ui-kv-text, .ui-inbox-count, .ui-slider-value";
/** Names containing digits keep the interface font. */
const NUMERIC_VALUE = /^(?:(?:Today|Yesterday)\s+)?:?\d[\d.,:/]*\s?(?:%|°|ms|s|min|h|days?|B|KiB|MiB|GiB)?$/;

/** Shell typography roles and their approved defaults. Terminal fonts live in the account theme. */
export const ROLES = [
  { id: "interface", label: "Interface", property: "--font-ui", standard: "maple-mono-nf" },
  { id: "terminal", label: "Terminal", property: "", standard: "maple-mono-nf" },
  { id: "headings", label: "Headings", property: "--sh-heading-font", standard: "victor-mono" },
  { id: "numbers", label: "Numbers", property: "--sh-number-font", standard: "departure-mono" },
] as const;

/** Device-specific preferences are kept apart from the shared terminal theme. */
export const appearanceKey = (id: string): string => `tracer.shell.appearance.${id}`;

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
  /** Repairs the selected accent over the shell's plain surface. Its glass surfaces use the theme solver. */
  const applyAccent = (): void => {
    const accent = readLocal(appearanceKey("accent")) ?? "";
    const theme = THEMES[store?.selected().colors ?? "ink"] ?? THEMES.ink!;
    if (isAccent(accent)) {
      const colour = repair(accent, theme.bg, 4.5);
      const text = contrast(colour, "#000000") >= 4.5 ? "#000000" : "#ffffff";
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
      if (!property) continue;
      const font = fontById(readLocal(appearanceKey(id))) ?? fontById(standard)!;
      void loadFont(font).catch(() => undefined);
      rootStyle.setProperty(property, uiFontStack(font));
    }
    applyAccent();
  };
  const stopNumbers = watchNumbers(stage);
  apply();
  const offTheme = store?.onChange(applyAccent);
  stage.addEventListener("tracer:shell-appearance", apply);
  return () => {
    stage.removeEventListener("tracer:shell-appearance", apply);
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
