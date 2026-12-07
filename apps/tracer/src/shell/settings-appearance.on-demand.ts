// SPDX-License-Identifier: AGPL-3.0-only
/** The Presets section and the app shell's approved accent and font controls, on top of the shared theme editor. */
import { createAccentPicker } from "../../../../packages/ui/src/accent-picker";
import { fontById, fontStack, loadFont, type MonoFont } from "../../../../packages/ui/src/fonts";
import { loadUiFont, uiFontStack } from "../../../../packages/ui/src/ui-fonts";
import { createInsetGroup } from "../../../../packages/ui/src/inset-group";
import { createSelect } from "../../../../packages/ui/src/select";
import { heading } from "../../../../packages/ui/src/settings-panels";
import { lookBridge, themeStore } from "../canvas/themes/controller";
import { renderThemeEditor } from "../canvas/themes/editor.on-demand";
import { ROLES } from "./appearance.on-demand";

/** The same monospace choices are offered for each role. */
const FONT_IDS = [
  "maple-mono-nf", "departure-mono", "openmono", "victor-mono", "martian-mono", "geist-mono", "jetbrains-mono", "commit-mono",
  "monaspace-neon", "ibm-plex-mono", "fira-code", "source-code-pro", "cascadia-code", "intel-one-mono", "iosevka",
];

/** Reuses the full editor and adds one shared inset group with four font selectors. */
export function mountShellThemeEditor(pane: HTMLElement, stage: HTMLElement): () => void {
  const stopEditor = renderThemeEditor(pane, false, true);
  // The page, its tab and its window are named Appearance, so the strip of cards names its own section (owner, 2026-12-06).
  const presets = heading("Presets");
  presets.dataset.settingsAnchor = "presets";
  pane.prepend(presets);
  const store = themeStore();
  const look = lookBridge();
  if (!store || !look) return () => { presets.remove(); stopEditor(); };
  const accent = createInsetGroup();
  accent.root.dataset.settingsAnchor = "accent";
  accent.root.prepend(heading("Accent colour"));
  const picker = createAccentPicker(look.shellAppearance().accent, (colour) => look.setShellAppearance("accent", colour));
  accent.card.append(picker);
  const fonts = createInsetGroup();
  fonts.root.dataset.settingsAnchor = "fonts";
  fonts.root.prepend(heading("Fonts"));
  const catalog = FONT_IDS.map(fontById).filter((font): font is MonoFont => Boolean(font));
  const selects = ROLES.map(({ id, label, standard }) => {
    const current = id === "terminal" ? store.selected().font : look.shellAppearance()[id];
    const other = !catalog.some((font) => font.id === current) ? fontById(current) : undefined;
    const choices = other ? [other, ...catalog] : catalog;
    const select = createSelect({
      label, stage, value: current ?? standard, inline: true,
      choices: choices.map((font) => ({
        id: font.id, label: font.label, fontFamily: id === "terminal" ? fontStack(font) : uiFontStack(font),
        // Only the terminal's list says which fonts have coding ligatures: they matter there and nowhere else (#691).
        ...(id === "terminal" && font.ligatures ? { note: "ligatures" } : {}),
      })),
      onOpen: () => { for (const font of choices) void (id === "terminal" ? loadFont : loadUiFont)(font).catch(() => undefined); },
      onChange: (value) => {
        if (id === "terminal") store.edit({ font: value });
        else look.setShellAppearance(id, value);
      },
    });
    select.root.classList.add("ui-list-tint");
    fonts.card.append(select.root);
    return { id, select };
  });
  const off = store.onChange(() => selects.find(({ id }) => id === "terminal")?.select.set(store.selected().font));
  /** Keeps controls in separate Settings windows in step with the same preference. */
  const sync = (): void => {
    const saved = look.shellAppearance();
    picker.setValue(saved.accent);
    for (const { id, select } of selects) if (id !== "terminal") select.set(saved[id]);
  };
  const offAppearance = look.onShellAppearance(sync);
  pane.append(accent.root, fonts.root);
  return () => {
    off();
    offAppearance();
    for (const { select } of selects) select.dispose();
    accent.root.remove();
    fonts.root.remove();
    presets.remove();
    stopEditor();
  };
}
