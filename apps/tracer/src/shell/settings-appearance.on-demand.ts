// SPDX-License-Identifier: AGPL-3.0-only
/** The Presets section and the app shell's approved accent and font controls, on top of the shared theme editor. */
import { createAccentPicker } from "../../../../packages/ui/src/accent-picker";
import { fontById, fontStack, loadFont, type MonoFont } from "../../../../packages/ui/src/fonts";
import { loadUiFont, uiFontStack } from "../../../../packages/ui/src/ui-fonts";
import { createInsetGroup } from "../../../../packages/ui/src/inset-group";
import { createSelect } from "../../../../packages/ui/src/select";
import { createSettingRow } from "../../../../packages/ui/src/setting-row";
import { SETTING_DEFS } from "../canvas/settings-rows/definitions.on-demand";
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
  const def = SETTING_DEFS["ligatures"]!;
  const ligatures = createSettingRow({
    id: def.id, title: def.title, explain: def.explain, spec: def.spec, value: look.ligatures(), layout: "inline",
    onSave: (value) => { look.setLigatures(value === true); },
  });
  // Inline, like the font rows: the label on the left, the switch on the right. Its help sits in the card's footer, as in the other settings cards.
  ligatures.root.classList.add("ui-list-tint");
  const catalog = FONT_IDS.map(fontById).filter((font): font is MonoFont => Boolean(font));
  const selects = ROLES.map(({ id, label, standard }) => {
    const current = id === "terminal" ? store.selected().font : look.shellAppearance()[id];
    const other = !catalog.some((font) => font.id === current) ? fontById(current) : undefined;
    const choices = other ? [other, ...catalog] : catalog;
    const select = createSelect({
      label, stage, value: current ?? standard, inline: true,
      choices: choices.map((font) => ({
        // No ligature tag on a row: the Ligatures switch under the Terminal picker is the one place ligatures show up (owner, 2026-12-08, #691).
        id: font.id, label: font.label, fontFamily: id === "terminal" ? fontStack(font) : uiFontStack(font),
      })),
      onOpen: () => { for (const font of choices) void (id === "terminal" ? loadFont : loadUiFont)(font).catch(() => undefined); },
      onChange: (value) => {
        if (id === "terminal") store.edit({ font: value });
        else look.setShellAppearance(id, value);
      },
    });
    select.root.classList.add("ui-list-tint");
    fonts.card.append(select.root);
    // Ligatures belong to the terminal font, so their switch sits directly under that picker (D472, J1959). It is the account's look
    // setting (J1854); the shared definition supplies its title, help and default.
    if (id === "terminal") fonts.card.append(ligatures.root);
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
  // The switch stays usable for every font: it is the account's setting and still applies after a later font change. When the chosen
  // terminal font has no ligatures the footer says so, so the switch never looks like it does something it cannot (#691).
  const noLigatures = document.createElement("span");
  noLigatures.className = "sh-no-ligatures";
  const showNoLigatures = (): void => {
    const font = fontById(store.selected().font);
    noLigatures.hidden = !font || font.ligatures === true;
    noLigatures.textContent = font ? ` ${font.label} has none, so this changes nothing until you pick a font that has them.` : "";
  };
  showNoLigatures();
  const offLigatures = store.onChange(() => { ligatures.set(look.ligatures()); showNoLigatures(); });
  if (ligatures.note) {
    const footer = document.createElement("div");
    footer.className = "ui-row-card-note";
    ligatures.note.firstChild?.after(noLigatures);
    footer.append(ligatures.note);
    fonts.root.append(footer);
  }
  pane.append(accent.root, fonts.root);
  return () => {
    off();
    offAppearance();
    offLigatures();
    ligatures.dispose();
    for (const { select } of selects) select.dispose();
    accent.root.remove();
    fonts.root.remove();
    presets.remove();
    stopEditor();
  };
}
