// SPDX-License-Identifier: AGPL-3.0-only
/** The Themes editor and the app shell's approved accent and font controls. */
import { createAccentPicker } from "../../../../packages/ui/src/accent-picker";
import { fontById, fontStack, loadFont, uiFontStack, type MonoFont } from "../../../../packages/ui/src/fonts";
import { createInsetGroup } from "../../../../packages/ui/src/inset-group";
import { readLocal, writeLocal } from "../../../../packages/ui/src/local-pref";
import { createSelect } from "../../../../packages/ui/src/select";
import { heading } from "../../../../packages/ui/src/settings-panels";
import { themeStore } from "../canvas/themes/controller";
import { renderThemeEditor } from "../canvas/themes/editor.on-demand";
import { appearanceKey, ROLES } from "./appearance";

/** The same monospace choices are offered for each role. */
const FONT_IDS = [
  "maple-mono-nf", "departure-mono", "victor-mono", "martian-mono", "geist-mono", "jetbrains-mono", "commit-mono",
  "monaspace-neon", "ibm-plex-mono", "fira-code", "source-code-pro", "cascadia-code", "intel-one-mono", "iosevka",
];

/** Reuses the full editor and adds one shared inset group with four font selectors. */
export function mountShellThemeEditor(pane: HTMLElement, stage: HTMLElement): () => void {
  const stopEditor = renderThemeEditor(pane, false);
  const store = themeStore();
  if (!store) return stopEditor;
  /** Notifies the shell after a local control changes a display preference. */
  const changed = (): void => { stage.dispatchEvent(new Event("tracer:shell-appearance")); };
  const accent = createInsetGroup();
  accent.root.dataset.settingsAnchor = "accent";
  accent.root.prepend(heading("Accent colour"));
  accent.card.append(createAccentPicker(readLocal(appearanceKey("accent")) ?? "", (colour) => {
    writeLocal(appearanceKey("accent"), colour);
    changed();
  }));
  const fonts = createInsetGroup();
  fonts.root.dataset.settingsAnchor = "fonts";
  fonts.root.prepend(heading("Fonts"));
  const catalog = FONT_IDS.map(fontById).filter((font): font is MonoFont => Boolean(font));
  const selects = ROLES.map(({ id, label, standard }) => {
    const current = id === "terminal" ? store.selected().font : readLocal(appearanceKey(id));
    const other = id === "terminal" && !catalog.some((font) => font.id === current) ? fontById(current) : undefined;
    const choices = other ? [other, ...catalog] : catalog;
    const select = createSelect({
      label, stage, value: current ?? standard, inline: true,
      choices: choices.map((font) => ({ id: font.id, label: font.label, fontFamily: id === "terminal" ? fontStack(font) : uiFontStack(font) })),
      onOpen: () => { for (const font of choices) void loadFont(font).catch(() => undefined); },
      onChange: (value) => {
        if (id === "terminal") store.edit({ font: value });
        else { writeLocal(appearanceKey(id), value); changed(); }
      },
    });
    select.root.classList.add("ui-list-tint");
    fonts.card.append(select.root);
    return { id, select };
  });
  const off = store.onChange(() => selects.find(({ id }) => id === "terminal")?.select.set(store.selected().font));
  /** Keeps controls in separate Settings windows in step with the same preference. */
  const sync = (): void => {
    for (const { id, select } of selects) {
      if (id === "terminal") continue;
      const value = readLocal(appearanceKey(id)) ?? ROLES.find((role) => role.id === id)!.standard;
      select.set(value);
    }
  };
  stage.addEventListener("tracer:shell-appearance", sync);
  pane.append(accent.root, fonts.root);
  return () => {
    off();
    stage.removeEventListener("tracer:shell-appearance", sync);
    for (const { select } of selects) select.dispose();
    accent.root.remove();
    fonts.root.remove();
    stopEditor();
  };
}
