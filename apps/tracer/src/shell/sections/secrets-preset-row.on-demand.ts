// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Settings, Secrets, Unlock: "How often to unlock" on this device (#830, D503, docs/design/secrets-unlock-presets.md
 * "The one setting", "The names" and "The loosening confirmation").
 *
 * One shared setting row with the shared segmented control (`packages/ui/src/setting-row.ts`): Relaxed, Balanced,
 * Careful, and under it the one-line promise of the selected preset. On a phone the lines say "phone", never "computer".
 *
 * - Asking more often applies at once, with no question.
 * - Asking less often is refused at once on the web: the control keeps the stored preset and one line under the row says
 *   asking less often needs the infraternal app on a phone or computer, or the browser extension. No passkey public key
 *   reaches a tab, so a tap here could not be proved (`secrets-preset-loosen.ts`, P2-1 ruling (b)), and the row offers no
 *   confirmation that could not do anything. The row leaves out the controller's question, which is what refuses it.
 * - A preset that could not be read shows Careful with one line saying why, and nothing is written until the person picks.
 *
 * The control shows the stored value only: the row is drawn after the store has answered, so it never flashes the default
 * before Careful. What a pick does, and in which order, is the DOM-free controller's (`secrets-preset-control.ts`); this
 * module only draws. Loaded on demand with the window (D188).
 */
import { createSettingRow, type SettingRow } from "../../../../../packages/ui/src/setting-row";
import { SETTING_DEFS } from "../../canvas/settings-rows/definitions.on-demand";
import { isPreset, type UnlockPreset } from "./secrets-preset";
import { FALLBACK_LINES, createPresetControl } from "./secrets-preset-control";
import { createPresetChanger, type PresetChanger } from "./secrets-preset-loosen";
import type { VaultSource } from "./secrets-source";

/** True on a phone: a touch screen whose short side is phone sized, in either orientation. */
function onPhone(): boolean {
  return matchMedia("(hover: none) and (pointer: coarse)").matches && Math.min(screen.width, screen.height) < 600;
}

/** The one-line promise of each preset, from the paper's "The names", with "phone" on a phone. */
export function presetLine(preset: UnlockPreset, phone = onPhone()): string {
  const device = phone ? "phone" : "computer";
  if (preset === "relaxed") return `Asks the least. Good for a ${device} only you use.`;
  if (preset === "balanced") return "Asks now and then. Good for most people.";
  return `Asks every time you fill. Good for shared ${device}s and travel.`;
}

/**
 * Draws the row in `pane` for this device and returns the way to take it down. `secrets` says whether Secrets is unlocked
 * in this tab; `changer` is for tests.
 */
export function mountSecretsPreset(pane: HTMLElement, secrets: VaultSource, changer?: PresetChanger): () => void {
  const presets = changer ?? createPresetChanger({ unlocked: () => secrets.status() === "ready" });
  const def = SETTING_DEFS["secrets-unlock"]!;
  const list = document.createElement("div");
  list.className = "ui-setting-list";
  /**
   * One quiet line for what the control cannot say: a fail-closed Careful or a change that did not happen. It is the shared
   * setting row's own note and help line (`.ui-setting-note`, `.ui-setting-explain`), so it is set exactly like the help
   * line above it and reads as the row's note, not a paragraph of the page (owner screenshots, #830).
   */
  const note = document.createElement("div");
  note.className = "ui-setting-note";
  note.hidden = true;
  const notice = document.createElement("span");
  notice.className = "ui-setting-explain";
  notice.setAttribute("role", "status");
  note.append(notice);
  pane.append(list, note);

  let gone = false;
  let row: SettingRow | undefined;
  const control = createPresetControl({
    set: (preset) => row?.set(preset),
    say: (line) => { notice.textContent = line ?? ""; note.hidden = line === undefined; },
  }, presets);

  void control.load().then((reading) => {
    if (gone) return;
    row = createSettingRow({
      id: def.id,
      title: def.title,
      explain: presetLine(reading.preset),
      explainFor: (value) => isPreset(value) ? presetLine(value) : "",
      spec: def.spec,
      value: reading.preset,
      onSave: control.save,
    });
    list.append(row.root);
    if (reading.fallback) { notice.textContent = FALLBACK_LINES[reading.fallback]; note.hidden = false; }
  });

  return () => {
    gone = true;
    control.dispose();
    row?.dispose();
    list.remove();
    note.remove();
  };
}
