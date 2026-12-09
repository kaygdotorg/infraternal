// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The accent picker: "From theme", a short row of swatches and a custom colour, with a plain contrast report against
 * the page and card surfaces of the review themes. The chosen swatch, or the Custom pill for a colour of the person's own, is marked by
 * one ring drawn in the accent itself, so the ring shows the colour that was chosen (TASTE: one selection cue).
 *
 * Carried over from the structured canvas study (J1472) so both the web mockups and a later product setting draw the
 * same control. It only draws and reports: the caller applies and stores the colour.
 */
import { THEMES } from "./themes";
import { glassColours } from "./glass-rules.on-demand";

/** The swatches offered besides the theme's own accent. */
const SWATCHES = [
  ["Blue", "#527cda"], ["Teal", "#008686"], ["Green", "#46813b"],
  ["Amber", "#a36a18"], ["Rose", "#ac5278"],
] as const;
/** A colour as the browser's picker writes it. */
const COLOUR = /^#[0-9a-f]{6}$/i;
/** The lowest contrast an interface cue needs against what is next to it (WCAG 2.2, non-text contrast). */
const MIN_CONTRAST = 3;

/** True for a value `createAccentPicker` can store; anything else means "From theme". */
export const isAccent = (value: string): boolean => COLOUR.test(value);

/** Builds the picker. `value` is "" for the theme's own accent; `onChange` runs only on a person's choice. */
export function createAccentPicker(value: string, onChange: (colour: string) => void): HTMLElement & { setValue(colour: string): void } {
  let chosen = isAccent(value) ? value.toLowerCase() : "";
  const row = document.createElement("fieldset");
  row.className = "ui-accent";
  const legend = document.createElement("legend");
  legend.textContent = "Accent";
  const options = document.createElement("div");
  options.className = "ui-accent-options";
  const status = document.createElement("small");
  status.className = "ui-accent-check";
  status.setAttribute("role", "status");
  const customLabel = document.createElement("label");
  customLabel.className = "ui-accent-custom";
  customLabel.textContent = "Custom";
  const custom = document.createElement("input");
  custom.type = "color";
  custom.setAttribute("aria-label", "Custom accent colour");
  customLabel.append(custom);
  const buttons = [["From theme", ""] as const, ...SWATCHES].map(([name, colour]) => {
    const button = document.createElement("button");
    button.type = "button";
    if (colour) {
      button.className = "ui-accent-swatch";
      button.style.setProperty("--swatch", colour);
      button.setAttribute("aria-label", name);
      button.dataset.tip = name;
    } else { button.className = "ui-accent-theme"; button.textContent = name; }
    button.addEventListener("click", () => choose(colour));
    options.append(button);
    return { button, colour };
  });
  options.append(customLabel);
  row.append(legend, options, status);
  const update = (): void => {
    for (const { button, colour } of buttons) button.setAttribute("aria-pressed", String(colour === chosen));
    // A colour that is none of the swatches came from the custom field: its pill carries the one ring instead.
    customLabel.toggleAttribute("data-pressed", Boolean(chosen) && !buttons.some(({ colour }) => colour === chosen));
    custom.value = chosen || THEMES.ink!.accent;
    const ratios = [THEMES.ink!, THEMES.paper!].map((theme) => ({
      name: theme.name,
      ratio: Math.min(glassColours.contrast(chosen || theme.accent, theme.bg), glassColours.contrast(chosen || theme.accent, glassColours.cardSurface(theme))),
    }));
    const low = ratios.some(({ ratio }) => ratio < MIN_CONTRAST);
    status.toggleAttribute("data-low-contrast", low);
    status.textContent = low
      ? `Hard to see in ${ratios.filter(({ ratio }) => ratio < MIN_CONTRAST).map(({ name }) => name).join(" and ")}. Pick a stronger colour.`
      : "";
  };
  const choose = (colour: string): void => { chosen = colour; update(); onChange(chosen); };
  custom.addEventListener("input", () => choose(custom.value));
  update();
  return Object.assign(row, {
    /** Applies a saved colour without sending another edit. */
    setValue(colour: string) {
      const next = isAccent(colour) ? colour.toLowerCase() : "";
      if (chosen === next) return;
      chosen = next;
      update();
    },
  });
}
