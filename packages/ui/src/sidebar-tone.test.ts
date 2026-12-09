// SPDX-License-Identifier: AGPL-3.0-only
/** The sidebar's second tone (J1960, D488): every text step keeps WCAG AA on it in every theme, and Ink and Paper get the approved soft tones. */
import { describe, expect, test } from "bun:test";
import { contrastRatio, hexToOklab } from "./color";
import { SIDEBAR_TEXT_FLOOR, THEMES, sidebarTone } from "./themes";

describe("sidebarTone", () => {
  for (const [id, theme] of Object.entries(THEMES)) {
    test(`${id}: text, quiet text and the quietest text pass AA on the tone`, () => {
      const tone = sidebarTone(theme);
      for (const [role, colour] of [["fg", theme.fg], ["fg-2", theme.fg2], ["fg-3", theme.fg3]] as const) {
        expect(contrastRatio(colour, tone), `${id} ${role} on ${tone}`).toBeGreaterThanOrEqual(SIDEBAR_TEXT_FLOOR);
      }
    });
    test(`${id}: the tone stays within one step of the page`, () => {
      const tone = sidebarTone(theme);
      expect(Math.abs(hexToOklab(tone)[0] - hexToOklab(theme.bg)[0])).toBeLessThanOrEqual(0.025 + 0.003);
    });
  }
  test("the approved soft tones: Ink #121316 and Paper #fefefc (D488)", () => {
    expect(sidebarTone(THEMES.ink!)).toBe("#121316");
    expect(sidebarTone(THEMES.paper!)).toBe("#fefefc");
  });
  test("a theme that has room gets a visible second tone", () => {
    const room = Object.values(THEMES).filter((theme) => sidebarTone(theme) !== theme.bg);
    expect(room.length).toBeGreaterThanOrEqual(24);
  });
});
