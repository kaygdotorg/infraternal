// SPDX-License-Identifier: AGPL-3.0-only
/** D365 is a gate: every text colour in every scheme passes, and palette repair only moves lightness. */
import { expect, test } from "bun:test";
import { hexToOklab, oklabToHex } from "./color";
import { docsThemeCss } from "./docs-theme";
import { glassFills, glassFor, glassRoles, themedBackdrop } from "./glass-rules.on-demand";
import { hexToRgb, worstRatio } from "./glass-contrast";
import { DEFAULT_CARD, glassTint } from "./themes";
import { auditTheme, cardSurface, contrast, luminance, repair, rolesOf } from "./theme-audit";
import { THEMES } from "./themes";
import { gradientsFor, sampleGradientBackdrop, toned } from "../../../apps/tracer/src/canvas/themes/gradients";

/** The rounded Oklab blend the shared secondary-text token asks the browser to paint. */
const oklabMix = (foreground: string, background: string, foregroundWeight: number): string => {
  const fg = hexToOklab(foreground), bg = hexToOklab(background);
  return oklabToHex(fg.map((value, index) => value * foregroundWeight + bg[index]! * (1 - foregroundWeight)) as [number, number, number]);
};

/** The sRGB result of a translucent foreground fill painted over one theme surface. */
const compositeHex = (foreground: string, background: string, alpha: number): string => {
  const channels = [1, 3, 5].map((index) => Math.round(parseInt(foreground.slice(index, index + 2), 16) * alpha + parseInt(background.slice(index, index + 2), 16) * (1 - alpha)));
  return `#${channels.map((channel) => channel.toString(16).padStart(2, "0")).join("")}`;
};

test("every colour scheme passes the D365 contrast audit", () => {
  for (const [id, theme] of Object.entries(THEMES)) {
    expect(auditTheme(theme).map((f) => `${f.role} ${f.colour} ${f.ratio.toFixed(2)}<${f.need}`), id).toEqual([]);
  }
});

test("the built-in gradient sampler covers each recipe and its rendered endpoints", () => {
  const theme = THEMES.paper!;
  const gradients = gradientsFor(theme);
  expect(gradients.map(({ id }) => id).sort()).toEqual(["aurora", "dusk", "ember", "haze", "horizon", "lagoon", "meadow", "orchid", "sunrise"]);
  const aurora = sampleGradientBackdrop(theme, "aurora", 100);
  expect(aurora.find(({ xPercent, yPercent }) => xPercent === 15 && yPercent === 20)?.colour).toBe(toned(theme, theme.accent));
  const horizon = sampleGradientBackdrop(theme, "horizon", 100);
  expect(horizon[0]?.colour).toBe(theme.bg);
  expect(horizon.at(-1)?.colour).toBe(toned(theme, theme.accent));
});

test("every text role reaches its D365 contrast line at the worst sampled point of every built-in gradient", () => {
  const failures: string[] = [];
  for (const [id, theme] of Object.entries(THEMES)) {
    for (const { id: gradientId } of gradientsFor(theme)) {
      const samples = sampleGradientBackdrop(theme, gradientId);
      const backgrounds = samples.map((sample) => ({ sample, luminance: luminance(sample.colour) }));
      for (const { role, colour: foreground, need } of rolesOf(theme)) {
        const foregroundLuminance = luminance(foreground);
        let worst = { ratio: Number.POSITIVE_INFINITY, colour: "", xPercent: 0, yPercent: 0 };
        for (const { sample, luminance: backgroundLuminance } of backgrounds) {
          const high = Math.max(foregroundLuminance, backgroundLuminance), low = Math.min(foregroundLuminance, backgroundLuminance);
          const ratio = (high + 0.05) / (low + 0.05);
          if (ratio < worst.ratio) worst = { ratio, colour: sample.colour, xPercent: sample.xPercent, yPercent: sample.yPercent };
        }
        if (worst.ratio < need) failures.push(`${id}: ${role} ${foreground} over ${gradientId} at ${worst.xPercent}%,${worst.yPercent}% ${worst.colour} ${worst.ratio.toFixed(2)}<${need}`);
      }
    }
  }
  expect({ count: failures.length, examples: failures.slice(0, 8) }).toEqual({ count: 0, examples: [] });
  // Every scheme x gradient x role x sample point is scored: about 2 s alone, over 12 s when the gate runs many files at once.
}, 60_000);

test("every text token reaches 4.5:1 on its theme surface, and primary text keeps 7:1", () => {
  const failures: string[] = [];
  for (const [id, theme] of Object.entries(THEMES)) {
    const surfaces = [theme.bg, cardSurface(theme)];
    for (const [role, colour, need] of [
      ["fg", theme.fg, 7], ["fg2", theme.fg2, 4.5], ["fg3", theme.fg3, 4.5],
      ["accent", theme.accent, 4.5], ["ok", theme.ok, 4.5], ["danger", theme.ansi[1], 4.5], ["warn", theme.ansi[3], 4.5],
    ] as const) {
      for (const surface of surfaces) {
        const ratio = contrast(colour, surface);
        if (ratio < need) failures.push(`${id}: ${role} ${colour} on ${surface} ${ratio.toFixed(2)}<${need}`);
      }
    }
    for (const [table, colours] of [["ansi", theme.ansi], ["bright", theme.bright]] as const) {
      for (const [slot, colour] of colours.entries()) {
        const ratio = contrast(colour, theme.bg);
        if (ratio < 4.5) failures.push(`${id}: ${table} ${slot} ${colour} on ${theme.bg} ${ratio.toFixed(2)}<4.5`);
      }
    }
  }
  expect(failures).toEqual([]);
});

test("shared secondary and disabled text tokens pass on page, card, and default glass surfaces", () => {
  const report: string[] = [];
  const addRatio = (theme: string, surface: string, role: string, ratio: number): void => {
    report.push(`${theme} | ${surface} | ${role} | ${ratio.toFixed(2)}:1`);
  };
  for (const [id, theme] of Object.entries(THEMES)) {
    const surfaces = [["page", theme.bg], ["card", cardSurface(theme)]] as const;
    const secondary = oklabMix(theme.fg, theme.bg, 0.8);
    const disabledFill = oklabMix(theme.fg, theme.bg, 0.12);
    for (const [surfaceName, surface] of surfaces) {
      const secondaryRatio = contrast(secondary, surface);
      expect(secondaryRatio, `${id}: --ui-text-secondary on ${surface}`).toBeGreaterThanOrEqual(4.5);
      if (id === "ink" || id === "paper") addRatio(id, `${surfaceName} ${surface}`, "secondary token", secondaryRatio);
      // These surfaces carry Settings and docs text, not terminal ANSI slots. The theme audit above keeps the terminal palette's own line.
      for (const { role, colour, need } of rolesOf(theme).filter(({ role }) => !role.startsWith("ansi ") && !role.startsWith("bright "))) {
        const ratio = contrast(colour, surface);
        expect(ratio, `${id}: ${role} on ${surface}`).toBeGreaterThanOrEqual(need);
        if (id === "ink" || id === "paper") addRatio(id, `${surfaceName} ${surface}`, role, ratio);
      }
      const secondaryFill = compositeHex(theme.fg, surface, 0.06);
      // The shared button pair uses `--fg` for this label, so measure that rendered token over its 6% fill.
      const secondaryButtonRatio = contrast(theme.fg, secondaryFill);
      expect(secondaryButtonRatio, `${id}: secondary button text on its 6% fill over ${surface}`).toBeGreaterThanOrEqual(4.5);
      if (id === "ink" || id === "paper") addRatio(id, `${surfaceName} button fill ${secondaryFill}`, "secondary button label", secondaryButtonRatio);
    }
    const disabledRatio = contrast(theme.fg, disabledFill);
    expect(disabledRatio, `${id}: disabled text on its shared 12% fill`).toBeGreaterThanOrEqual(4.5);
    if (id === "ink" || id === "paper") addRatio(id, `disabled fill ${disabledFill}`, "disabled label", disabledRatio);
  }
  for (const id of ["ink", "paper"] as const) {
    const theme = THEMES[id]!;
    const glass = glassFor(theme, DEFAULT_CARD);
    const backdrop = themedBackdrop(theme);
    const disabledFill = oklabMix(glass.colours.fg!, theme.bg, 0.12);
    const disabledRatio = contrast(glass.colours.fg!, disabledFill);
    expect(disabledRatio, `${id}: disabled text on glass`).toBeGreaterThanOrEqual(4.5);
    addRatio(id, "disabled button fill over glass", "disabled label", disabledRatio);
    for (const { role, need = 4.5 } of glassRoles(theme)) {
      // The disabled button's 11% foreground wash is the same fill state as `chip` in glassFills.
      const colour = glass.colours[role]!;
      const ratio = worstRatio(colour, hexToRgb(glassTint(theme)), glass.alpha, backdrop, glassFills(theme));
      expect(ratio, `${id}: ${role} glass token`).toBeGreaterThanOrEqual(need);
      addRatio(id, "glass over themed backdrop and control fills", role, ratio);
    }
    expect(glass.solid, `${id}: the default docs header stays translucent`).toBe(false);
    expect(backdrop.dark).toBeDefined();
  }
  console.log(`J1434 WCAG contrast ratios\nTheme | surface | text role | ratio\n${report.join("\n")}`);
});

test("the standalone docs sheet carries the shared Ink and Paper text and glass tokens", () => {
  const css = docsThemeCss();
  for (const id of ["ink", "paper"] as const) {
    const theme = THEMES[id]!;
    const glass = glassFor(theme, DEFAULT_CARD);
    expect(css).toContain(`--bg: ${theme.bg}`);
    expect(css).toContain(`--fg: ${theme.fg}`);
    expect(css).toContain(`--fg-2: ${theme.fg2}`);
    expect(css).toContain(`--fg-3: ${theme.fg3}`);
    expect(css).toContain(`--docs-glass-fg-2: ${glass.colours.fg2}`);
    expect(css).toContain(`--docs-glass-secondary: ${glass.colours.secondary}`);
    expect(css).toContain("--ui-text-secondary: color-mix(in oklab, var(--fg) 80%, var(--bg))");
    expect(glass.solid, `${id}: docs keeps its default header glass`).toBe(false);
    expect(glass.alpha).toBeGreaterThan(0.5);
  }
});

test("every scheme has the eight ANSI colours twice, #rrggbb everywhere, and a name that is its own", () => {
  const names = new Set<string>();
  for (const [id, theme] of Object.entries(THEMES)) {
    expect(theme.ansi, id).toHaveLength(8);
    expect(theme.bright, id).toHaveLength(8);
    for (const c of [theme.bg, theme.fg, theme.fg2, theme.fg3, theme.accent, theme.ok, ...theme.ansi, ...theme.bright]) expect(c, id).toMatch(/^#[0-9a-f]{6}$/);
    expect(names.has(theme.name), `${id}: ${theme.name} is listed twice`).toBe(false);
    names.add(theme.name);
  }
});

test("the repair reaches the ratio by lightness alone: hue and chroma stay, and a colour that passes is left alone", () => {
  expect(repair("#ffffff", "#000000", 7)).toBe("#ffffff");
  const fixed = repair("#839496", "#002b36", 7);
  expect(contrast(fixed, "#002b36")).toBeGreaterThanOrEqual(7);
  const [, a0, b0] = hexToOklab("#839496"), [, a1, b1] = hexToOklab(fixed);
  expect(Math.hypot(a1 - a0, b1 - b0)).toBeLessThan(0.02);
  // Against a light background the colour moves darker.
  expect(hexToOklab(repair("#98c379", "#fafafa", 4.5))[0]).toBeLessThan(hexToOklab("#98c379")[0]);
});
