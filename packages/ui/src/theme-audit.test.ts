// SPDX-License-Identifier: AGPL-3.0-only
/** D365 is a gate: every text colour in every scheme passes, and palette repair only moves lightness. */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { hexToOklab, oklabToHex } from "./color";
import { docsThemeCss } from "./docs-theme";
import { glassFills, glassFor, glassRoles, themedBackdrop } from "./glass-rules.on-demand";
import { hexToRgb, worstRatio } from "./glass-contrast";
import { DEFAULT_CARD, glassTint } from "./themes";
import { auditTheme, cardSurface, contrast, repair, rolesOf } from "./theme-audit";
import { THEMES } from "./themes";
import { gradientGlass, isTerminalRole } from "../../../apps/tracer/src/canvas/themes/gradient-glass";
import { gradientsFor, horizonBase, solidsFor, sampleGradientBackdrop, toned } from "../../../apps/tracer/src/canvas/themes/gradients";
import { modernPaletteOklab } from "./backdrop-colours";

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
  expect(gradients.map(({ id }) => id).sort()).toEqual(["aurora", "dusk", "dust", "ember", "halo", "haze", "horizon", "lagoon", "lava", "marble", "meadow", "mesh", "orchid", "ribbon", "silk", "smoke", "sunrise", "whirl"]);
  const aurora = sampleGradientBackdrop(theme, "aurora", 100);
  expect(aurora.find(({ xPercent, yPercent }) => xPercent === 15 && yPercent === 20)?.colour).toBe(toned(theme, theme.accent));
  const horizon = sampleGradientBackdrop(theme, "horizon", 100);
  expect(horizon[0]?.colour).toBe(horizonBase(theme));
  expect(horizon.at(-1)?.colour).toBe(toned(theme, theme.accent));
});

test("J1574 OKLab Mesh and Silk backgrounds raise light themes to L >= 0.90 and keep all four text roles >= 4.5:1", () => {
  const failures: string[] = [];
  for (const [id, theme] of Object.entries(THEMES)) {
    const pal = modernPaletteOklab(theme);
    if (!theme.dark) {
      if (pal.deepBase[0] < 0.9) failures.push(`${id}: deepBase L=${pal.deepBase[0].toFixed(3)} < 0.90`);
      for (const [i, stop] of pal.derived.entries()) {
        if (stop[0] < 0.9) failures.push(`${id}: derived[${i}] L=${stop[0].toFixed(3)} < 0.90`);
      }
    }
    for (const kind of ["mesh", "silk", "marble", "whirl", "dust", "lava", "ribbon", "smoke", "halo"] as const) {
      const samples = sampleGradientBackdrop(theme, kind, 16);
      for (const tint of [50, 75]) {
        const glass = gradientGlass(theme, kind, tint)!;
        const alpha = glass.window.alpha;
        for (const role of ["fg", "fg2", "accent", "ok"] as const) {
          const textColour = glass.window.colours[role]!;
          let worst = Infinity;
          for (const sample of samples) {
            const surface = compositeHex(theme.bg, sample.colour, alpha);
            worst = Math.min(worst, contrast(textColour, surface));
          }
          if (worst < 4.5) failures.push(`${id} ${kind} ${tint}%: ${role} worst ${worst.toFixed(2)} < 4.5`);
        }
      }
    }
  }
  expect(failures).toEqual([]);
}, 60_000);


// Each scheme solves the same exhaustive set of gradients and tints within its own Bun deadline.
test.each(Object.entries(THEMES))("Medium gradients keep glass and meet D365 in %s", (id, theme) => {
  const failures: string[] = [];
  const windowTint = hexToRgb(theme.bg);
  const overlayTint = hexToRgb(glassTint(theme));
  const fills = glassFills(theme);
  const windowRoles = [...rolesOf(theme), { role: "secondary", need: 4.5 }];
  const overlayRoles = glassRoles(theme);
  let windowWorst = Infinity, overlayWorst = Infinity, low = 100, high = 0;
  for (const { id: gradient } of gradientsFor(theme)) {
    for (const tint of [50, 75]) {
      const glass = gradientGlass(theme, gradient, tint)!;
      if (glass.window.alpha >= 1 || glass.overlay.alpha >= 1) failures.push(`${id} ${gradient} ${tint}: opaque material`);
      for (const { role, need } of windowRoles) {
        const colour = glass.window.colours[role]!;
        const plain = worstRatio(colour, windowTint, glass.window.alpha, glass.range);
        if (plain < need) failures.push(`${id} ${gradient} ${tint}: window ${role} ${plain.toFixed(3)} < ${need}`);
        const ratio = isTerminalRole(role) ? plain : worstRatio(colour, windowTint, glass.window.alpha, glass.range, fills);
        windowWorst = Math.min(windowWorst, ratio);
        if (ratio < 4.5) failures.push(`${id} ${gradient} ${tint}: filled window ${role} ${ratio.toFixed(3)} < 4.5`);
      }
      for (const { role } of overlayRoles) {
        const ratio = worstRatio(glass.overlay.colours[role]!, overlayTint, glass.overlay.alpha, glass.range, fills);
        overlayWorst = Math.min(overlayWorst, ratio);
        if (ratio < 4.5) failures.push(`${id} ${gradient} ${tint}: overlay ${role} ${ratio.toFixed(3)} < 4.5`);
      }
      low = Math.min(low, glass.window.alpha);
      high = Math.max(high, glass.window.alpha);
    }
  }
  console.log(`${id} Medium gradients: window ${windowWorst.toFixed(3)}, overlay ${overlayWorst.toFixed(3)}, tint ${Math.round(low * 100)}–${Math.round(high * 100)}%`);
  expect(failures).toEqual([]);
}, 60_000);

/**
 * An extra solid background (a hue of the palette, or the person's own colour) under a see-through look is one backdrop colour: the window's text must
 * keep 4.5:1 over the scheme's colour blended with it (D365, #323). Before the solver took solids, 227 of these combinations fell under 4.5:1 (worst 3.81).
 */
test.each(Object.entries(THEMES))("see-through looks over a solid colour keep fg, fg-2 and fg-3 at 4.5:1 in %s", (id, theme) => {
  const failures: string[] = [];
  const solids = [...solidsFor(theme).filter((s) => s.id !== "solid").map((s) => ({ id: s.id, colour: s.colour })), { id: "solid-custom", colour: "#3b4252" }, { id: "solid-custom", colour: "#ff3b6b" }, { id: "solid-custom", colour: "#ffffff" }];
  const windowTint = hexToRgb(theme.bg);
  for (const { id: background, colour } of solids) {
    for (const tint of [10, 25, 50, 75]) {
      const glass = gradientGlass(theme, background, tint, colour)!;
      expect(glass, `${id} ${background} ${tint}: a solver answer`).toBeDefined();
      for (const role of ["fg", "fg2", "fg3"]) {
        const ratio = worstRatio(glass.window.colours[role]!, windowTint, glass.window.alpha, glass.range);
        if (ratio < 4.5) failures.push(`${id} ${background} ${colour} ${tint}: ${role} ${ratio.toFixed(3)} < 4.5`);
      }
    }
  }
  expect(failures).toEqual([]);
}, 60_000);

/**
 * The shell's sidebar is filled with the solved window tint (`shell.css`), so its text must use the solved window colours too (D365, #323): with the
 * scheme's own colours, light schemes over a gradient measured 3.74 to 4.10:1. Two halves: the style sheet gives the sidebar every solved role, and the solved
 * colours reach 4.5:1 over the fill on every light scheme and gradient.
 */
test("the sidebar takes the solved window text colours under a gradient look", () => {
  const css = readFileSync(new URL("../../../apps/tracer/shell.css", import.meta.url), "utf8");
  const rule = /:root\[data-look-gradient\][^{}]*\.sh-sidebar[^{}]*\{([^}]*)\}/.exec(css)?.[1] ?? "";
  for (const [name, role] of [["--fg", "fg"], ["--fg-2", "fg2"], ["--fg-3", "fg3"], ["--ui-text-secondary", "secondary"], ["--accent", "accent"], ["--ok", "ok"], ["--danger", "danger"], ["--warn", "warn"]]) {
    expect(rule, `${name} on the sidebar`).toContain(`${name}: var(--gradient-window-${role})`);
  }
});

test.each(Object.entries(THEMES).filter(([, theme]) => !theme.dark))("the sidebar's solved text keeps 4.5:1 over every gradient in light scheme %s", (id, theme) => {
  const failures: string[] = [];
  const surface = hexToRgb(theme.bg);
  for (const { id: gradient } of gradientsFor(theme)) {
    for (const tint of [50, 75]) {
      const glass = gradientGlass(theme, gradient, tint)!;
      for (const role of ["fg", "fg2", "fg3", "secondary", "accent", "ok", "danger", "warn"]) {
        const ratio = worstRatio(glass.window.colours[role]!, surface, glass.window.alpha, glass.range);
        if (ratio < 4.5) failures.push(`${id} ${gradient} ${tint}: sidebar ${role} ${ratio.toFixed(3)} < 4.5`);
      }
    }
  }
  expect(failures).toEqual([]);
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
      // A disabled button (styles.css, #853) has no fill: its label is `--fg-2` straight on the surface, and its 1 px edge is
      // `--fg-3` against the surface around it. The label is text (4.5:1); the edge is a control boundary (3:1). It used to be
      // `--fg` on a 12% fill, which the stylesheet then faded by opacity, so the token passed while the page did not.
      const disabledRatio = contrast(theme.fg2, surface);
      expect(disabledRatio, `${id}: disabled label --fg-2 on ${surface}`).toBeGreaterThanOrEqual(4.5);
      if (id === "ink" || id === "paper") addRatio(id, `${surfaceName} ${surface}`, "disabled label", disabledRatio);
      const edgeRatio = contrast(theme.fg3, surface);
      expect(edgeRatio, `${id}: disabled edge --fg-3 against ${surface}`).toBeGreaterThanOrEqual(3);
      if (id === "ink" || id === "paper") addRatio(id, `${surfaceName} ${surface}`, "disabled edge", edgeRatio);
    }
  }
  for (const id of ["ink", "paper"] as const) {
    const theme = THEMES[id]!;
    const glass = glassFor(theme, DEFAULT_CARD);
    const backdrop = themedBackdrop(theme);
    // On glass the disabled label is the solved `fg2` and its edge the solved `fg3`, both over the bare glass.
    const disabledRatio = worstRatio(glass.colours.fg2!, hexToRgb(glassTint(theme)), glass.alpha, backdrop);
    expect(disabledRatio, `${id}: disabled label over glass`).toBeGreaterThanOrEqual(4.5);
    addRatio(id, "glass over themed backdrop", "disabled label", disabledRatio);
    const edgeRatio = worstRatio(glass.colours.fg3!, hexToRgb(glassTint(theme)), glass.alpha, backdrop);
    expect(edgeRatio, `${id}: disabled edge over glass`).toBeGreaterThanOrEqual(3);
    addRatio(id, "glass over themed backdrop", "disabled edge", edgeRatio);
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
