// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Writes the small theme sheet for the standalone documentation site.
 *
 * The docs are plain HTML and do not load `styles.css`, but their colours still come from the same palettes and glass solver as the
 * app. `docs-build.ts` writes this sheet beside `docs.css`; the page then uses the theme's page roles and the solved roles on its glass pills.
 */
import { DEFAULT_CARD, THEMES, glassTint, overlayMaterial, type Theme } from "./themes";
import { glassFor } from "./glass-rules.on-demand";

/** The page and glass tokens the static site needs for one of the two supported schemes. */
function declarations(theme: Theme): string {
  const material = overlayMaterial(theme, DEFAULT_CARD);
  const glass = glassFor(theme, DEFAULT_CARD);
  const tint = glassTint(theme).replace(/^#/, "").match(/.{2}/g)!.map((part) => Number.parseInt(part, 16)).join(" ");
  const foreground = theme.fg.replace(/^#/, "").match(/.{2}/g)!.map((part) => Number.parseInt(part, 16)).join(" ");
  const values: Record<string, string> = {
    "--bg": theme.bg,
    "--fg": theme.fg,
    "--fg-2": theme.fg2,
    "--fg-3": theme.fg3,
    "--accent": theme.accent,
    "--ok": theme.ok,
    "--warn": theme.ansi[3],
    "--danger": theme.ansi[1],
    "--line": `rgb(${foreground} / 0.07)`,
    "--wash": `rgb(${foreground} / 0.05)`,
    "--hover": `rgb(${foreground} / 0.06)`,
    "--overlay": `rgb(${tint} / ${glass.solid ? 1 : glass.alpha})`,
    "--overlay-solid": material.overlaySolid,
    "--overlay-line": material.overlayLine,
    "--shadow": material.shadow,
    "--ui-overlay-blur": glass.solid ? "0px" : "1rem",
    "--ui-text-secondary": "color-mix(in oklab, var(--fg) 80%, var(--bg))",
    "--docs-glass-fg": glass.colours.fg!,
    "--docs-glass-fg-2": glass.colours.fg2!,
    "--docs-glass-fg-3": glass.colours.fg3!,
    "--docs-glass-accent": glass.colours.accent!,
    "--docs-glass-ok": glass.colours.ok!,
    "--docs-glass-warn": glass.colours.warn!,
    "--docs-glass-danger": glass.colours.danger!,
    "--docs-glass-secondary": glass.colours.secondary!,
  };
  return Object.entries(values).map(([name, value]) => `${name}: ${value}`).join("; ");
}

/** The generated CSS source used by both the app's docs build and the public site build. */
export function docsThemeCss(): string {
  const ink = THEMES.ink;
  const paper = THEMES.paper;
  if (!ink || !paper) throw new Error("The standalone docs need the Ink and Paper themes");
  return [
    "/* Generated from @infraternal/ui. Keep page colours and glass roles in the shared theme tokens. */",
    `:root { color-scheme: dark; ${declarations(ink)} }`,
    `@media (prefers-color-scheme: light) { :root { color-scheme: light; ${declarations(paper)} } }`,
    "",
  ].join("\n");
}
