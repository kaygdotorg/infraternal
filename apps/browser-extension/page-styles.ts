// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The stylesheet of the extension's own pages, assembled at build time from the product's own stylesheets (#784).
 *
 * The setup page is the product's sign-in screen, so it takes the product's rules from where they live instead of
 * holding copies (owner 2026-12-09: "make sure you are reusing components … so that the look does not diverge"):
 *
 * - apps/tracer/style.css, region "root": the font faces and the root (family, weights, colour scheme, page colour);
 * - packages/ui/styles.css, regions "base", "overlay" and "tokens": root size, focus ring, glass material, sizes,
 *   radii, motion;
 * - apps/tracer/auth.css, whole: the sign-in card;
 * - src/setup.css last: the page's one own rule.
 *
 * Comments and spare whitespace are dropped from the result (`compact`); the rules are the product's, unchanged.
 *
 * A region is marked in its stylesheet as `/* @shared <name> { *\/ … /* } @shared <name> *\/`. Moving or dropping a
 * marker fails the extension build, never silently.
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";

/** This package's folder, so the paths work from any working directory. */
const here = import.meta.dir;

/**
 * One marked region of `css` (named `from` in errors), markers included. Each marker must appear exactly once, the end
 * after the start, and the region must hold at least one rule: a stray, doubled or emptied region fails the build.
 */
export function region(css: string, name: string, from: string): string {
  const start = `/* @shared ${name} { */`;
  const end = `/* } @shared ${name} */`;
  const i = css.indexOf(start);
  const j = css.indexOf(end);
  if (i < 0 || j < i || css.indexOf(start, i + 1) >= 0 || css.indexOf(end, j + 1) >= 0) {
    throw new Error(`${from} must mark the region "${name}" exactly once`);
  }
  if (!compact(css.slice(i + start.length, j))) throw new Error(`${from} region "${name}" holds no rules`);
  return css.slice(i, j + end.length);
}

/**
 * `css` without comments and with each run of whitespace made one space (none around braces and semicolons): the
 * product's stylesheets are commented for their readers, which the extension package does not need to ship. A space
 * before `:` is kept, because there it is a descendant combinator (`[data-focus-ring="on"] :focus-visible`).
 */
export function compact(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\s+/g, " ").replace(/\s*([{};])\s*/g, "$1").trim();
}

/**
 * The fill menu mockup's stylesheet (#830 B4): the product's root, tokens, focus ring, row card, shared button, scroll fade and
 * grouped list, then the menu's own layout (`src/fill.css`). No sign-in card: the menu takes the product theme's colours.
 */
export async function fillStyles(): Promise<string> {
  const read = (path: string): Promise<string> => readFile(join(here, path), "utf8");
  const [root, ui, shell, own] = await Promise.all([
    read("../tracer/style.css"), read("../../packages/ui/styles.css"), read("../../packages/ui/shell.css"), read("src/fill.css"),
  ]);
  return compact([
    region(root, "root", "apps/tracer/style.css"),
    region(ui, "base", "packages/ui/styles.css"),
    region(ui, "tokens", "packages/ui/styles.css"),
    region(ui, "rows", "packages/ui/styles.css"),
    region(ui, "scroll-fade", "packages/ui/styles.css"),
    region(shell, "grouped-list", "packages/ui/shell.css"),
    own,
  ].join("\n"));
}

/** The pages' stylesheet: the product's regions, the sign-in card whole, then the page's own rule, compacted. */
export async function pageStyles(): Promise<string> {
  const read = (path: string): Promise<string> => readFile(join(here, path), "utf8");
  const [root, ui, card, own] = await Promise.all([
    read("../tracer/style.css"), read("../../packages/ui/styles.css"), read("../tracer/auth.css"), read("src/setup.css"),
  ]);
  return compact([
    region(root, "root", "apps/tracer/style.css"),
    region(ui, "base", "packages/ui/styles.css"),
    region(ui, "overlay", "packages/ui/styles.css"),
    region(ui, "tokens", "packages/ui/styles.css"),
    card,
    own,
  ].join("\n"));
}
