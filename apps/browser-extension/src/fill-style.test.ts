// SPDX-License-Identifier: AGPL-3.0-only
/** The fill menu mockup is built from the product's own styles, so its look cannot drift from the app (#830 B4). */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { compact, fillStyles, region } from "../page-styles";

/** Reads a file relative to this package. */
const read = (path: string): string => readFileSync(join(import.meta.dir, "..", path), "utf8");

test("the menu's stylesheet carries the product's tokens, row card, button and grouped list verbatim", async () => {
  const css = await fillStyles();
  const ui = read("../../packages/ui/styles.css");
  for (const name of ["base", "tokens", "rows"]) expect(css).toContain(compact(region(ui, name, "styles.css")));
  expect(css).toContain(compact(region(read("../../packages/ui/shell.css"), "grouped-list", "shell.css")));
  expect(css).toContain(compact(region(read("../tracer/style.css"), "root", "style.css")));
  for (const piece of [".ui-row-card", ".ui-grouped-leaf", '.ui-button[data-button="primary"]', "--ui-control-h:"]) expect(css).toContain(piece);
});

test("the list of logins fades at a scroll edge with the product's own mask, never a hard cut through a row", async () => {
  const css = await fillStyles();
  expect(css).toContain(compact(region(read("../../packages/ui/styles.css"), "scroll-fade", "styles.css")));
  expect(read("src/fill-menu.ts")).toContain("watchScrollFade(list.root)");
});

test("the menu's own stylesheet restates no token and no product component", () => {
  const own = read("src/fill.css").replace(/\/\*[\s\S]*?\*\//g, "");
  // The one variable it sets is the shared button's own size input, which instances supply (packages/ui/styles.css).
  expect(own.replace(/--ui-button-height\s*:/g, "")).not.toMatch(/--[\w-]+\s*:/);
  expect(own).not.toMatch(/@font-face|:root|\.auth-|\.ui-/);
  expect(own).not.toMatch(/#[0-9a-f]{3,8}\b|rgb\(/i);
});

test("keyboard navigation scrolls the active login clear of the fade at the list's edges", () => {
  // The fade is 1.375rem deep (packages/ui/styles.css); a row scrolled to the very edge would sit under it (#830, D160).
  expect(read("src/fill.css")).toMatch(/\.fill-list\s*\{[^}]*scroll-padding-block:\s*1\.375rem/);
});
