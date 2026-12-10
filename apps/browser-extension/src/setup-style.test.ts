// SPDX-License-Identifier: AGPL-3.0-only
/** The extension's setup page is built from the product's own styles, so its look cannot drift from sign-in (#784). */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { compact, pageStyles, region } from "../page-styles";

/** This package's folder. */
const here = join(import.meta.dir, "..");
/** Reads a file relative to this package. */
const read = (path: string): string => readFileSync(join(here, path), "utf8");

test("the page's stylesheet is the product's own regions and sign-in card, verbatim (#784)", async () => {
  const css = await pageStyles();
  const ui = read("../../packages/ui/styles.css");
  for (const name of ["base", "overlay", "tokens"]) expect(css).toContain(compact(region(ui, name, "styles.css")));
  expect(css).toContain(compact(region(read("../tracer/style.css"), "root", "style.css")));
  expect(css).toContain(compact(read("../tracer/auth.css")));
  // What the page reads is there: the family, the title size, the glass material and the keyboard focus ring.
  for (const piece of ['"Maple Mono NF"', "--ui-size-title:", ".ui-overlay-surface", '[data-focus-ring="on"]']) expect(css).toContain(piece);
});

test("every token the sign-in card reads without a fallback is declared on the page (#853)", async () => {
  // The card is shipped whole but the product's styles only by region: a token declared outside those regions would be
  // undefined here, and the rule reading it would silently drop (the disabled label colour was, until it moved into "tokens").
  const css = await pageStyles();
  const declared = new Set([...css.matchAll(/(--[\w-]+)\s*:/g)].map((m) => m[1]));
  const card = read("../tracer/auth.css").replace(/\/\*[\s\S]*?\*\//g, "");
  const tokens = [...new Set([...card.matchAll(/var\((--[\w-]+)\s*\)/g)].map((m) => m[1]!))];
  expect(tokens.filter((name) => !declared.has(name))).toEqual([]);
});

test("a missing, doubled or empty region fails the build instead of shipping a page without it (#784)", () => {
  expect(() => region("a { }", "tokens", "x.css")).toThrow('x.css must mark the region "tokens" exactly once');
  const twice = "/* @shared t { */ a /* } @shared t */ /* @shared t { */ b /* } @shared t */";
  expect(() => region(twice, "t", "x.css")).toThrow("exactly once");
  const endTwice = "/* @shared t { */ a { } /* } @shared t */ b { } /* } @shared t */";
  expect(() => region(endTwice, "t", "x.css")).toThrow("exactly once");
  expect(() => region("/* @shared t { */ /* moved away */ \n /* } @shared t */", "t", "x.css")).toThrow('x.css region "t" holds no rules');
  expect(region("/* @shared t { */ a { } /* } @shared t */", "t", "x.css")).toContain("a { }");
});

test("the page's own stylesheet restates no token and no product component (#784)", () => {
  const own = read("src/setup.css").replace(/\/\*[\s\S]*?\*\//g, "");
  expect(own).not.toMatch(/--[\w-]+\s*:/);
  expect(own).not.toMatch(/@font-face|:root|\.auth-|\.ui-/);
});

test("every class on the page comes from the product's styles or the page's one own rule (#784)", async () => {
  const css = await pageStyles();
  for (const [, names] of read("src/setup.html").matchAll(/class="([^"]+)"/g)) {
    for (const name of names!.split(/\s+/)) expect(css).toContain(`.${name}`);
  }
});

test("compacting drops comments and spare space but keeps a descendant space before a colon (#784)", () => {
  expect(compact('/* note */\n[data-focus-ring="on"] :focus-visible {\n  outline: none;\n}\n')).toBe('[data-focus-ring="on"] :focus-visible{outline: none;}');
});
