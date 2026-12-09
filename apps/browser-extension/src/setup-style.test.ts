// SPDX-License-Identifier: AGPL-3.0-only
/** The extension pages keep the product's design tokens: a change in the product reaches the setup card too. */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** This package's folder. */
const here = join(import.meta.dir, "..");
/** Reads a file relative to this package. */
const read = (path: string): string => readFileSync(join(here, path), "utf8");

/** Every `--name: value` declared in the first `:root { … }` block of `css`. */
function rootTokens(css: string): Map<string, string> {
  const block = /:root\s*\{([^}]*)\}/.exec(css.replace(/\/\*[\s\S]*?\*\//g, ""))?.[1] ?? "";
  return new Map([...block.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)].map(([, name, value]) => [name!, value!.trim()]));
}

/** The first plain declaration of `name` in `css` (a media query's touch override comes later in the file). */
function productValue(css: string, name: string): string | undefined {
  const match = new RegExp(`${name}\\s*:\\s*([^;]+);`).exec(css.replace(/\/\*[\s\S]*?\*\//g, ""));
  return match?.[1]?.trim();
}

test("every token the setup card declares has the product's value (#784)", () => {
  const own = rootTokens(read("src/setup.css"));
  const product = read("../../packages/ui/styles.css") + "\n" + read("../tracer/style.css");
  // The family is the product's first choice; the product's other faces (symbols, a metric fallback) are not bundled.
  own.delete("--font-face");
  expect(own.size).toBeGreaterThan(15);
  for (const [name, value] of own) expect(`${name}: ${productValue(product, name)}`).toBe(`${name}: ${value}`);
});

test("the setup card's font is the product's default family (#784)", () => {
  expect(productValue(read("../tracer/style.css"), "--font-face")?.startsWith('"Maple Mono NF"')).toBe(true);
  expect(rootTokens(read("src/setup.css")).get("--font-face")?.startsWith('"Maple Mono NF"')).toBe(true);
});

test("the page uses only the product's sign-in card classes and its own two (#784)", () => {
  const card = read("../tracer/auth.css");
  const page = read("src/setup.html");
  for (const [, name] of page.matchAll(/class="([^"]+)"/g)) {
    for (const one of name!.split(/\s+/)) {
      if (one.startsWith("setup-")) expect(read("src/setup.css")).toContain(`.${one}`);
      else expect(card).toContain(`.${one}`);
    }
  }
});
