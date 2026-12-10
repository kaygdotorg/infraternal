// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Every shared button keeps its words in a label `<span>`, checked in the source so a new button cannot drift (#580,
 * "alignment, come on!", owner 2026-12-10).
 *
 * The shared button kinds (`.ui-button[data-button]`) centre their label on its capitals with a `text-box` trim on the
 * label span (packages/ui/styles.css). Words written straight into the button escape that trim and sit about 0.8 px
 * above the centre, beside a spanned label that does not. So, in the tracer and the shared UI package:
 * - a `data-button="…"` template may open with markup (an icon, a `<span>`), an icon helper or nothing, never with words;
 * - an element given a `dataset.button` kind never gets `textContent` or `innerText`: use `setButtonLabel` or
 *   `createButton` (packages/ui/src/button-label.ts).
 * The browser spec `test/button-label.spec.ts` measures the result.
 */
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

/** The tracer's source folder and the shared UI package's: both make shared buttons. */
const ROOTS = [resolve(import.meta.dir), resolve(import.meta.dir, "../../../packages/ui/src")];

/** Every non-test TypeScript file under `dir`. */
function sources(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...sources(path));
    else if (name.endsWith(".ts") && !name.endsWith(".test.ts") && !name.endsWith(".d.ts")) out.push(path);
  }
  return out;
}

/** The text of a file with its comments removed, so a rule quoted in a comment is not mistaken for code. */
function code(path: string): string {
  return readFileSync(path, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");
}

/** A template button's opening tag and what follows it: allowed are markup, an icon helper (`${svg(`, `${icon`) or nothing. */
const TEMPLATE = /data-button="(?:primary|secondary)"[^>]*>(?!<|\$\{svg\(|\$\{icon)(.{0,40})/g;

describe("shared button labels", () => {
  const files = ROOTS.flatMap(sources);

  test("the walk found the button makers", () => {
    // Guards the walk itself: a moved folder must not turn this into a test that checks nothing.
    const names = files.map((path) => relative(resolve(import.meta.dir, "../../.."), path));
    expect(names).toContain("apps/tracer/src/canvas/addhost/wizard.ts");
    expect(names).toContain("packages/ui/src/button-label.ts");
  });

  test("no template button opens with bare words", () => {
    const found: string[] = [];
    for (const path of files) for (const match of code(path).matchAll(TEMPLATE)) found.push(`${relative(import.meta.dir, path)}: ${match[1]}`);
    expect(found).toEqual([]);
  });

  test("no element with a button kind gets its words written straight in", () => {
    const found: string[] = [];
    for (const path of files) {
      const text = code(path);
      const kinds = new Set([...text.matchAll(/\b(\w+)\.dataset\.button\s*=/g)].map((match) => match[1]));
      for (const name of kinds) if (new RegExp(`\\b${name}\\.(?:textContent|innerText)\\s*=`).test(text)) found.push(`${relative(import.meta.dir, path)}: ${name}`);
    }
    expect(found).toEqual([]);
  });
});
