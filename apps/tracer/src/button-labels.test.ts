// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Every shared button keeps its words in a label `<span>`, checked in the source so a new button cannot drift (#580,
 * "alignment, come on!", owner 2026-12-10).
 *
 * The shared button kinds (`.ui-button[data-button]`) centre their label on its capitals with a `text-box` trim on the
 * label span (packages/ui/styles.css). Words written straight into the button escape that trim and sit about 0.8 px
 * above the centre, beside a spanned label that does not. So, in the tracer and the shared UI package:
 * - a `<button … data-button="…">` template holds, after any leading icon (`${svg(…)}`, `${icon…}` or an inline
 *   `<svg>`), either nothing (the label is set later) or exactly one `<span>…</span>`, never bare words;
 * - a shared button held in a variable never gets `textContent` or `innerText`. That covers an element given a
 *   `dataset.button` kind, one made with `createButton(`, and one queried out of a template that has `data-button`
 *   (by one of that button's attributes or classes). Use `setButtonLabel` or `createButton`
 *   (packages/ui/src/button-label.ts).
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

/** One template button: its opening tag and everything up to its closing tag. */
const TEMPLATE_BUTTON = /<button\b([^>]*\bdata-button="(?:primary|secondary)"[^>]*)>([\s\S]*?)<\/button>/g;
/** Icons a button may open with: an icon helper call, an icon variable, or inline svg markup. */
const LEADING_ICONS = /^(?:\s|\$\{\s*(?:svg|icon)\w*\b[^}]*\}|<svg\b[\s\S]*?<\/svg>)*/;
/** What may follow the icons: nothing, or a single label span. */
const LABEL = /^(?:|<span>(?:(?!<span\b)[\s\S])*<\/span>)$/;

/** Whether a template button's body keeps its words in a span (or has none yet). */
function labelInSpan(body: string): boolean {
  return LABEL.test(body.replace(LEADING_ICONS, "").trim());
}

/** The template buttons of one file's code: the attributes of the opening tag and the body. */
function templateButtons(text: string): { attributes: string; body: string }[] {
  return [...text.matchAll(TEMPLATE_BUTTON)].map((match) => ({ attributes: match[1]!, body: match[2]! }));
}

/**
 * The names of the variables in `text` that hold a shared button: given a kind (`x.dataset.button =`), made by
 * `createButton(`, or queried by an attribute or class that one of the file's template buttons carries. A query for a
 * span inside the button (`"[data-ah='x'] span"`) holds the label, not the button, and is left alone.
 */
function buttonVariables(text: string): Set<string> {
  const names = new Set<string>();
  for (const match of text.matchAll(/\b(\w+)\.dataset\.button\s*=/g)) names.add(match[1]!);
  for (const match of text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*createButton\(/g)) names.add(match[1]!);
  const tags = templateButtons(text).map((button) => button.attributes);
  if (tags.length) {
    for (const match of text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*[\w.]+\.querySelector(?:<[^>]+>)?\(\s*(["'`])([^"'`]+)\2\s*\)/g)) {
      const selector = match[3]!.trim();
      if (/\sspan$/.test(selector)) continue;
      const attributes = [...selector.matchAll(/\[([\w-]+)/g)].map((part) => part[1]!);
      const classes = [...selector.matchAll(/\.([\w-]+)/g)].map((part) => part[1]!);
      const hit = tags.some((tag) => attributes.some((name) => new RegExp(`\\b${name}\\b`).test(tag))
        || classes.some((name) => new RegExp(`class="[^"]*\\b${name}\\b`).test(tag)));
      if (hit) names.add(match[1]!);
    }
  }
  return names;
}

/** The variables of `text` that hold a shared button and get their words written straight in. */
function bareWrites(text: string): string[] {
  return [...buttonVariables(text)].filter((name) => new RegExp(`\\b${name}\\.(?:textContent|innerText)\\s*=`).test(text));
}

describe("shared button labels", () => {
  const files = ROOTS.flatMap(sources);

  test("the walk found the button makers", () => {
    // Guards the walk itself: a moved folder must not turn this into a test that checks nothing.
    const names = files.map((path) => relative(resolve(import.meta.dir, "../../.."), path));
    expect(names).toContain("apps/tracer/src/canvas/windows/details-removal.ts");
    expect(names).toContain("packages/ui/src/button-label.ts");
  });

  test("the rules catch what they are for", () => {
    // The patterns are checked on known bad and good shapes, so a pattern that silently matches nothing fails here.
    expect(labelInSpan("<span>Back</span>")).toBe(true);
    expect(labelInSpan("${svg(ICON.key)}<span>Sign in</span>")).toBe(true);
    expect(labelInSpan("")).toBe(true);
    expect(labelInSpan("Back")).toBe(false);
    expect(labelInSpan("${svg(ICON.key)}Sign in")).toBe(false);
    expect(labelInSpan('<svg viewBox="0 0 24 24"><path d="M1 1"/></svg>Sign in')).toBe(false);
    expect(labelInSpan("${label}")).toBe(false);
    expect(labelInSpan("<span>Sign</span> in")).toBe(false);
    const queried = `x.innerHTML = '<button class="ui-button" data-button="secondary" data-keep></button>';
      const keep = x.querySelector<HTMLButtonElement>("[data-keep]")!;
      keep.textContent = "Keep";`;
    expect(bareWrites(queried)).toEqual(["keep"]);
    expect(bareWrites(`const retry = createButton("Try again", "primary");\nretry.textContent = "Again";`)).toEqual(["retry"]);
    expect(bareWrites(`b.dataset.button = kind;\nb.textContent = label;`)).toEqual(["b"]);
    expect(bareWrites(`x.innerHTML = '<button data-button="primary" data-ah="go"><span>Go</span></button>';
      const label = x.querySelector<HTMLElement>("[data-ah='go'] span");
      label.textContent = "Going";`)).toEqual([]);
  });

  test("no template button holds bare words", () => {
    const found: string[] = [];
    let seen = 0;
    for (const path of files) {
      for (const { body } of templateButtons(code(path))) {
        seen++;
        if (!labelInSpan(body)) found.push(`${relative(import.meta.dir, path)}: ${body.slice(0, 60)}`);
      }
    }
    // The removal footer keeps a template button; zero means the pattern stopped matching.
    expect(seen).toBeGreaterThan(0);
    expect(found).toEqual([]);
  });

  test("no shared button held in a variable gets its words written straight in", () => {
    const found: string[] = [];
    let seen = 0;
    for (const path of files) {
      const text = code(path);
      seen += buttonVariables(text).size;
      for (const name of bareWrites(text)) found.push(`${relative(import.meta.dir, path)}: ${name}`);
    }
    expect(seen).toBeGreaterThan(5);
    expect(found).toEqual([]);
  });
});
