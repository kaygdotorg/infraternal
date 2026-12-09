// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The page shell's rules, checked in the source so that a new page cannot break them (TASTE "One page shell", owner 2026-12-09, #691:
 * "please have strict rules of UI after carefully refining/reviewing and make sure newer pages automatically follow them").
 *
 * Every routed page is a `WindowDefinition` that the shell's frame (`frame.ts`) wraps: the frame draws the page's one heading at the
 * one shared place, the sticky row and its blur band on a phone, and the header pill that holds the page's actions (`setActions`).
 * A view only fills `context.body`. These tests fail the gate when:
 * - a definition hides its heading in a way the rules do not allow (there is no flag for a list page to do it; only a terminal, a
 *   shared screen or a step-by-step flow is `interactive`, and only Docs draws its own document heading);
 * - a page view draws an H1 of its own instead of the frame's;
 * - a control is labelled Refresh or Reload, or page copy tells the person to refresh: what a page shows stays current by itself
 *   (owner: "refresh is anti-UX").
 * The browser spec `test/shell-page-rules.spec.ts` checks the same rules on the built pages: one heading at one place, no bare text
 * button standing on a page, and a thin blur band.
 *
 * An exception is added here with its reason, never by loosening a pattern.
 */
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

/** The tracer's source folder. */
const SRC = resolve(import.meta.dir, "..");
/** The shared UI package's source folder: its controls are checked for Refresh labels too. */
const UI = resolve(import.meta.dir, "../../../../packages/ui/src");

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

/** The shell's own files: the frame, the registry and every section. */
const SHELL = sources(import.meta.dir);

/**
 * The pages that are `interactive` (no visible heading, a body that owns its own scroll), per file, and why. A terminal or a shared
 * screen is worked in, not read (D424); the add-host wizard is a step-by-step flow whose steps carry their own titles. A new entry
 * here needs the owner's agreement: a list or a settings page is never interactive.
 */
const INTERACTIVE: Record<string, { count: number; why: string }> = {
  "sections/console.on-demand.ts": { count: 2, why: "a terminal, and the terminal that is opening (D424)" },
  "sections/desktop-windows.ts": { count: 1, why: "a shared app or screen, one definition per kind (D424)" },
  "sections/add-host.on-demand.ts": { count: 1, why: "the add-host wizard, a flow whose steps have their own titles" },
};

/** The pages that draw their own H1 from a document's text, and why. */
const OWN_HEADING: Record<string, string> = {
  "sections/docs.ts": "a document: its first heading is the page's",
};

/**
 * Labels that say Reload but are not a manual refresh of a page's data, and why. A new entry needs the owner's agreement.
 */
const RELOAD_ALLOWED: Record<string, string> = {
  "apps/tracer/src/canvas/account/session.on-demand.ts": "the error toast after a failed passkey ceremony: a reload restarts the sign-in state, it does not fetch a list (listed on #691 for the owner)",
};

/** Files outside the frame that may create an H1, and why: neither is a routed page's heading. */
const H1_ELSEWHERE: Record<string, string> = {
  "frame.ts": "the page shell's one heading",
  "sidebar.ts": "the product's name at the top of the sidebar, not a page",
};

describe("the page shell (TASTE: One page shell)", () => {
  test("no page can hide its heading except the allowed interactive pages and Docs", () => {
    const registry = readFileSync(join(import.meta.dir, "registry.ts"), "utf8");
    // The only switches that touch the heading. A new one ("quietHeading" was removed 2026-12-09) has to come through this test.
    const switches = [...registry.matchAll(/readonly (\w*[Hh]eading\w*|interactive)\?:/g)].map((m) => m[1]).sort();
    expect(switches).toEqual(["interactive", "ownHeading"]);
    const interactive: Record<string, number> = {};
    const own: string[] = [];
    for (const path of SHELL) {
      const text = code(path);
      const at = relative(import.meta.dir, path);
      const count = (text.match(/\binteractive:\s*true\b/g) ?? []).length;
      if (count) interactive[at] = count;
      if (/\bownHeading:\s*true\b/.test(text)) own.push(at);
    }
    expect(interactive).toEqual(Object.fromEntries(Object.entries(INTERACTIVE).map(([file, { count }]) => [file, count])));
    expect(own.sort()).toEqual(Object.keys(OWN_HEADING).sort());
  });

  test("no page view draws an H1 of its own: the frame draws the one heading", () => {
    const offenders: string[] = [];
    for (const path of SHELL) {
      const at = relative(import.meta.dir, path);
      if (at in H1_ELSEWHERE) continue;
      const text = code(path);
      if (/createElement\(\s*["'`]h1["'`]|<h1[\s>]|\bel\(\s*["'`]h1["'`]|createHeading\(\s*["'`]h1["'`]/.test(text)) offenders.push(at);
    }
    expect(offenders).toEqual([]);
  });

  test("no control is labelled Refresh or Reload, and no page copy asks the person to refresh", () => {
    const offenders: string[] = [];
    for (const path of [...sources(SRC), ...sources(UI)]) {
      const text = code(path);
      const at = relative(resolve(SRC, "../../.."), path);
      // A label: the words of a button, its accessible name, its tooltip or an action's label.
      if (at in RELOAD_ALLOWED) continue;
      for (const m of text.matchAll(/(?:textContent|innerText|label|aria-label|title|data-tip|tip)\s*[:=,]\s*["'`](?:Refresh|Reload)\b[^"'`]*["'`]|>\s*(?:Refresh|Reload)\s*</g)) offenders.push(`${at}: ${m[0]}`);
      // Copy in a page that tells the person to refresh. The host-removal messages predate the rule and are listed on #691 to be reworded.
      if (relative(SRC, path).startsWith("shell/") || relative(SRC, path).startsWith("canvas/appwin/")) {
        // Only sentences (words with a space): a property name such as "refresh" in a type is code, not copy.
        for (const m of text.matchAll(/["'`][^"'`\n]*\b(?:[Rr]efresh|[Rr]eload)\b[^"'`\n]*["'`]/g)) if (/\s/.test(m[0])) offenders.push(`${at}: ${m[0]}`);
      }
    }
    expect(offenders).toEqual([]);
  });
});
