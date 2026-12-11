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
import { accountUnconfirmedRefusal, privateWaitMessage, unverifiedRefusal } from "../terminal-refusal";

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

/**
 * Words the private-terminal copy (#893 S7, plan r6 §4) must not use: a person manages "devices" (D469 as amended), and
 * the copy never mentions checks or verification the person cannot act on (owner, #801: no "not checked" line).
 */
const PRIVATE_COPY_BANNED = /\b(?:host|hosts|machine|machines|check\w*|verif\w*|confirm\w*)\b/i;

describe("private terminal copy (#893 S7)", () => {
  test("the waiting, not-yet, unverified and screen-share sentences say device and name no checks", () => {
    const sentences = [
      privateWaitMessage("temporary", "studio"),
      privateWaitMessage("not-yet", "studio"),
      privateWaitMessage("temporary"),
      privateWaitMessage("not-yet"),
      unverifiedRefusal("studio").message,
      unverifiedRefusal().message,
    ];
    expect(sentences).toEqual([
      "Can't reach studio privately. Still trying.",
      "studio can't open private terminals yet. It keeps trying.",
      "Can't reach this device privately. Still trying.",
      "This device can't open private terminals yet. It keeps trying.",
      "studio can't open terminals in this browser yet.",
      "This device can't open terminals in this browser yet.",
    ]);
    const screen = readFileSync(join(SRC, "canvas/appwin/body.on-demand.ts"), "utf8");
    expect(screen).toContain("Screen sharing is off until it can run privately.");
    // The shell draws screen windows itself, with the same sentence and no Settings pointer (#893).
    const shellScreen = readFileSync(join(SRC, "shell/sections/desktop-windows.ts"), "utf8");
    expect(shellScreen).toContain("Screen sharing is off until it can run privately.");
    expect(shellScreen).not.toContain("Turn it on in Settings");
    sentences.push("Screen sharing is off until it can run privately.");
    expect(sentences.filter((s) => PRIVATE_COPY_BANNED.test(s))).toEqual([]);
  });

  test("account_unconfirmed is the one exception: it reuses the existing access sentence, which names confirmation", () => {
    // Exception (plan r6 §4): an old terminal's access cannot be confirmed, and the sentence already shipped for that
    // case says so; it still says device, never host.
    const message = accountUnconfirmedRefusal().message;
    expect(message).toContain("device");
    expect(/\b(?:host|hosts|machine|machines)\b/i.test(message)).toBe(false);
  });
});

describe("no production terminal over /v1/ws (#893 Neon r1 P2)", () => {
  test("the test double and the probe exist only in preview builds, and a production terminal needs its private connection", async () => {
    const main = code(join(SRC, "main.ts"));
    expect(main).toContain('const mockMode = __CLUSTERS_PREVIEW__ && query.get("mock") === "1";');
    expect(main).toContain('const probeMode = __CLUSTERS_PREVIEW__ && query.get("probe") === "1";');
    // The standalone terminal below the shell branch is dropped from a production build.
    expect(main.indexOf("if (!__CLUSTERS_PREVIEW__) return;")).toBeGreaterThan(-1);
    expect(main.indexOf("if (!__CLUSTERS_PREVIEW__) return;")).toBeLessThan(main.indexOf("TerminalClient.open("));
    const { serverTerminalAllowed } = await import("../terminal");
    const globals = globalThis as unknown as Record<string, unknown>;
    const had = "__CLUSTERS_PREVIEW__" in globals;
    const before = globals.__CLUSTERS_PREVIEW__;
    try {
      globals.__CLUSTERS_PREVIEW__ = false;
      expect(serverTerminalAllowed()).toBe(false);
      globals.__CLUSTERS_PREVIEW__ = true;
      expect(serverTerminalAllowed()).toBe(true);
    } finally {
      if (had) globals.__CLUSTERS_PREVIEW__ = before; else delete globals.__CLUSTERS_PREVIEW__;
    }
    const terminal = code(join(SRC, "terminal.ts"));
    expect(terminal).toContain("if (!config.connection && !serverTerminalAllowed()) throw");
  });
});

describe("terminal refusal copy says device and uses one apostrophe (#893 Neon r1 P2, D469 as amended)", () => {
  test("no refusal sentence or strip button says host, server or machine, and none uses a curly apostrophe", async () => {
    const { terminalRefusal, identityChangedRefusal, identityUnconfirmedRefusal } = await import("../terminal-refusal");
    const { ActionRefused } = await import("../connection");
    const reasons = ["host_memory_low", "invalid", "permission", "no_login", "probe_timeout", "no_systemd", "forbidden", "denied", "host_memory_unavailable", "resource_unavailable", "host_upgrading", "unavailable"];
    const sentences = [
      ...reasons.flatMap((reason) => [terminalRefusal(new ActionRefused(undefined, reason)).message, terminalRefusal(new ActionRefused(undefined, reason), undefined, true).message]),
      identityChangedRefusal().message, identityUnconfirmedRefusal().message,
      unverifiedRefusal().message, accountUnconfirmedRefusal().message, privateWaitMessage("temporary"), privateWaitMessage("not-yet"),
    ];
    // "This server runs without root" names the server the person signed in to, which is what it is about.
    const banned = /\b(?:host|hosts|machine|machines)\b|reach this server/i;
    expect(sentences.filter((s) => banned.test(s))).toEqual([]);
    // The web copy uses the straight apostrophe, as most existing tracer copy does (202 straight to 39 curly on dev).
    expect(sentences.filter((s) => s.includes("\u2019"))).toEqual([]);
    expect(terminalRefusal(new ActionRefused(undefined, "unavailable"), "studio").message).toBe("studio can't open a shell right now.");
    // A refusal with the retry action sits above a Try again button, so its sentence never says "try again" itself (#893).
    // Both branches are walked: every terminal now runs on its device, so the real callers pass `remote = true`
    // (live.ts, terminal.ts), and the non-refusal fallback shows the same button.
    const retrySentences = [
      ...reasons.flatMap((reason) => [false, true].map((remote) => terminalRefusal(new ActionRefused(undefined, reason), "studio", remote))),
      terminalRefusal(new Error("socket closed"), "studio", true),
    ].filter((refusal) => refusal.action === "retry").map((refusal) => refusal.message);
    expect(retrySentences.length).toBeGreaterThan(10);
    expect(retrySentences.filter((sentence) => /try again/i.test(sentence))).toEqual([]);
    expect(terminalRefusal(new ActionRefused(undefined, "host_memory_unavailable"), "studio").message).toBe("studio couldn't check its available memory.");
    expect(terminalRefusal(new ActionRefused(undefined, "resource_unavailable"), "studio").message).toBe("studio couldn't start a shell.");
    const strip = code(join(SRC, "canvas/windows/session-ui.on-demand.ts"));
    expect(strip).toContain('label: "Add device"');
    expect(strip).not.toContain('label: "Add host"');
  });
});

describe("no place offers screen sharing while it can't run (#893)", () => {
  test("the Screen sharing section has no navigation entry, so no tab, sidebar row or dock button offers it", async () => {
    const { createWindowRegistry } = await import("./registry");
    const { registerDesktopWindows } = await import("./sections/desktop-windows");
    const registry = createWindowRegistry();
    const adapter = { available: () => false, serverCan: () => false, pref: true, setWanted() {}, onChange: () => () => {}, dispose() {}, get connection(): never { throw new Error("no desktop connection while unavailable"); } };
    const sessions = { hosts: () => [] } as unknown as import("../canvas/sessions/adapter").SessionService;
    registerDesktopWindows(registry, sessions, adapter);
    // The shell lists a section only when one of its definitions has a navigation entry (index.ts sectionsForNavigation).
    expect(registry.inSection("app-windows").map((d) => d.navigation?.())).toEqual([undefined, undefined, undefined]);
  });
});
