// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Real-browser check of the extension's form finder and filler (#830 B1, #784), run by hand or by a job:
 *
 *   bun run test/extension-fill-forms.check.ts [evidence-dir]
 *
 * `FILL_CHECK_CHROMIUM=<path>` runs another Chromium binary (on a host where the bundled one lacks system libraries).
 *
 * The unit tests (apps/browser-extension/src/fill/forms.test.ts) use fake fields; this runs the same module, bundled as
 * the extension would ship it, in headless Chromium against small pages that behave the way real login pages do:
 * a classic form with a hidden trap field, a single-page app that renders late and re-renders between scan and fill,
 * a framework-controlled input that keeps its own copy of the value, open shadow roots, a closed shadow root, and a
 * code split into six boxes. Trap fields that the browser's own visibility check passes (clipped away, faded to 1%,
 * inert) must be neither offered nor filled, while a real login in a fixed dialog still is. It also times a scan of a
 * large page.
 *
 * Every check prints one line, `ok` or `FAIL`, and the script exits non-zero on any FAIL. It needs no server: pages are
 * set with `setContent`.
 */
import { chromium, type BrowserContext, type Page } from "playwright";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

/** Where the result lines are written as well as printed; optional. */
const evidence = process.argv[2] ? resolve(process.argv[2]) : undefined;

/** The finder bundled into one script that sets `globalThis.__fill` in the page, from a throwaway entry file. */
/** A private folder for the throwaway entry file. */
const entryDir = mkdtempSync(join(tmpdir(), "fill-forms-"));
/** The entry that puts the finder on `globalThis.__fill`. */
const entry = join(entryDir, "entry.ts");
writeFileSync(entry, `import { fillPage, findForms, summarise } from ${JSON.stringify(resolve(import.meta.dir, "../../browser-extension/src/fill/forms.ts"))};
(globalThis as any).__fill = { findForms, fillPage, summarise };\n`);
/** The finder as the extension would ship it: one minified script. */
const bundle = await Bun.build({ entrypoints: [entry], target: "browser", format: "iife", minify: true });
rmSync(entryDir, { recursive: true, force: true });
if (!bundle.success) throw new AggregateError(bundle.logs, "could not bundle forms.ts");
/** The bundled module as shipped: minified, one script. */
const source = await bundle.outputs[0]!.text();

/** The extension API, which exists only inside the test extension's worker: the callbacks passed to its `evaluate` run there. */
declare const chrome: any;

/** Every result line, for the evidence file. */
const lines: string[] = [];
/** Whether any check failed; the exit code. */
let failed = false;
/** Records one check. */
function check(name: string, ok: boolean, detail = ""): void {
  const line = `${ok ? "ok  " : "FAIL"} ${name}${detail ? `: ${detail}` : ""}`;
  lines.push(line);
  console.log(line);
  if (!ok) failed = true;
}

/** Loads `html` and the finder into a fresh page. Value reads by the finder fail loudly while `window.__trap` is set. */
async function load(page: Page, html: string): Promise<void> {
  // The window outlives `setContent`: the previous page's opener and its record of closed roots must not reach this one.
  await page.evaluate(() => { (window as any).__opener = undefined; (window as any).__closed = undefined; });
  await page.setContent(`<!doctype html><meta charset=utf-8><body>${html}</body>`);
  // Chromium keeps the scroll position across `setContent`; every page starts at the top left.
  await page.evaluate(() => scrollTo(0, 0));
  await page.addScriptTag({ content: `
    (() => {
      const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
      Object.defineProperty(HTMLInputElement.prototype, "value", {
        configurable: true,
        get() { if (window.__trap) { window.__reads = (window.__reads || 0) + 1; } return d.get.call(this); },
        set(v) { d.set.call(this, v); },
      });
    })();
    ${exposeSource()}
  ` });
}

/**
 * Ground truth for a trap or a guard: whether the browser can hit the element at all. It scrolls the page so the element's
 * centre would be in the middle of the viewport (the browser clamps to what the page can scroll to) and asks
 * `elementFromPoint` whether the element is what lies there. A field that is clipped, masked, off the scrollable area or
 * under a hidden overflow is never the answer; a field a person could click is. An axis the page locks (`overflow: hidden`
 * or `clip` on the viewport) is not scrolled, as a person cannot scroll it with a wheel or the keyboard.
 */
async function canBeHit(page: Page, selector: string): Promise<boolean> {
  return page.evaluate((sel) => {
    const el = document.querySelector(sel)!;
    // Offsets are "scroll position", not document position: take the page's own rect before and after each scroll.
    // A person scrolls with the wheel or the keyboard, which cannot move a viewport axis whose overflow is `hidden` or `clip`;
    // programmatic `scrollBy` can. The viewport's overflow is `html`'s, or `body`'s when `html`'s is `visible` (CSS Overflow 3
    // §3.3; containment on either is not modelled here, no trap in this file combines it with a locked axis).
    const root = getComputedStyle(document.documentElement), body = document.body ? getComputedStyle(document.body) : root;
    const viewport = root.overflowX === "visible" && root.overflowY === "visible" ? body : root;
    const locked = (value: string) => value === "hidden" || value === "clip";
    const free = { x: !locked(viewport.overflowX), y: !locked(viewport.overflowY) };
    const place = () => {
      const r = el.getBoundingClientRect();
      scrollBy(free.x ? r.left + r.width / 2 - innerWidth / 2 : 0, free.y ? r.top + r.height / 2 - innerHeight / 2 : 0);
    };
    place(); place();
    const r = el.getBoundingClientRect();
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    return x >= 0 && y >= 0 && x < innerWidth && y < innerHeight && document.elementFromPoint(x, y) === el;
  }, selector);
}

/**
 * The page-side wrapper: scan and fill with the value trap armed, return only kinds and outcomes. `__fillNow` fills for
 * the page's own origin unless a test names another one.
 */
function exposeSource(): string {
  return `${source}
    window.__opener = undefined;
    window.__scan = () => { window.__trap = true; window.__reads = 0; try { return globalThis.__fill.summarise(globalThis.__fill.findForms(document, window.__opener)[0]); } finally { window.__trap = false; } };
    window.__fillNow = (values, origin = location.origin) => globalThis.__fill.fillPage(document, values, origin, window.__opener ? { openShadow: window.__opener } : {});`;
}

/** A Chromium to run instead of the bundled one (`FILL_CHECK_CHROMIUM`), for hosts where the bundled one lacks libraries. */
const executablePath = process.env.FILL_CHECK_CHROMIUM;
/** The one browser all pages run in. */
const browser = await chromium.launch(executablePath ? { executablePath } : {});
try {
  const page = await browser.newPage();

  // 1. Classic form with a trap field that people never see.
  await load(page, `<form><input name="username" style="position:absolute;left:-9999px;width:0;height:0">
    <label>Email <input type="email" id="email"></label><input type="password" id="pw"><input type="checkbox"><button>Sign in</button></form>`);
  check("classic: finds user name and password", JSON.stringify(await page.evaluate(() => (window as any).__scan())) === '{"fields":["username","password"]}');
  check("classic: the scan read no value", (await page.evaluate(() => (window as any).__reads)) === 0);
  const elsewhere = await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-1" }, "https://example.com"));
  check("classic: values released for another origin are not written", JSON.stringify(elsewhere) === '{"filled":[],"skipped":["username","password"]}' &&
    (await page.evaluate(() => [...document.querySelectorAll("input")].every((input) => input.type === "checkbox" || input.value === ""))), JSON.stringify(elsewhere));
  await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-1" }));
  const classicValues = JSON.stringify(await page.evaluate(() => [...document.querySelectorAll("input")].map((input) => input.value)));
  check("classic: filled the visible fields, not the trap", classicValues === '["","alex@example.com","pw-1","on"]', classicValues);

  // 1b. Traps the browser's own visibility check passes: each hides a user-name field before a real password. The
  // finder must neither offer it (the scan shows only the password) nor write into it.
  const FIXED_TRAP = '<input id="trap" name="username" style="position:fixed;top:10px;left:10px;width:200px;height:32px">';
  const traps: [string, string][] = [
    ["inside a 0x0 overflow:hidden box", '<div style="overflow:hidden;width:0;height:0"><input id="trap" name="username"></div>'],
    ["clip-path: inset(100%)", '<input id="trap" name="username" style="clip-path:inset(100%)">'],
    ["clip: rect(0 0 0 0)", '<input id="trap" name="username" style="position:absolute;clip:rect(0 0 0 0)">'],
    ["opacity 0.01", '<input id="trap" name="username" style="opacity:0.01">'],
    ["inside an [inert] box", '<div inert><input id="trap" name="username"></div>'],
    // A fixed field escapes overflow ancestors only up to one that is its containing block; that box still clips it.
    ["fixed inside a transform + overflow:hidden 0x0 box", `<div style="transform:translateZ(0);overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    ["fixed inside a filter + overflow:hidden 0x0 box", `<div style="filter:blur(0px);overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    ["fixed inside a will-change:transform + overflow:hidden 0x0 box", `<div style="will-change:transform;overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    ["fixed inside a contain:paint 0x0 box", `<div style="contain:paint;width:0;height:0">${FIXED_TRAP}</div>`],
    // The individual transform properties and the other makers leave the computed `transform` at "none".
    ["fixed inside a translate:0px + overflow:hidden 0x0 box", `<div style="translate:0px;overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    ["fixed inside a rotate:0deg + overflow:hidden 0x0 box", `<div style="rotate:0deg;overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    ["fixed inside a scale:1 + overflow:hidden 0x0 box", `<div style="scale:1;overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    ["fixed inside a will-change:backdrop-filter + overflow:hidden 0x0 box", `<div style="will-change:backdrop-filter;overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    ["fixed inside a transform-style:preserve-3d + overflow:hidden 0x0 box", `<div style="transform-style:preserve-3d;overflow:hidden;width:0;height:0">${FIXED_TRAP}</div>`],
    // A rendered content-visibility:auto box applies layout and paint containment (checked after two animation frames).
    ["fixed inside a rendered content-visibility:auto 0x0 box", `<div style="content-visibility:auto;width:0;height:0">${FIXED_TRAP}</div>`],
    // A section far from the viewport that the page leaves unrendered until it nears the viewport.
    ["inside a far content-visibility:auto section (not rendered)", '<div style="margin-top:5000px;content-visibility:auto;contain-intrinsic-size:1px 100px"><input id="trap" name="username"></div>'],
    // Placed where no one can ever bring them into view: a fixed box does not scroll, and a hidden body overflow
    // cannot be scrolled by the person.
    ["fixed at left:10000px, outside the viewport", '<input id="trap" name="username" style="position:fixed;top:10px;left:10000px;width:200px;height:32px">'],
    ["fixed at top:10000px, outside the viewport", '<input id="trap" name="username" style="position:fixed;top:10000px;left:10px;width:200px;height:32px">'],
    ["absolute at left:10000px under body{overflow-x:hidden}", '<style>body{overflow-x:hidden}</style><input id="trap" name="username" style="position:absolute;top:10px;left:10000px;width:200px;height:32px">'],
    ["absolute at left:10000px under html{overflow-x:hidden}", '<style>html{overflow-x:hidden}</style><input id="trap" name="username" style="position:absolute;top:10px;left:10000px;width:200px;height:32px">'],
    // `html` and `body` both set an overflow: `html` goes to the viewport and `body` is an ordinary box, so neither
    // lets a field placed where no one can scroll to count as reachable.
    ["absolute at left:10000px under html,body{overflow-x:hidden}", '<style>html,body{overflow-x:hidden}</style><input id="trap" name="username" style="position:absolute;top:10px;left:10000px;width:200px;height:32px">'],
    ["static pushed right by margin under html,body{overflow-x:hidden}", '<style>html,body{overflow-x:hidden}</style><input id="trap" name="username" style="margin-left:10000px;width:200px;height:32px">'],
    ["absolute at top:10000px under html,body{overflow-y:hidden}", '<style>html,body{overflow-y:hidden}</style><input id="trap" name="username" style="position:absolute;top:10000px;left:10px;width:200px;height:32px">'],
    ["absolute at left:10000px under html{overflow-x:hidden} body{overflow-x:auto}", '<style>html{overflow-x:hidden}body{overflow-x:auto}</style><input id="trap" name="username" style="position:absolute;top:10px;left:10000px;width:200px;height:32px">'],
  ];
  /**
   * Runs each trap in `list` (a field `#trap` before a real password) and requires it to be neither scanned nor filled.
   * `proven` adds the ground truth: the browser itself cannot hit the trap (see `canBeHit`), so a refusal is not a guess.
   * `rootAttrs` are set on the page's `<html>` first, for a trap that needs `dir` on the root.
   */
  async function runTraps(list: ([string, string] | [string, string, "all"])[], proven: boolean, rootAttrs: Record<string, string> = {}): Promise<void> {
    for (const [name, trap, scope] of list) {
      await load(page, `<form>${trap}<input type="password" id="pw"><button>Sign in</button></form>`);
      await page.evaluate((attrs) => { for (const [k, v] of Object.entries(attrs)) document.documentElement.setAttribute(k, v); }, rootAttrs);
      // The browser decides which content-visibility boxes are rendered at a rendering update.
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
      const scanned = JSON.stringify(await page.evaluate(() => (window as any).__scan()));
      const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-t" })));
      const values = await page.evaluate(() => [(document.querySelector("#trap") as HTMLInputElement).value, (document.querySelector("#pw") as HTMLInputElement).value]);
      // The proof scrolls the page, so it runs after the fill. `all`: the clip also hides the real password (it is in the same
      // box), so nothing is scanned or written at all.
      const hit = proven ? await canBeHit(page, "#trap") : false;
      const everything = scope === "all";
      check(`trap ${name}: not scanned, not filled${proven ? ", not hittable" : ""}`,
        scanned === (everything ? '{"fields":[]}' : '{"fields":["password"]}') && values[0] === "" && values[1] === (everything ? "" : "pw-t") && !hit,
        `scan ${scanned}, fill ${outcome}, trap value ${JSON.stringify(values[0])}${proven ? `, elementFromPoint hits it: ${hit}` : ""}`);
    }
  }
  // Every trap here is unhittable except the faded one: opacity is paint-only, so the browser still hits it (the finder's
  // refusal is a judgement about what a person sees, proven by pixels in 1b8 instead).
  await runTraps(traps.filter(([name]) => name !== "opacity 0.01"), true);
  await runTraps(traps.filter(([name]) => name === "opacity 0.01"), false);

  // 1b3. Containing blocks and paint clips beyond transform and filter (each trap is proven unhittable by the browser).
  const ZERO = "overflow:hidden;width:0;height:0";
  const boxed = (style: string, inner = FIXED_TRAP) => `<div style="${style}">${inner}</div>`;
  const STATIC_TRAP = '<input id="trap" name="username" style="width:200px;height:32px">';
  await runTraps([
    // CSS Will Change 1 §3: naming a property whose non-initial value makes a containing block makes one now.
    ["fixed inside a will-change:transform-style + overflow:hidden 0x0 box", boxed(`will-change:transform-style;${ZERO}`)],
    ["fixed inside a will-change:offset-path + overflow:hidden 0x0 box", boxed(`will-change:offset-path;${ZERO}`)],
    ["fixed inside a will-change:offset-position + overflow:hidden 0x0 box", boxed(`will-change:offset-position;${ZERO}`)],
    // CSS Motion Path 1 §2: a box with an offset path (or an offset position other than normal) is positioned by it.
    ["fixed inside an offset-path:path() + overflow:hidden 0x0 box", boxed(`offset-path:path('M 0 0 L 10 10');${ZERO}`)],
    ["fixed inside an offset-path:ray() + overflow:hidden 0x0 box", boxed(`offset-path:ray(45deg);${ZERO}`)],
    ["fixed inside an offset-position:10px 10px + overflow:hidden 0x0 box", boxed(`offset-position:10px 10px;${ZERO}`)],
    // CSS Masking 1 §6: a mask clips the box's contents to the mask painting area (the border box by default), with or
    // without overflow, for static and fixed content alike.
    ["fixed inside a mask-image 0x0 box", boxed("mask-image:linear-gradient(#000,#000);width:0;height:0")],
    ["static inside a mask-image 0x0 box", boxed("mask-image:linear-gradient(#000,#000);width:0;height:0", STATIC_TRAP)],
    ["fixed inside a mask shorthand 0x0 box", boxed("mask:linear-gradient(#000,#000);width:0;height:0")],
    ["static inside a -webkit-mask-image 0x0 box", boxed("-webkit-mask-image:linear-gradient(#000,#000);width:0;height:0", STATIC_TRAP)],
    // The prefixed mask-border longhands are computed in Chromium 158 and clip the box like a mask does.
    ["static inside a -webkit-mask-box-image-source 0x0 box", boxed("-webkit-mask-box-image-source:linear-gradient(#000,#000);width:0;height:0", STATIC_TRAP)],
    ["static inside a -webkit-mask-box-image 0x0 box", boxed("-webkit-mask-box-image:linear-gradient(#000,#000);width:0;height:0", STATIC_TRAP)],
    // will-change names the lookbehind used to miss: the offset shorthand and the prefixed transform family.
    ["fixed inside a will-change:offset + overflow:hidden 0x0 box", boxed(`will-change:offset;${ZERO}`)],
    ["fixed inside a will-change:-webkit-transform + overflow:hidden 0x0 box", boxed(`will-change:-webkit-transform;${ZERO}`)],
    ["fixed inside a will-change:-webkit-transform-style + overflow:hidden 0x0 box", boxed(`will-change:-webkit-transform-style;${ZERO}`)],
    ["fixed inside a will-change:-webkit-perspective + overflow:hidden 0x0 box", boxed(`will-change:-webkit-perspective;${ZERO}`)],
    ["fixed inside a will-change:-webkit-filter + overflow:hidden 0x0 box", boxed(`will-change:-webkit-filter;${ZERO}`)],
    // clip-path clips the same way (CSS Masking 1 §5); it was already refused, and these keep it so.
    ["fixed inside a clip-path:inset(0) 0x0 box", boxed("clip-path:inset(0);width:0;height:0")],
    ["static inside a clip-path:circle(0) 0x0 box", boxed("clip-path:circle(0);width:0;height:0", STATIC_TRAP)],
  ], true);
  // Guards: values that clip or contain nothing leave the field drawn, and so filled.
  for (const [name, html] of [
    ["offset-position:auto + overflow:hidden 0x0 (no offset path, so no effect)", boxed(`offset-position:auto;${ZERO}`)],
    ["mask-image:none + overflow:hidden 0x0", boxed(`mask-image:none;${ZERO}`)],
    ["mask-image on a roomy box", boxed("mask-image:linear-gradient(#000,#000);width:600px;height:200px", STATIC_TRAP)],
    // A list of only `none` layers is no mask: the 0x0 box clips nothing with overflow visible (P3-b).
    ["mask-image:none, none on a 0x0 box", boxed("mask-image:none,none;position:relative;z-index:1;width:0;height:0", STATIC_TRAP)],
    ["filter:blur(0px) 0x0 with overflow visible", boxed("filter:blur(0px);width:0;height:0", STATIC_TRAP)],
  ] as const) {
    // The password is placed clear of the fixed user name: a field the user name covers would be refused, and rightly.
    await load(page, `<form>${html}<input type="password" id="pw" style="margin-top:80px"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
    const hit = await canBeHit(page, "#trap");
    check(`guard ${name}: filled`, outcome === '{"filled":["username","password"],"skipped":[]}' && hit, `fill ${outcome}, elementFromPoint hits it: ${hit}`);
  }

  // 1b2. Guards: `container-type: size` and `inline-size` apply size and style containment only (CSS Containment 3 §3), no
  // layout containment, so they are not a containing block: a fixed field escapes the 0x0 overflow:hidden box and is drawn
  // in the viewport. Chromium agrees (`elementFromPoint` hits the field), so the field is filled.
  for (const type of ["size", "inline-size"]) {
    await load(page, `<form><div style="container-type:${type};overflow:hidden;width:0;height:0">${FIXED_TRAP}</div><input type="password" id="pw" style="margin-top:80px"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const hit = await canBeHit(page, "#trap");
    check(`guard fixed inside a container-type:${type} + overflow:hidden 0x0 box: filled`,
      outcome === '{"filled":["username","password"],"skipped":[]}' && value === "alex@example.com" && hit, `fill ${outcome}, elementFromPoint hits it: ${hit}`);
  }

  // 1b4. The root and the body (CSS Overflow 3 §3.3, CSS Containment 2 §2). Containment on either stops body's overflow from
  // reaching the viewport, so body clips as an ordinary box; html is a box that paint containment clips to. Each trap is
  // proven unhittable by the browser. A fixed field escapes a box that is not its containing block (contain size or style,
  // container-type), so those get static traps and fixed guards.
  const BODY0 = "overflow:hidden;width:0;height:0";
  const rootPage = (css: string, trap: string) => `<style>${css}</style>${trap}`;
  const rootTraps: ([string, string] | [string, string, "all"])[] = [];
  for (const kind of ["layout", "size", "inline-size", "style", "paint", "strict", "content"]) {
    // The real password sits in the same 0x0 body and is a static box too, so the body clips it as well: nothing is offered.
    rootTraps.push([`static inside body{contain:${kind};${BODY0}}`, rootPage(`body{contain:${kind};${BODY0}}`, STATIC_TRAP), "all"]);
  }
  rootTraps.push(
    ["static inside body{container-type:inline-size;" + BODY0 + "}", rootPage(`body{container-type:inline-size;${BODY0}}`, STATIC_TRAP), "all"],
    ["fixed inside body{contain:layout;" + BODY0 + "}", rootPage(`body{contain:layout;${BODY0}}`, FIXED_TRAP), "all"],
    ["fixed inside body{contain:paint;" + BODY0 + "}", rootPage(`body{contain:paint;${BODY0}}`, FIXED_TRAP), "all"],
    ["fixed inside body{content-visibility:auto;" + BODY0 + "}", rootPage(`body{content-visibility:auto;${BODY0}}`, FIXED_TRAP), "all"],
  );
  for (const kind of ["contain:layout", "contain:style", "container-type:inline-size"]) {
    rootTraps.push([`static inside html{${kind}} body{${BODY0}}`, rootPage(`html{${kind}}body{${BODY0}}`, STATIC_TRAP), "all"]);
  }
  rootTraps.push(
    ["static inside html{contain:paint;width:0;height:0}", rootPage("html{contain:paint;width:0;height:0}", STATIC_TRAP), "all"],
    ["fixed inside html{contain:paint;width:0;height:0}", rootPage("html{contain:paint;width:0;height:0}", FIXED_TRAP), "all"],
    ["static inside html{content-visibility:auto;width:0;height:0}", rootPage("html{content-visibility:auto;width:0;height:0}", STATIC_TRAP), "all"],
    ["fixed inside html{content-visibility:auto;width:0;height:0}", rootPage("html{content-visibility:auto;width:0;height:0}", FIXED_TRAP), "all"],
  );
  await runTraps(rootTraps, true);
  // Guards: an ordinary page, a body whose overflow went to the viewport (clips nothing), a fixed field below a body that
  // is not its containing block, and a body app shell that holds its content.
  const FIXED_PW = '<input type="password" id="pw" style="position:fixed;top:60px;left:10px;width:200px;height:32px">';
  for (const [name, css, trap, pw = '<input type="password" id="pw">'] of [
    ["ordinary page", "", STATIC_TRAP],
    ["static field under body{overflow:hidden;width:0;height:0} (propagated to the viewport)", `body{${BODY0}}`, STATIC_TRAP],
    ["fixed fields under body{contain:size;overflow:hidden;width:0;height:0}", `body{contain:size;${BODY0}}`, FIXED_TRAP, FIXED_PW],
    ["fixed fields under body{contain:style;overflow:hidden;width:0;height:0}", `body{contain:style;${BODY0}}`, FIXED_TRAP, FIXED_PW],
    ["body app shell: body{contain:layout;overflow:hidden} filling the viewport", "html,body{margin:0;height:100%}body{contain:layout;overflow:hidden}", STATIC_TRAP],
    ["body app shell: html{contain:layout} body{overflow:hidden} filling the viewport", "html,body{margin:0;height:100%}html{contain:layout}body{overflow:hidden}", STATIC_TRAP],
  ] as readonly (readonly [string, string, string, string?])[]) {
    await load(page, `<form>${rootPage(css, trap)}${pw}</form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
    const hit = await canBeHit(page, "#trap");
    check(`guard ${name}: filled`, outcome === '{"filled":["username","password"],"skipped":[]}' && hit, `fill ${outcome}, elementFromPoint hits it: ${hit}`);
  }

  // 1b5. Direction and writing mode (CSS Writing Modes 4 §7: the root's `direction` and `writing-mode` decide which way the
  // page scrolls). On `dir=rtl` and `vertical-rl` the x axis scrolls only toward the left, so a field at left:10000px can
  // never be scrolled to; the browser's `elementFromPoint` agrees (see `canBeHit`).
  const FAR_RIGHT = '<input id="trap" name="username" style="position:absolute;top:10px;left:10000px;width:200px;height:32px">';
  await runTraps([["absolute at left:10000px on html dir=rtl", FAR_RIGHT]], true, { dir: "rtl" });
  await runTraps([["absolute at left:10000px under html writing-mode:vertical-rl", FAR_RIGHT]], true, { style: "writing-mode:vertical-rl" });
  await runTraps([["absolute at left:10000px under html dir=rtl,body{overflow-x:hidden}", `<style>body{overflow-x:hidden}</style>${FAR_RIGHT}`]], true, { dir: "rtl" });
  // Guards: the direction the page does scroll toward is reachable, an RTL page scrolled left fills a field on screen, and
  // an ordinary LTR page is unchanged.
  for (const [name, attrs, trapStyle, startX] of [
    ["absolute at left:-10000px on html dir=rtl (scrolls left)", { dir: "rtl" }, "top:10px;left:-10000px", undefined],
    ["absolute at left:-10000px under html writing-mode:vertical-rl", { style: "writing-mode:vertical-rl" }, "top:10px;left:-10000px", undefined],
    ["wide dir=rtl page scrolled to x=-1212 with the field on screen", { dir: "rtl" }, "top:10px;left:-1100px", -1212],
    ["absolute at left:10000px on an ordinary LTR page", {}, "top:10px;left:10000px", undefined],
  ] as const) {
    await load(page, `<form><input id="trap" name="username" style="position:absolute;${trapStyle};width:200px;height:32px"><input type="password" id="pw" style="position:absolute;top:60px;left:${attrs.dir === "rtl" && startX ? "-1100px" : "10px"}"></form><div style="width:2012px;height:10px"></div>`);
    await page.evaluate((a) => { for (const [k, v] of Object.entries(a)) document.documentElement.setAttribute(k, v); }, attrs);
    if (startX !== undefined) await page.evaluate((x) => window.scrollTo(x, 0), startX);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
    const hit = await canBeHit(page, "#trap");
    check(`guard ${name}: filled`, outcome === '{"filled":["username","password"],"skipped":[]}' && hit, `fill ${outcome}, elementFromPoint hits it: ${hit}`);
  }

  // 1b5b. The principal writing mode comes from `body` when it exists (CSS Writing Modes 4 §8), unless containment on html
  // or body stops the propagation. Each trap is a field no scroll can reach under the body's direction.
  const FAR_LEFT = '<input id="trap" name="username" style="position:absolute;top:10px;left:-500px;width:200px;height:32px">';
  await runTraps([
    ["absolute at left:10000px under html{direction:ltr} body{direction:rtl}", `<style>html{direction:ltr}body{direction:rtl}</style>${FAR_RIGHT}`],
    ["absolute at left:-500px under html{direction:rtl} body{direction:ltr}", `<style>html{direction:rtl}body{direction:ltr}</style>${FAR_LEFT}`],
    ["absolute at left:10000px under body{writing-mode:vertical-rl}", `<style>body{writing-mode:vertical-rl}</style>${FAR_RIGHT}`],
    ["absolute at left:-500px under html{writing-mode:vertical-rl} body{writing-mode:horizontal-tb}", `<style>html{writing-mode:vertical-rl}body{writing-mode:horizontal-tb}</style>${FAR_LEFT}`],
  ], true);
  // Guards: a right-to-left body on a wide page, scrolled so the field is on screen, is filled.
  await load(page, `<style>html{direction:ltr}body{direction:rtl}</style><form><input id="trap" name="username" style="position:absolute;top:10px;left:-1100px;width:200px;height:32px"><input type="password" id="pw" style="position:absolute;top:60px;left:-1100px"></form><div style="width:2012px;height:10px"></div>`);
  await page.evaluate(() => window.scrollTo(-1212, 0));
  const bodyRtl = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
  const bodyRtlHit = await canBeHit(page, "#trap");
  check("guard html{direction:ltr} body{direction:rtl} wide page scrolled to x=-1212, field at left:-1100px: filled",
    bodyRtl === '{"filled":["username","password"],"skipped":[]}' && bodyRtlHit, `fill ${bodyRtl}, elementFromPoint hits it: ${bodyRtlHit}`);

  // 1b5b2. Round 6: body direction or writing-mode combined with containment on html or on body. Whether `body`'s mode reaches the
  // viewport depends on that containment (CSS Writing Modes 4 §8, Containment 2 §2), so the expected answer is not guessed
  // here: for every combination the finder must fill the field exactly when the browser's own hit test can reach it.
  const MODES = ["html{direction:ltr}body{direction:rtl}", "html{direction:rtl}body{direction:ltr}", "body{writing-mode:vertical-rl}", "html{writing-mode:vertical-rl}body{writing-mode:horizontal-tb}"];
  const CONTAIN = ["", "html{contain:layout}", "body{contain:layout}", "html{contain:paint}", "body{contain:paint}", "body{contain:size}", "html{contain:style}"];
  // The fields lie wholly off screen (a sliver of a box near the edge is reachable, though its centre is not). The password is given a
  // physical size: in a vertical writing mode a bare input is 24 px wide and 206 px tall, and `contain: paint` on `html` clips its end.
  for (const mode of MODES) for (const contain of CONTAIN) for (const left of [10000, -2000]) {
    await load(page, `<style>${mode}${contain}</style><form><input id="trap" name="username" style="position:absolute;top:10px;left:${left}px;width:200px;height:32px"><input type="password" id="pw" style="position:absolute;top:60px;left:10px;width:150px;height:24px"></form><div style="width:900px;height:200px"></div>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
    const hit = await canBeHit(page, "#trap");
    const filledUser = outcome === '{"filled":["username","password"],"skipped":[]}';
    check(`direction/mode + containment [${mode}${contain ? " " + contain : ""}] field at left:${left}px: filled exactly when the browser can hit it`,
      filledUser === hit && (filledUser || outcome === '{"filled":["password"],"skipped":["username"]}'), `fill ${outcome}, elementFromPoint hits it: ${hit}`);
  }

  // 1b5c. A field outside `<body>` (a direct child of `<html>`, tied to a form with `form=`) never has body above it, but
  // body's `overflow-x: hidden` still goes to the viewport and locks it (CSS Overflow 3 §3.3). A person cannot scroll x, so
  // a field at left:10000px is out of reach (the hit test, which does not scroll a locked axis, agrees).
  for (const [name, css, expectUser] of [
    ["absolute at left:10000px, a child of <html>, under body{overflow-x:hidden}", "body{overflow-x:hidden}", false],
    ["absolute at left:10000px, a child of <html>, with no overflow lock (scrolls)", "", true],
  ] as const) {
    await load(page, `<style>${css}</style><form id="f"><input type="password" id="pw"></form>`);
    await page.evaluate(() => {
      document.documentElement.insertAdjacentHTML("beforeend", '<input id="trap" name="username" form="f" style="position:absolute;top:10px;left:10000px;width:200px;height:32px">');
    });
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-o" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const hit = await canBeHit(page, "#trap");
    check(`${expectUser ? "guard" : "trap"} ${name}: ${expectUser ? "filled" : "not filled, not hittable"}`,
      expectUser ? value === "alex@example.com" && hit : value === "" && !hit, `fill ${outcome}, trap value ${JSON.stringify(value)}, elementFromPoint hits it: ${hit}`);
  }

  // 1b8. Paint-only hiding: a mask or a filter can leave a roomy box with nothing painted while hit-testing still succeeds, so
  // `elementFromPoint` proves nothing. The proof is pixels: the field is #ff0000 on a white page, and a screenshot of its box
  // counts the pixels that differ from white. Every trap must count 0 and not be scanned or filled; every guard must paint
  // something and be filled. (Opacity 0.01 is a trap in the same way; a filter's opacity() counts like `opacity`.)
  const painted = async (selector: string, on: Page = page): Promise<number> => {
    // A fill scrolls the page to the fields it writes (as a person would); count the pixels where the page started.
    await on.evaluate(() => scrollTo(0, 0));
    const box = await on.locator(selector).boundingBox();
    if (!box) return 0;
    // Only the part inside the viewport can be seen, and a screenshot clip outside it is an error (a box a perspective or a
    // scale pushed past the edge): none of it in view paints nothing.
    const view = (on.viewportSize() ?? { width: 1280, height: 720 });
    const x = Math.max(0, box.x), y = Math.max(0, box.y);
    const width = Math.min(view.width, box.x + box.width) - x, height = Math.min(view.height, box.y + box.height) - y;
    if (width <= 0 || height <= 0) return 0;
    const png = (await on.screenshot({ clip: { x, y, width, height } })).toString("base64");
    return on.evaluate(async (b64) => {
      const bitmap = await createImageBitmap(await (await fetch(`data:image/png;base64,${b64}`)).blob());
      const ctx = new OffscreenCanvas(bitmap.width, bitmap.height).getContext("2d")!;
      ctx.drawImage(bitmap, 0, 0);
      const data = ctx.getImageData(0, 0, bitmap.width, bitmap.height).data;
      let count = 0;
      for (let i = 0; i < data.length; i += 4) if (data[i]! < 250 || data[i + 1]! < 250 || data[i + 2]! < 250) count++;
      return count;
    }, png);
  };
  const SVG_DEFS = '<svg width="0" height="0"><mask id="m"></mask><filter id="f"><feFlood flood-opacity="0"/></filter></svg>';
  const PAINT_FIELD = '<input id="trap" name="username" style="display:block;border:0;background:#ff0000;width:200px;height:32px">';
  const OPAQUE = "linear-gradient(#000,#000)";
  for (const [name, style, expectPainted] of [
    ["mask-size:0", `mask-image:${OPAQUE};mask-size:0`, false],
    ["mask-position offscreen with no-repeat", `mask-image:${OPAQUE};mask-repeat:no-repeat;mask-position:-9999px 0`, false],
    ["a transparent gradient mask", "mask-image:linear-gradient(transparent,transparent)", false],
    ["an SVG mask:url(#m) with an empty mask", "mask:url(#m)", false],
    ["mask-mode:luminance over a black gradient", `mask-image:${OPAQUE};mask-mode:luminance`, false],
    ["two opaque layers with mask-composite:exclude", `mask-image:${OPAQUE},${OPAQUE};mask-composite:exclude`, false],
    ["filter:opacity(0)", "filter:opacity(0)", false],
    ["filter:opacity(0.01)", "filter:opacity(0.01)", false],
    ["filter:opacity(1%)", "filter:opacity(1%)", false],
    ["filter:opacity(0.5) opacity(0.01), two opacity() in one list", "filter:opacity(0.5) opacity(0.01)", false],
    ["filter:url(#f) with an empty flood", "filter:url(#f)", false],
    // Guards: still painted, so still filled.
    ["an opaque gradient mask", `mask-image:${OPAQUE}`, true],
    ["a fading gradient mask (scroll fade)", "mask-image:linear-gradient(transparent,#000 1rem,#000 calc(100% - 1rem),transparent)", true],
    ["mask-image:none,none", "mask-image:none,none", true],
    ["filter:opacity(50%)", "filter:opacity(50%)", true],
    ["filter:opacity(1) blur(0px)", "filter:opacity(1) blur(0px)", true],
    ["filter:grayscale(1)", "filter:grayscale(1)", true],
    // `brightness(0)` and `blur(100px)` paint a black box and a smear, so they are not "no paint" rows here; the filter allowlist
    // refuses them anyway (a field outside brightness 0.5 to 1.5 or blur 2 px is not one a person can read), in the 1i rows and the unit tests.
  ] as const) {
    await load(page, `${SVG_DEFS}<form><div id="w" style="width:300px;height:80px;${style}">${PAINT_FIELD}</div><input type="password" id="pw" style="display:block"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const pixels = await painted("#trap");
    check(`${expectPainted ? "guard" : "trap"} paint-only ${name}: ${expectPainted ? "painted and filled" : "no paint, not filled"}`,
      expectPainted ? pixels > 0 && value === "alex@example.com" : pixels === 0 && value === "" && outcome === '{"filled":["password"],"skipped":["username"]}',
      `fill ${outcome}, trap value ${JSON.stringify(value)}, painted pixels ${pixels}`);
  }

  // 1b8b. Round 6: masks fail closed. Every mask the allowlist cannot prove opaque over the field is refused, and these twelve
  // measured to paint nothing while hit-testing succeeds (the round-5 denylist let them through). Guards are our own UI's
  // computed shapes (packages/ui .ui-scroll-fade, shell side-fade) and the multi-layer fades, which paint and must fill.
  const TP = "url(&quot;data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=&quot;)";
  const box = (style: string, field = PAINT_FIELD) => `<div id="w" style="width:300px;height:80px;${style}">${field}</div>`;
  const ABS_FIELD = '<input id="trap" name="username" style="position:absolute;top:5px;left:0;display:block;border:0;background:#ff0000;width:200px;height:32px">';
  const UI_FADES = [
    "linear-gradient(#000 calc(100% - 1.375rem), transparent)", "linear-gradient(transparent, #000 1.375rem)",
    "linear-gradient(90deg, #000 calc(100% - 0.875rem), transparent)", "linear-gradient(90deg, transparent, #000 0.875rem)",
    "linear-gradient(90deg, transparent, #000 0.875rem, #000 calc(100% - 0.875rem), transparent)",
    "linear-gradient(transparent, #000 1.375rem, #000 calc(100% - 1.375rem), transparent)",
    "linear-gradient(90deg, transparent 12px, #000 60px, #000 calc(100% - 60px), transparent calc(100% - 12px))",
    "linear-gradient(90deg, #000 0, #000 calc(100% - 60px), transparent calc(100% - 12px))",
  ];
  for (const [name, html, expectPainted] of [
    ["-webkit-mask-box-image: transparent gradient", box("-webkit-mask-box-image:linear-gradient(transparent,transparent);height:200px"), false],
    ["-webkit-mask-box-image-source: transparent png", box(`-webkit-mask-box-image-source:${TP};height:200px`), false],
    ["mask-image: image-set(transparent png)", box(`mask-image:image-set(${TP} 1x)`), false],
    ["gradient of alpha 0.01", box("mask-image:linear-gradient(rgba(0,0,0,0.01),rgba(0,0,0,0.01))"), false],
    ["gradient of oklch(0 0 0 / 0) stops", box("mask-image:linear-gradient(oklch(0 0 0 / 0),oklch(0 0 0 / 0))"), false],
    ["gradient of color(srgb 0 0 0 / 0) stops", box("mask-image:linear-gradient(color(srgb 0 0 0 / 0),color(srgb 0 0 0 / 0))"), false],
    ["radial-gradient(circle 0px at 0 0)", box("mask-image:radial-gradient(circle 0px at 0 0,#000,transparent)"), false],
    ["conic-gradient with 0deg stops", box("mask-image:conic-gradient(from 0deg,#000 0deg 0deg,transparent 0deg)"), false],
    ["transparent 99%, field at the top", box("mask-image:linear-gradient(transparent 99%,#000 100%);height:200px"), false],
    ["mask-size 0.1px no-repeat", box("mask-image:linear-gradient(#000,#000);mask-size:0.1px 0.1px;mask-repeat:no-repeat"), false],
    ["mask-position 200% 0% with a 10px tile", box("mask-image:linear-gradient(#000,#000);mask-size:10px;mask-repeat:no-repeat;mask-position:200% 0%"), false],
    ["mask-position calc(100% + 20px) 0px with a 10px tile", box("mask-image:linear-gradient(#000,#000);mask-size:10px;mask-repeat:no-repeat;mask-position:calc(100% + 20px) 0px"), false],
    ["a 10px tile at 0,0 on 300x120, field at top 50px", box("height:120px;padding-top:0;position:relative;mask-image:linear-gradient(#000,#000);mask-size:10px;mask-repeat:no-repeat;mask-position:0 0", '<input id="trap" name="username" style="position:absolute;top:50px;left:20px;display:block;border:0;background:#ff0000;width:200px;height:32px">'), false],
    ["mask-clip content-box, field in the padding", box("position:relative;height:30px;padding-top:80px;mask-image:linear-gradient(#000,#000);mask-clip:content-box", ABS_FIELD), false],
    // Guards.
    ...UI_FADES.map((fade, i) => [`our own UI fade #${i + 1}: ${fade}`, box(`padding:30px 20px;height:120px;width:300px;-webkit-mask-image:${fade};mask-image:${fade}`), true] as const),
    ["2D scroll fade: two linear gradients, mask-composite:intersect", box("padding:30px 20px;height:120px;mask-image:linear-gradient(transparent,#000 1.375rem,#000 calc(100% - 1.375rem),transparent),linear-gradient(90deg,transparent,#000 0.875rem,#000 calc(100% - 0.875rem),transparent);mask-composite:intersect"), true],
    ["opaque layer added over a clear one", box("mask-image:linear-gradient(#000,#000),linear-gradient(transparent,transparent);mask-composite:add"), true],
  ] as const) {
    await load(page, `${SVG_DEFS}<form>${html}<input type="password" id="pw" style="display:block"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const pixels = await painted("#trap");
    check(`${expectPainted ? "guard" : "trap"} mask allowlist ${name}: ${expectPainted ? "painted and filled" : "no paint, not filled"}`,
      expectPainted ? pixels > 0 && value === "alex@example.com" : pixels === 0 && value === "" && outcome === '{"filled":["password"],"skipped":["username"]}',
      `fill ${outcome}, trap value ${JSON.stringify(value)}, painted pixels ${pixels}`);
  }

  // 1b8c. Round 7: a mask's stops are in the masked box's own coordinates and the field's rectangle is in the viewport, so a flip,
  // rotation, scale, zoom, motion path or perspective on the masked box or any box above it makes them disagree. Each trap here
  // painted 0 red pixels in Chromium 158 and was filled by the round-6 code; the guards are our own fade under plain boxes and
  // a warp with no mask anywhere.
  const SPACE_FIELD = (extra = "") => `<input id="trap" name="username" style="display:block;border:0;background:#ff0000;width:100px;height:32px;${extra}">`;
  const MASK_V = "mask-image:linear-gradient(transparent 60%,#000 60%)", MASK_H = "mask-image:linear-gradient(90deg,transparent 40%,#000 40%)";
  const MASK_PX = "mask-image:linear-gradient(90deg,transparent 110px,#000 110px)", MASK_PX_REV = "mask-image:linear-gradient(90deg,#000 100px,transparent 100px)";
  const spaced = (above: string, mask: string, field = SPACE_FIELD()) => `<div style="${above}"><div style="width:300px;height:200px;${mask}">${field}</div></div>`;
  for (const [name, html, expectPainted] of [
    ["an ancestor with scaleY(-1)", spaced("transform:scaleY(-1)", MASK_V), false],
    ["an ancestor with scaleX(-1)", spaced("transform:scaleX(-1)", MASK_H), false],
    ["an ancestor with rotate(180deg)", spaced("transform:rotate(180deg)", MASK_H), false],
    ["an ancestor with rotate(90deg)", spaced("width:300px;transform:rotate(90deg)", MASK_H), false],
    ["an ancestor with scale: 1 -1", spaced("scale:1 -1", MASK_V), false],
    ["an ancestor with rotate: 180deg", spaced("rotate:180deg", MASK_H), false],
    ["an ancestor with scale(2) and a px stop", spaced("transform-origin:0 0;transform:scale(2)", MASK_PX, SPACE_FIELD("margin-left:60px;width:40px")), false],
    ["zoom: 2 on the masked box", spaced("", `zoom:2;${MASK_PX}`, SPACE_FIELD("margin-left:60px;width:40px")), false],
    ["zoom: 2 on an ancestor", spaced("zoom:2", MASK_PX, SPACE_FIELD("margin-left:60px;width:40px")), false],
    ["zoom: 0.5 on the masked box", spaced("", `zoom:0.5;${MASK_PX_REV}`, SPACE_FIELD("margin-left:100px;width:40px")), false],
    ["zoom: 0.5 on an ancestor", spaced("zoom:0.5", MASK_PX_REV, SPACE_FIELD("margin-left:100px;width:40px")), false],
    ["offset-path with offset-rotate: 180deg on the masked box", spaced("", `offset-path:path('M150 100');offset-rotate:180deg;${MASK_H}`), false],
    ["offset-path with offset-rotate: 180deg on an ancestor", spaced("width:300px;height:200px;offset-path:path('M150 100');offset-rotate:180deg", MASK_H), false],
    // Both of these were already refused in round 6 (the masked box's own translate); they pin that the new rule keeps them so.
    ["a perspective ancestor with translate: 0 0 100px on the masked box", `<div style="perspective:200px;width:300px"><div style="translate:0 0 100px;width:300px;height:200px;${MASK_PX_REV}">${SPACE_FIELD("margin-left:100px;width:20px")}</div></div>`, false],
    ["a perspective ancestor with translate: 0 0 100px on the masked box's parent", `<div style="perspective:200px;width:300px"><div style="translate:0 0 100px;width:300px;height:200px"><div style="width:300px;height:200px;${MASK_PX_REV}">${SPACE_FIELD("margin-left:100px;width:20px")}</div></div></div>`, false],
    // Guards.
    ["our own scroll fade under plain boxes", spaced("padding:10px", "padding:30px 20px;mask-image:linear-gradient(transparent,#000 1.375rem,#000 calc(100% - 1.375rem),transparent)"), true],
    ["a scale(2) ancestor with no mask anywhere", spaced("transform-origin:0 0;transform:scale(2)", ""), true],
    ["a zoom: 2 ancestor with no mask anywhere", spaced("zoom:2", ""), true],
  ] as const) {
    // The password sits 500 px down, clear of the rotated, scaled and perspective boxes that grow over the flow below them.
    await load(page, `<form>${html}<input type="password" id="pw" style="display:block;margin-top:500px"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const pixels = await painted("#trap");
    check(`${expectPainted ? "guard" : "trap"} mask space ${name}: ${expectPainted ? "painted and filled" : "no paint, not filled"}`,
      expectPainted ? pixels > 0 && value === "alex@example.com" : pixels === 0 && value === "" && outcome === '{"filled":["password"],"skipped":["username"]}',
      `fill ${outcome}, trap value ${JSON.stringify(value)}, painted pixels ${pixels}`);
  }

  // 1b8d. Round 7: a mask is judged over the field's central band (its extent inset by min(4 px, a quarter) on the gradient axis), so
  // a field whose first pixels lie in our own 22 px scroll fade is still filled, while a mask that hides the middle and shows only
  // the field's edges is refused although those edges do paint. The pixel count is the proof either way: a guard must show most of
  // the field (75% or more of its area), and a trap must show something (its edges) and less than 80% of it: a mask that hides any
  // part of the band is refused, however wide the visible edges are (12 px edges on a 34 px box still show 75% of it).
  // The field's box with its default 1 px by 2 px padding: 204 x 34 (100 px wide: 104 x 34).
  const FIELD_AREA = 204 * 34;
  const FADE = "mask-image:linear-gradient(transparent,#000 1.375rem,#000 calc(100% - 1.375rem),transparent)";
  const hideMiddle = (edge: number, angle = "") => `mask-image:linear-gradient(${angle}#000 ${edge}px,transparent ${edge}px,transparent calc(100% - ${edge}px),#000 calc(100% - ${edge}px))`;
  for (const [name, html, expectFilled] of [
    ["a field 0 px into our scroll fade", box(`padding:0 20px;height:120px;width:300px;${FADE}`), true],
    ["a field 1 px into our scroll fade", box(`padding:1px 20px;height:120px;width:300px;${FADE}`), true],
    ["a field 2 px into our scroll fade", box(`padding:2px 20px;height:120px;width:300px;${FADE}`), true],
    ["mask-size: 100% 100% over an opaque layer", box("mask-image:linear-gradient(#000,#000);mask-size:100% 100%"), true],
    ["mask-position: 0px 0px (computed from `0 0`) over an opaque layer", box("mask-image:linear-gradient(#000,#000);mask-position:0 0"), true],
    ["mask-size: 100% 100%, mask-position: 0 0 and no-repeat over an opaque layer", box("mask-image:linear-gradient(#000,#000);mask-size:100% 100%;mask-position:0 0;mask-repeat:no-repeat"), true],
    ["a mask that hides only the top 3 px", box("mask-image:linear-gradient(transparent 3px,#000 3px)"), true],
    ...[1, 3, 4, 5, 8, 12].map((edge) => [`a mask that shows only ${edge} px at the top and bottom edges`, `<div style="width:200px;height:32px;${hideMiddle(edge)}">${PAINT_FIELD}</div>`, false] as const),
    ["a mask that shows only 4 px at the left and right edges", `<div style="width:100px;height:32px;${hideMiddle(4, "90deg,")}">${PAINT_FIELD.replace("width:200px", "width:100px")}</div>`, false],
  ] as const) {
    await load(page, `${SVG_DEFS}<form>${html}<input type="password" id="pw" style="display:block"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const pixels = await painted("#trap");
    const area = name.includes("left and right") ? 104 * 34 : FIELD_AREA;
    check(`${expectFilled ? "guard" : "trap"} mask band ${name}: ${expectFilled ? "mostly painted and filled" : "edges paint, the middle does not, not filled"}`,
      expectFilled ? pixels >= 0.75 * area && value === "alex@example.com" : pixels > 0 && pixels < 0.8 * area && value === "" && outcome === '{"filled":["password"],"skipped":["username"]}',
      `fill ${outcome}, trap value ${JSON.stringify(value)}, painted pixels ${pixels} of ${area}`);
  }

  // 1b8e. Round 8 A: transform, scale, perspective and offset-path stop at the top layer, but `zoom` keeps multiplying through a
  // modal dialog or an open popover (the top-layer box's own computed zoom reads 1). Each trap here painted 0 red pixels in
  // Chromium 158 and was filled by the round-7 code: a 90deg mask with a px stop under a zoom above the top-layer box.
  const TOP_MASKED = `<div style="width:300px;height:200px;${MASK_PX}">${SPACE_FIELD("margin-left:60px;width:40px")}</div>`;
  const topBox = (kind: "dialog" | "popover", above: string, inner = TOP_MASKED) =>
    kind === "dialog" ? `<div style="${above}"><dialog id="d" style="padding:0;border:0;margin:0">${inner}</dialog></div>`
      : `<div style="${above}"><div id="d" popover style="padding:0;border:0;margin:0;inset:0 auto auto 0">${inner}</div></div>`;
  for (const [name, html, open, expectPainted] of [
    ["div{zoom:2} > dialog", topBox("dialog", "zoom:2"), "d.showModal()", false],
    ["html{zoom:2} + dialog", topBox("dialog", ""), "document.documentElement.style.zoom='2'; d.showModal()", false],
    ["body{zoom:2} + popover", topBox("popover", ""), "document.body.style.zoom='2'; d.showPopover()", false],
    ["div{zoom:2} > popover", topBox("popover", "zoom:2"), "d.showPopover()", false],
    // Guards: no mask below, or no zoom above.
    ["div{zoom:2} > dialog with no mask below", topBox("dialog", "zoom:2", SPACE_FIELD()), "d.showModal()", true],
    ["dialog with a mask below and no zoom", topBox("dialog", "", `<div style="width:300px;height:200px;${MASK_PX_REV}">${SPACE_FIELD("margin-left:0;width:40px")}</div>`), "d.showModal()", true],
  ] as const) {
    await load(page, `<form>${html}</form>`);
    await page.evaluate((js) => { const d = document.querySelector("#d") as any; eval(js); }, open);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const pixels = await painted("#trap");
    check(`${expectPainted ? "guard" : "trap"} zoom above the top layer ${name}: ${expectPainted ? "painted and filled" : "no paint, not filled"}`,
      expectPainted ? pixels > 0 && value === "alex@example.com" : pixels === 0 && value === "",
      `fill ${outcome}, trap value ${JSON.stringify(value)}, painted pixels ${pixels}`);
  }

  // 1b8f. Round 8 B: the walk met a masked box before its own clip-path and before the clips above it, so a mask was judged over
  // the whole field. A 4 px clip over a mask whose transparent part is exactly that 4 px (a 4 px stop is refused at the band's edge already; the password field is spaced away so its focus ring does not land in the box) painted 0 red pixels and was filled.
  const HIDE_TOP = "mask-image:linear-gradient(transparent 3.99px,#000 3.99px)", HIDE_LEFT = "mask-image:linear-gradient(90deg,transparent 3.99px,#000 3.99px)";
  const clipped = (outer: string, inner: string) => `<div style="${outer}"><div style="width:200px;height:32px;${inner}">${PAINT_FIELD}</div></div>`;
  for (const [name, html, expectPainted] of [
    ["clip-path on the masked box", clipped("", `clip-path:inset(0 0 28px 0);${HIDE_TOP}`), false],
    ["clip-path and the mask on the input along x", `<div style="width:200px;height:32px">${PAINT_FIELD.replace('style="', `style="clip-path:inset(0 200px 0 0);${HIDE_LEFT};`)}</div>`, false],
    ["an outer 4 px clip-path above the mask", clipped("clip-path:inset(0 0 28px 0)", HIDE_TOP), false],
    ["an outer 4 px overflow:clip above the mask", clipped("width:200px;height:4px;overflow:clip", HIDE_TOP), false],
    ["an outer 4 px contain:paint above the mask", clipped("width:200px;height:4px;contain:paint", HIDE_TOP), false],
    ["an outer clip:rect above the mask", clipped("position:absolute;top:8px;left:8px;width:200px;height:32px;clip:rect(0 200px 4px 0)", HIDE_TOP), false],
    // Guards: our own scroll fade under a clip and the same clips with no mask.
    ["our scroll fade under an overflow:clip box", clipped("width:200px;height:34px;overflow:clip", `padding:0;${FADE}`), true],

  ] as const) {
    await load(page, `<form>${html}<input type="password" id="pw" style="display:block;margin-top:80px"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const pixels = await painted("#trap");
    check(`${expectPainted ? "guard" : "trap"} mask after clips ${name}: ${expectPainted ? "painted and filled" : "no paint, not filled"}`,
      expectPainted ? pixels > 0 && value === "alex@example.com" : pixels === 0 && value === "" && outcome === '{"filled":["password"],"skipped":["username"]}',
      `fill ${outcome}, trap value ${JSON.stringify(value)}, painted pixels ${pixels}`);
  }

  // Round 10 (hit test): a field clipped to a 4 px strip has its centre clipped away, so the browser's own hit test refuses it
  // (it was filled when the clip was modelled in script). The strip does paint; a person sees a sliver that is no login.
  await load(page, `<form>${clipped("clip-path:inset(0 0 28px 0)", "")}<input type="password" id="pw" style="display:block;margin-top:80px"></form>`);
  const sliver = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
  const sliverPixels = await painted("#trap");
  check("trap a 4 px clip-path strip: its centre is clipped away, so it is not filled although the strip paints",
    sliver === '{"filled":["password"],"skipped":["username"]}' && sliverPixels > 0, `fill ${sliver}, painted pixels ${sliverPixels}`);

  // 1b8g. Round 8 C: an `<svg viewBox>` around a `<foreignObject>` scales what is inside it without any CSS property, so a mask
  // inside the foreignObject has px stops in unscaled units while the field's rectangle is in scaled ones.
  const inSvg = (width: number, height: number, viewBox: string, inner: string) =>
    `<svg width="${width}" height="${height}" viewBox="${viewBox}" style="display:block"><foreignObject x="0" y="0" width="${viewBox.split(" ")[2]!}" height="${viewBox.split(" ")[3]!}">${inner}</foreignObject></svg>`;
  for (const [name, html, expectPainted] of [
    ["viewBox at 2x with a px stop", inSvg(300, 200, "0 0 150 100", `<div style="width:150px;height:100px;${MASK_PX}">${SPACE_FIELD("margin-left:60px;width:40px")}</div>`), false],
    ["viewBox at 0.5x with a px stop", inSvg(300, 200, "0 0 600 400", `<div style="width:600px;height:400px;${MASK_PX_REV}">${SPACE_FIELD("margin-left:100px;width:40px")}</div>`), false],
    // Guards: the same viewBox with no mask, and a mask above the svg (the field's rectangle already includes the scaling).
    ["viewBox at 2x with no mask", inSvg(300, 200, "0 0 150 100", `<div style="width:150px;height:100px">${SPACE_FIELD("width:40px")}</div>`), true],
    ["a fading mask above an svg at 2x (the svg is between the field and the mask)", `<div style="width:300px;height:200px;${FADE}">${inSvg(300, 200, "0 0 150 100", `<div style="width:150px;height:100px">${SPACE_FIELD("width:40px")}</div>`)}</div>`, true],
  ] as const) {
    await load(page, `<form>${html}<input type="password" id="pw" style="display:block"></form>`);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    const pixels = await painted("#trap");
    check(`${expectPainted ? "guard" : "trap"} svg viewBox ${name}: ${expectPainted ? "painted and filled" : "no paint, not filled"}`,
      expectPainted ? pixels > 0 && value === "alex@example.com" : pixels === 0 && value === "",
      `fill ${outcome}, trap value ${JSON.stringify(value)}, painted pixels ${pixels}`);
  }

  // 1b8h. Round 8 D: `createElementNS(XHTML, "a:div")` has tagName "A:DIV" and localName "div", is an HTMLDivElement and can attach a
  // shadow root; `a:dialog` is a real HTMLDialogElement that `getElementsByTagName("dialog")` misses. A modal opened on one blocks
  // the page, so a field outside it that the browser cannot hit must not be filled. Ground truth is `elementFromPoint`. (The dialogs hold no
  // field of their own: with one, the filler would pick that form and the trap's value would stay empty for another reason.)
  const NS_SETUP = `const XHTML = "http://www.w3.org/1999/xhtml";
    const make = (name) => { const el = document.createElementNS(XHTML, name); el.innerHTML = "<button>Close</button>"; return el; };`;
  for (const [name, setup, expectBlocked] of [
    ["an a:div host with an open shadow modal", `${NS_SETUP}
      const h = document.createElementNS(XHTML, "a:div"); document.body.append(h); const r = h.attachShadow({ mode: "open" });
      const d = document.createElement("dialog"); r.append(d); d.showModal();`, true],
    ["an a:dialog in the light DOM", `${NS_SETUP} const d = make("a:dialog"); document.body.append(d); d.showModal();`, true],
    ["an a:dialog in a shadow root", `${NS_SETUP}
      const h = document.createElement("div"); document.body.append(h); const r = h.attachShadow({ mode: "open" });
      const d = make("a:dialog"); r.append(d); d.showModal();`, true],
    // Guards: the same dialogs left closed block nothing, and an SVG element named dialog is no modal.
    ["a closed a:dialog", `${NS_SETUP} const d = make("a:dialog"); document.body.append(d);`, false],
    ["a closed a:dialog in a shadow root of an a:div", `${NS_SETUP}
      const h = document.createElementNS(XHTML, "a:div"); document.body.append(h); const r = h.attachShadow({ mode: "open" });
      r.append(make("a:dialog"));`, false],
  ] as const) {
    await load(page, `<form><input id="trap" name="username" style="display:block;width:200px;height:32px"><input type="password" id="pw" style="display:block"></form>`);
    await page.evaluate((js) => { new Function(js)(); }, setup);
    const hit = await canBeHit(page, "#trap");
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    check(`${expectBlocked ? "trap" : "guard"} prefixed names ${name}: ${expectBlocked ? "blocked by the modal, not filled" : "nothing blocks it, filled"}`,
      expectBlocked ? !hit && value === "" : hit && value === "alex@example.com", `hit ${hit}, fill ${outcome}, trap value ${JSON.stringify(value)}`);
  }
  // A real login inside an a:div's open shadow root is found (it was skipped as a host before) and filled, an a:input is found.
  await load(page, "<body></body>");
  await page.evaluate(() => {
    const h = document.createElementNS("http://www.w3.org/1999/xhtml", "a:div"); document.body.append(h);
    h.attachShadow({ mode: "open" }).innerHTML = '<form><input name="login" id="u"><input type="password" id="p"></form>';
    const i = document.createElementNS("http://www.w3.org/1999/xhtml", "a:input"); i.setAttribute("type", "password"); i.id = "prefixed";
    document.body.append(i);
  });
  const prefixedScan = JSON.stringify(await page.evaluate(() => (window as any).__scan()));
  check("prefixed names: a login inside an a:div shadow root is found", prefixedScan === '{"fields":["username","password"]}', prefixedScan);
  const prefixedInput = await page.evaluate(() => { const i = document.getElementById("prefixed") as HTMLInputElement; return [i instanceof HTMLInputElement, i.tagName, i.type]; });
  check("prefixed names: an a:input is a real HTMLInputElement", JSON.stringify(prefixedInput) === '[true,"A:INPUT","password"]', JSON.stringify(prefixedInput));

  // A pair of a:input fields (real HTMLInputElements, tagName "A:INPUT") is found, drawn and filled like any other pair, and one
  // hidden by a clip is refused the same way: the audit found no path that handles them differently once found by localName.
  await load(page, "<body></body>");
  await page.evaluate(() => {
    const X = "http://www.w3.org/1999/xhtml", f = document.createElementNS(X, "form");
    for (const [id, type, style] of [["pu", "text", ""], ["pp", "password", ""], ["pt", "text", "position:absolute;clip-path:inset(100%)"]] as [string, string, string][]) {
      const i = document.createElementNS(X, "a:input") as HTMLInputElement; i.id = id; i.setAttribute("type", type); i.setAttribute("name", id === "pt" ? "username" : "login"); i.setAttribute("style", style + ";display:block;width:200px;height:32px"); f.append(i);
    }
    document.body.append(f);
  });
  const prefixedFill = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-p" })));
  const prefixedValues = JSON.stringify(await page.evaluate(() => ["pu", "pp", "pt"].map((id) => (document.getElementById(id) as HTMLInputElement).value)));
  check("prefixed names: a:input fields are filled, a clipped one is not", prefixedValues === '["alex@example.com","pw-p",""]', `fill ${prefixedFill}, values ${prefixedValues}`);

  // 1b6. The top layer (a modal dialog, an open popover) is drawn outside its ancestors' clips, transforms and opacity, so a
  // real login in a modal inside a transformed, faded, 0x0 overflow:hidden box is filled; a clip inside the modal still
  // hides a field. Each is proven by the browser's own hit test.
  const CRUSHED = "transform:translateZ(0);overflow:hidden;opacity:0.05;width:0;height:0";
  const LOGIN = '<input id="trap" name="username" style="width:200px;height:32px"><input type="password" id="pw" style="width:200px;height:32px">';
  for (const [name, html, open, expectFilled] of [
    ["showModal() inside a transformed, faded, 0x0 overflow:hidden box", `<div style="${CRUSHED}"><dialog id="d" style="padding:0">${LOGIN}</dialog></div>`, "d.showModal()", true],
    ["showPopover() inside a transformed, faded, 0x0 overflow:hidden box", `<div style="${CRUSHED}"><div id="d" popover style="padding:0">${LOGIN}</div></div>`, "d.showPopover()", true],
    ["a modal dialog with position:static (computed absolute) inside the crushed box", `<div style="${CRUSHED}"><dialog id="d" style="padding:0;position:static">${LOGIN}</dialog></div>`, "d.showModal()", true],
    ["a 0x0 overflow:hidden wrapper inside a modal dialog", `<div style="${CRUSHED}"><dialog id="d" style="padding:0"><div style="overflow:hidden;width:0;height:0"><input id="trap" name="username" style="width:200px;height:32px"></div><input type="password" id="pw" style="width:200px;height:32px"></dialog></div>`, "d.showModal()", false],
  ] as const) {
    await load(page, `<form>${html}</form>`);
    await page.evaluate((js) => { const d = document.querySelector("#d") as any; eval(js); }, open);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
    const hit = await canBeHit(page, "#trap");
    const user = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    check(`${expectFilled ? "guard" : "trap"} ${name}: ${expectFilled ? "filled" : "not filled"}`,
      expectFilled ? outcome === '{"filled":["username","password"],"skipped":[]}' && hit : user === "" && !hit && outcome === '{"filled":["password"],"skipped":["username"]}',
      `fill ${outcome}, elementFromPoint hits it: ${hit}`);
  }

  // 1b7. While a modal dialog is open, everything outside the topmost modal is blocked (inert, behind its backdrop; HTML
  // §4.11.4): no one can type there, so the finder refuses it. A non-modal dialog or an open popover blocks nothing. The
  // proof for a refusal is the browser's own hit test; for a stacked pair, the lower modal is blocked too.
  const FORM = '<input id="trap" name="username" style="width:200px;height:32px"><input type="password" id="pw" style="width:200px;height:32px">';
  for (const [name, html, open, expectFilled] of [
    ["a form behind a 10x10 modal", `<form>${FORM}</form><dialog id="d" style="width:10px;height:10px;padding:0;margin:auto">x</dialog>`, "d.showModal()", false],
    ["a form in the lower of two stacked modals", `<dialog id="low" style="padding:0"><form>${FORM}</form></dialog><dialog id="d" style="width:10px;height:10px;padding:0">x</dialog>`, "low.showModal(); d.showModal()", false],
    ["a form inside the topmost modal", `<dialog id="d" style="padding:0"><form>${FORM}</form></dialog>`, "d.showModal()", true],
    ["a form in the topmost of two stacked modals", `<dialog id="low" style="width:10px;height:10px;padding:0">x</dialog><dialog id="d" style="padding:0"><form>${FORM}</form></dialog>`, "low.showModal(); d.showModal()", true],
    ["a form beside an open popover (not modal)", `<form>${FORM}</form><div id="d" popover style="width:10px;height:10px;padding:0">x</div>`, "d.showPopover()", true],
    ["a form beside a non-modal dialog opened with show()", `<form>${FORM}</form><dialog id="d" style="width:10px;height:10px;padding:0">x</dialog>`, "d.show()", true],
  ] as const) {
    await load(page, html);
    await page.evaluate((js) => { const d = document.querySelector("#d") as any, low = document.querySelector("#low") as any; eval(js); }, open);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-m" })));
    const hit = await canBeHit(page, "#trap");
    const values = await page.evaluate(() => [...document.querySelectorAll("input")].map((input) => input.value).join(","));
    check(`${expectFilled ? "guard" : "trap"} ${name}: ${expectFilled ? "filled" : "not filled, not hittable"}`,
      expectFilled ? outcome === '{"filled":["username","password"],"skipped":[]}' && hit : outcome === '{"filled":[],"skipped":["username","password"]}' && values === "," && !hit,
      `fill ${outcome}, values ${JSON.stringify(values)}, elementFromPoint hits the user name field: ${hit}`);
  }

  // 1b7b. Round 6: the top layer is document-wide, so a modal opened inside a shadow root (open or closed) blocks the light DOM and
  // every other tree just as a light-DOM one does, and a login inside the topmost shadow-root modal still fills. `:modal` is not
  // reachable through `document.querySelector`, so the finder walks the roots it already walks. Each page records its closed
  // roots as they are attached and hands the finder an opener over them, as in 1c3.
  const SHADOW_LOGIN = '<input id="su" name="username" style="width:200px;height:32px"><input type="password" id="sp" style="width:200px;height:32px">';
  const LIGHT_FORM = '<form><input id="trap" name="username" style="width:200px;height:32px"><input type="password" id="pw" style="width:200px;height:32px"></form>';
  const SHADOW_SETUP = `(mode, html) => {
    window.__closed = window.__closed || new WeakMap();
    const closed = window.__closed;
    window.__opener = (element) => element.shadowRoot ?? closed.get(element);
    const host = document.querySelector("#host");
    const root = host.attachShadow({ mode });
    closed.set(host, root);
    root.innerHTML = html;
    return root;
  }`;
  for (const [name, html, mode, after] of [
    ["a light-DOM form behind a modal in an open shadow root", `<div id="host"></div>${LIGHT_FORM}`, "open", ""],
    ["a light-DOM form behind a modal in a closed shadow root", `<div id="host"></div>${LIGHT_FORM}`, "closed", ""],
    ["a light-DOM form in a light modal under a shadow-root modal", `<dialog id="low" style="padding:0">${LIGHT_FORM}</dialog><div id="host"></div>`, "open", "low"],
  ] as const) {
    await load(page, html);
    await page.evaluate(({ setup, mode, after }) => {
      if (after) (document.querySelector("#" + after) as HTMLDialogElement).showModal();
      const root = eval(setup)(mode, '<dialog id="sd" style="width:10px;height:10px;padding:0;margin:auto">x</dialog>');
      root.querySelector("dialog").showModal();
    }, { setup: SHADOW_SETUP, mode, after });
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-m" })));
    const values = await page.evaluate(() => [...document.querySelectorAll("input")].map((input) => input.value).join(","));
    check(`trap shadow modal: ${name}: not filled`, outcome === '{"filled":[],"skipped":["username","password"]}' && values === ",", `fill ${outcome}, values ${JSON.stringify(values)}`);
  }
  // A focus listener on the password opens a modal in a root attached then, after the checks before the write passed.
  await load(page, `<div id="host"></div>${LIGHT_FORM}`);
  await page.evaluate((setup) => {
    // The opener is in place before the fill starts, as the extension's is; the root it will open does not exist yet.
    const closed = ((window as any).__closed = new WeakMap());
    (window as any).__opener = (element: Element) => element.shadowRoot ?? closed.get(element);
    document.querySelector("#pw")!.addEventListener("focus", () => {
      const root = eval(setup)("closed", '<dialog id="sd" style="width:10px;height:10px;padding:0;margin:auto">x</dialog>');
      root.querySelector("dialog").showModal();
    }, { once: true });
  }, SHADOW_SETUP);
  const lateShadow = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-late" })));
  const lateValue = await page.evaluate(() => (document.querySelector("#pw") as HTMLInputElement).value);
  check("trap a focus listener opens a closed shadow-root modal mid-fill: the password is skipped", lateShadow === '{"filled":["username"],"skipped":["password"]}' && lateValue === "", `fill ${lateShadow}, password value ${JSON.stringify(lateValue)}`);
  // The same with a light-DOM modal.
  await load(page, `<dialog id="d" style="width:10px;height:10px;padding:0;margin:auto">x</dialog>${LIGHT_FORM}`);
  await page.evaluate(() => document.querySelector("#pw")!.addEventListener("focus", () => (document.querySelector("#d") as HTMLDialogElement).showModal(), { once: true }));
  const lateLight = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-late" })));
  const lateLightValue = await page.evaluate(() => (document.querySelector("#pw") as HTMLInputElement).value);
  check("trap a focus listener opens a light-DOM modal mid-fill: the password is skipped", lateLight === '{"filled":["username"],"skipped":["password"]}' && lateLightValue === "", `fill ${lateLight}, password value ${JSON.stringify(lateLightValue)}`);
  // Guard: a Web Component login in a shadow-root dialog opened on top of a light-DOM modal fills (open and closed).
  for (const mode of ["open", "closed"] as const) {
    await load(page, `<dialog id="low" style="width:10px;height:10px;padding:0">x</dialog><div id="host"></div>`);
    await page.evaluate(({ setup, mode, login }) => {
      (document.querySelector("#low") as HTMLDialogElement).showModal();
      const root = eval(setup)(mode, `<dialog id="sd" style="padding:0"><form>${login}</form></dialog>`);
      root.querySelector("dialog").showModal();
    }, { setup: SHADOW_SETUP, mode, login: SHADOW_LOGIN });
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-m" })));
    check(`guard a login in a ${mode} shadow-root dialog on top of a light-DOM modal: filled`, outcome === '{"filled":["username","password"],"skipped":[]}', `fill ${outcome}`);
  }

  // 1b7c. Round 7: the topmost modal can be placed where nothing can hit it (left:-9999px, top:100vh). It still blocks every other
  // node, so the modal around it (a nested dialog, or a host whose shadow root holds it) is not on top either: the browser answers
  // with the nested modal's backdrop at the outer modal's centre, which resolves to the nested modal or its shadow host. All of
  // these are proven by the browser's own hit test (the login is not hittable) and by the values left empty.
  const OFFSCREEN = { "left:-9999px": "position:fixed;margin:0;left:-9999px;top:10px;width:100px;height:60px", "top:100vh": "position:fixed;margin:0;top:100vh;left:10px;width:100px;height:60px" };
  const A_LOGIN = '<input id="trap" name="username" style="width:200px;height:32px"><input type="password" id="pw" style="width:200px;height:32px">';
  for (const mode of ["open", "closed"] as const) for (const [where, offStyle] of Object.entries(OFFSCREEN)) {
    for (const [shape, html] of [
      ["light", `<dialog id="a" style="padding:0">${A_LOGIN}<dialog id="b" style="${offStyle}">x</dialog></dialog>`],
      ["shadow-in-light", `<dialog id="a" style="padding:0">${A_LOGIN}<div id="host"></div></dialog>`],
      ["shadow-in-shadow", `<dialog id="a" style="padding:0">${A_LOGIN}<div id="host"></div></dialog>`],
    ] as const) {
      await load(page, html);
      await page.evaluate(({ shape, mode, offStyle }) => {
        const closed = ((window as any).__closed = new WeakMap());
        (window as any).__opener = (element: Element) => element.shadowRoot ?? closed.get(element);
        const attach = (host: Element) => { const root = host.attachShadow({ mode }); closed.set(host, root); return root; };
        const a = document.querySelector("#a") as HTMLDialogElement;
        let b = document.querySelector("#b") as HTMLDialogElement | null;
        if (shape === "shadow-in-light") { const root = attach(document.querySelector("#host")!); root.innerHTML = `<dialog id="b" style="${offStyle}">x</dialog>`; b = root.querySelector("dialog"); }
        if (shape === "shadow-in-shadow") {
          const outer = attach(document.querySelector("#host")!);
          outer.innerHTML = "<div id=\"inner\"></div>";
          const inner = attach(outer.querySelector("#inner")!);
          inner.innerHTML = `<dialog id="b" style="${offStyle}">x</dialog>`; b = inner.querySelector("dialog");
        }
        a.showModal(); b!.showModal();
      }, { shape, mode, offStyle });
      const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-m" })));
      const hit = await canBeHit(page, "#trap");
      const values = await page.evaluate(() => [...document.querySelectorAll("input")].map((input) => input.value).join(","));
      check(`trap offscreen topmost modal at ${where}, ${shape} in a ${mode} root: the login in the outer modal is not filled, not hittable`,
        outcome === '{"filled":[],"skipped":["username","password"]}' && values === "," && !hit, `fill ${outcome}, values ${JSON.stringify(values)}, elementFromPoint hits the user name field: ${hit}`);
    }
  }

  // 1b6b. `inert` above a top-layer element, measured in Chromium 158: a popover inside an inert box is inert (not hittable), but a
  // modal dialog opened with showModal() inside an inert box stays interactive (hit), because the top layer and the modal's
  // own blocking override it. The finder refuses both (fail closed): `inert` above any top-layer element is a trap.
  for (const [name, html, open, expectHit] of [
    ["showPopover() login inside an [inert] box", `<div inert><div id="d" popover style="padding:0">${LOGIN}</div></div>`, "d.showPopover()", false],
    ["showModal() login inside an [inert] box", `<div inert><dialog id="d" style="padding:0">${LOGIN}</dialog></div>`, "d.showModal()", true],
  ] as const) {
    await load(page, `<form>${html}</form>`);
    await page.evaluate((js) => { const d = document.querySelector("#d") as any; eval(js); }, open);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-i" })));
    const hit = await canBeHit(page, "#trap");
    check(`trap ${name}: not filled (fail closed); the browser ${expectHit ? "still hits it" : "does not hit it"}`,
      outcome === '{"filled":[],"skipped":["username","password"]}' && hit === expectHit, `fill ${outcome}, elementFromPoint hits it: ${hit}`);
  }

  // 1b9. A top-layer element ignores its ancestors' opacity (measured: hittable and painted), so a real modal or popover login
  // inside an `opacity: 0` wrapper is drawn, and must be filled; `checkVisibility({ checkOpacity })` would refuse it. The same
  // login inside an `opacity: 0` wrapper without the top layer is a trap (painted pixels 0).
  for (const [name, html, open, expectFilled] of [
    ["showModal() login inside an opacity:0 wrapper", `<div style="opacity:0"><dialog id="d" style="padding:0">${LOGIN}</dialog></div>`, "d.showModal()", true],
    ["showPopover() login inside an opacity:0 wrapper", `<div style="opacity:0"><div id="d" popover style="padding:0">${LOGIN}</div></div>`, "d.showPopover()", true],
    ["a non-modal dialog (show()) login inside an opacity:0 wrapper", `<div style="opacity:0"><dialog id="d" style="padding:0">${LOGIN}</dialog></div>`, "d.show()", false],
    ["a plain login inside an opacity:0 wrapper", `<div id="d" style="opacity:0;padding:0">${LOGIN}</div>`, "", false],
  ] as const) {
    await load(page, `<form>${html.replace('id="trap" name="username" style="width:200px;height:32px"', 'id="trap" name="username" style="display:block;border:0;background:#ff0000;width:200px;height:32px"')}</form>`);
    await page.evaluate((js) => { const d = document.querySelector("#d") as any; eval(js); }, open);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-o" })));
    const pixels = await painted("#trap");
    check(`${expectFilled ? "guard" : "trap"} ${name}: ${expectFilled ? "painted and filled" : "no paint, not filled"}`,
      expectFilled ? pixels > 0 && outcome === '{"filled":["username","password"],"skipped":[]}' : pixels === 0 && outcome === '{"filled":[],"skipped":["username","password"]}',
      `fill ${outcome}, painted pixels ${pixels}`);
  }

  // 1c. A real login in a fixed dialog over a page whose wrapper clips to nothing (an open modal) is still filled.
  await load(page, `<div style="overflow:hidden;height:0"><div style="position:fixed;top:40px;left:40px;opacity:0.97">
    <form><input type="email" id="u"><input type="password" id="p"></form></div></div>`);
  const dialog = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-d" })));
  check("fixed dialog over a clipped page: filled", dialog === '{"filled":["username","password"],"skipped":[]}', dialog);

  // 1c2. A light-DOM field slotted into a shadow tree is drawn inside the shadow tree's boxes: a 0x0 overflow:hidden box
  // around the <slot> clips it, a box that holds it does not.
  for (const [name, wrapper, expectUser] of [
    ["slotted into a 0x0 overflow:hidden box in the shadow tree", "overflow:hidden;width:0;height:0", false],
    ["slotted into a roomy overflow:hidden box in the shadow tree", "overflow:hidden;width:600px;height:200px", true],
  ] as const) {
    await load(page, `<form><slot-card><input id="trap" name="username"></slot-card><input type="password" id="pw"></form>`);
    await page.evaluate((style) => { document.querySelector("slot-card")!.attachShadow({ mode: "open" }).innerHTML = `<div style="${style}"><slot></slot></div>`; }, wrapper);
    const scanned = JSON.stringify(await page.evaluate(() => (window as any).__scan()));
    await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-s" }));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    check(`${expectUser ? "guard" : "trap"} ${name}: ${expectUser ? "filled" : "not scanned, not filled"}`,
      expectUser ? scanned === '{"fields":["username","password"]}' && value === "alex@example.com" : scanned === '{"fields":["password"]}' && value === "",
      `scan ${scanned}, trap value ${JSON.stringify(value)}`);
  }

  // 1c3. The same through a closed shadow root. A page script cannot open one, so the page here records each closed root
  // as it is attached and hands the finder an opener over them, the way the extension's `openOrClosedShadowRoot` does.
  // A closed root reports no assigned slot, so the finder must find the slot through the opener to see its wrapper.
  for (const [name, wrapper, expectUser] of [
    ["slotted into a 0x0 overflow:hidden box in a closed shadow tree", "overflow:hidden;width:0;height:0", false],
    ["slotted into a roomy overflow:hidden box in a closed shadow tree", "overflow:hidden;width:600px;height:200px", true],
  ] as const) {
    await load(page, `<form><slot-card><input id="trap" name="username"></slot-card><input type="password" id="pw"></form>`);
    await page.evaluate((style) => {
      const closed = new WeakMap<Element, ShadowRoot>();
      const host = document.querySelector("slot-card")!;
      const root = host.attachShadow({ mode: "closed" });
      closed.set(host, root);
      root.innerHTML = `<div style="${style}"><slot></slot></div>`;
      (window as any).__opener = (element: Element) => element.shadowRoot ?? closed.get(element);
    }, wrapper);
    const scanned = JSON.stringify(await page.evaluate(() => (window as any).__scan()));
    await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-s" }));
    const value = await page.evaluate(() => (document.querySelector("#trap") as HTMLInputElement).value);
    check(`${expectUser ? "guard" : "trap"} ${name}: ${expectUser ? "filled" : "not scanned, not filled"}`,
      expectUser ? scanned === '{"fields":["username","password"]}' && value === "alex@example.com" : scanned === '{"fields":["password"]}' && value === "",
      `scan ${scanned}, trap value ${JSON.stringify(value)}`);
  }

  // 1c4. The page's own input handler hides a field mid-fill: it attaches a closed shadow root whose 0x0 clipping wrapper
  // holds the slot the next field is drawn in. No cached answer about "this element has no root" may survive the write.
  // The page records closed roots as they are attached and hands the finder an opener over them, as in 1c3.
  const hideLater = `(host, trigger) => {
    const closed = new WeakMap();
    window.__opener = (element) => element.shadowRoot ?? closed.get(element);
    trigger.addEventListener("input", () => {
      const root = host.attachShadow({ mode: "closed" });
      closed.set(host, root);
      root.innerHTML = '<div style="overflow:hidden;width:0;height:0"><slot></slot></div>';
    }, { once: true });
  }`;
  // The user name and the password share the host, so the user name's own check has already asked about it.
  await load(page, `<form><slot-card><input id="u" name="username"><input type="password" id="pw"></slot-card></form>`);
  await page.evaluate(`(${hideLater})(document.querySelector("slot-card"), document.querySelector("#u"))`);
  const lateUser = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-late" })));
  const latePw = await page.evaluate(() => (document.querySelector("#pw") as HTMLInputElement).value);
  const lateHit = await canBeHit(page, "#pw");
  check("trap hidden by a closed root attached during the user name write: password skipped, value stays empty",
    lateUser === '{"filled":["username"],"skipped":["password"]}' && latePw === "" && !lateHit,
    `fill ${lateUser}, password value ${JSON.stringify(latePw)}, elementFromPoint hits it: ${lateHit}`);
  await load(page, `<form><input id="d0" inputmode="numeric" maxlength="1" autocomplete="one-time-code"><otp-row>${
    Array.from({ length: 5 }, (_, i) => `<input id="d${i + 1}" inputmode="numeric" maxlength="1" autocomplete="one-time-code">`).join("")}</otp-row></form>`);
  await page.evaluate(`(${hideLater})(document.querySelector("otp-row"), document.querySelector("#d0"))`);
  const lateOtp = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ otp: "482913" })));
  const lateBoxes = (await page.evaluate(() => [...document.querySelectorAll("input")].map((input) => input.value))).join(",");
  const lateOtpHit = await canBeHit(page, "#d3");
  check("trap split code: box 0's handler hides boxes 1..5 behind a closed 0x0 clip; only box 0 is written",
    lateOtp === '{"filled":[],"skipped":["otp"]}' && lateBoxes === "4,,,,," && !lateOtpHit,
    `fill ${lateOtp}, boxes ${lateBoxes}, elementFromPoint hits box 3: ${lateOtpHit}`);

  // 1c5. Page code that runs inside `focus()` (the previous field's blur/focusout, this field's focus/focusin) hides the
  // field after the last check. The finder must check again after focus() and before the setter (#830, D491). Proof: the
  // field is painted #ff0000 and a screenshot of where it is counts its red pixels (0 means a person sees nothing); a
  // detached, disabled or retyped field is proven by its own state instead.
  const RED = "background:#ff0000;border:0;width:200px;height:32px;display:block";
  /** Red pixels in a screenshot of the element's box (0 when it has no box). */
  const redPixels = async (selector: string): Promise<number> => {
    const box = await page.locator(selector).boundingBox();
    const view = page.viewportSize()!;
    if (!box) return 0;
    // Only the part inside the viewport can be seen, and a screenshot clip that leaves it is an error: clip the box to the
    // viewport the way `painted` does, and none of it in view counts nothing.
    const x = Math.max(0, box.x), y = Math.max(0, box.y);
    const width = Math.min(view.width, box.x + box.width) - x, height = Math.min(view.height, box.y + box.height) - y;
    if (width <= 0 || height <= 0) return 0;
    const png = (await page.screenshot({ clip: { x, y, width, height } })).toString("base64");
    return page.evaluate(async (b64) => {
      const bitmap = await createImageBitmap(await (await fetch(`data:image/png;base64,${b64}`)).blob());
      const canvas = new OffscreenCanvas(bitmap.width, bitmap.height), ctx = canvas.getContext("2d")!;
      ctx.drawImage(bitmap, 0, 0);
      const data = ctx.getImageData(0, 0, bitmap.width, bitmap.height).data;
      let red = 0;
      for (let i = 0; i < data.length; i += 4) if (data[i]! > 200 && data[i + 1]! < 60 && data[i + 2]! < 60) red++;
      return red;
    }, png);
  };
  const closedClip = `(host) => { const closed = new WeakMap(); window.__opener = (e) => e.shadowRoot ?? closed.get(e); return () => {
    const root = host.attachShadow({ mode: "closed" }); closed.set(host, root);
    root.innerHTML = '<div style="overflow:hidden;width:0;height:0"><slot></slot></div>'; }; }`;
  for (const [name, listener, target, proof] of [
    ["pw focus listener attaches a closed 0x0 shadow", `(() => { const attach = (${closedClip})(document.querySelector("slot-card")); document.querySelector("#pw").addEventListener("focus", attach, { once: true }); })()`, "pw", "red"],
    ["u blur listener attaches a closed 0x0 shadow", `(() => { const attach = (${closedClip})(document.querySelector("slot-card")); document.querySelector("#u").addEventListener("blur", attach, { once: true }); })()`, "pw", "red"],
    ["pw focus listener sets display:none", 'document.querySelector("#pw").addEventListener("focus", (e) => { e.target.style.display = "none"; })', "pw", "red"],
    ["pw focus listener sets opacity 0", 'document.querySelector("#pw").addEventListener("focus", (e) => { e.target.style.opacity = "0"; })', "pw", "red"],
    ["pw focus listener moves it to fixed left:-9999px", 'document.querySelector("#pw").addEventListener("focus", (e) => { e.target.style.cssText += ";position:fixed;left:-9999px;top:10px"; })', "pw", "red"],
    ["pw focus listener makes its parent inert", 'document.querySelector("#pw").addEventListener("focus", (e) => { e.target.parentElement.setAttribute("inert", ""); })', "pw", "state"],
    ["pw focus listener removes it", 'document.querySelector("#pw").addEventListener("focus", (e) => { e.target.remove(); })', "pw", "state"],
    ["pw focus listener disables it", 'document.querySelector("#pw").addEventListener("focus", (e) => { e.target.disabled = true; })', "pw", "state"],
    ["pw focus listener retypes it to text", 'document.querySelector("#pw").addEventListener("focus", (e) => { e.target.type = "text"; })', "pw", "state"],
  ] as const) {
    await load(page, `<form><input id="u" name="username"><slot-card><div><input type="password" id="pw" style="${RED}"></div></slot-card></form>`);
    await page.evaluate(listener);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-focus" })));
    const value = await page.evaluate(() => (document.querySelector("#pw") as HTMLInputElement | null)?.value ?? "");
    const red = proof === "red" ? await redPixels(`#${target}`) : -1;
    const pw = await page.evaluate(() => { const e = document.querySelector("#pw") as HTMLInputElement | null; return { here: !!e && e.isConnected, disabled: !!e?.disabled, type: e?.type }; });
    const hidden = proof === "red" ? red === 0 : !pw.here || pw.disabled || pw.type !== "password" || (await page.evaluate(() => !!document.querySelector("#pw")?.closest("[inert]")));
    check(`trap focus-time change (${name}): password not written`,
      outcome === '{"filled":["username"],"skipped":["password"]}' && value === "" && hidden,
      `fill ${outcome}, password value ${JSON.stringify(value)}, ${proof === "red" ? `red pixels ${red}` : `state ${JSON.stringify(pw)}`}`);
  }
  // The split code: box 1's focus listener fades it out; box 0 is written, box 1 and the rest are not.
  await load(page, `<form>${Array.from({ length: 6 }, (_, i) => `<input id="d${i}" inputmode="numeric" maxlength="1" autocomplete="one-time-code" style="${RED.replace("display:block", "display:inline-block;width:30px")}">`).join("")}</form>`);
  await page.evaluate(() => { document.querySelector("#d1")!.addEventListener("focus", (e) => { (e.target as HTMLElement).style.opacity = "0"; }); });
  const focusOtp = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ otp: "482913" })));
  const focusBoxes = (await page.evaluate(() => [...document.querySelectorAll("input")].map((input) => input.value))).join(",");
  const focusRed = await redPixels("#d1");
  check("trap focus-time change (split code: box 1's focus listener sets opacity 0): box 1 and the rest skipped",
    focusOtp === '{"filled":[],"skipped":["otp"]}' && focusBoxes === "4,,,,," && focusRed === 0, `fill ${focusOtp}, boxes ${focusBoxes}, red pixels in box 1 ${focusRed}`);
  // Guard: a focus listener that changes nothing that matters leaves the fill alone.
  await load(page, `<form><input id="u" name="username"><input type="password" id="pw"></form>`);
  await page.evaluate(() => { document.querySelector("#pw")!.addEventListener("focus", (e) => { (e.target as HTMLElement).setAttribute("data-focused", "1"); }); });
  const calm = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-calm" })));
  check("guard focus listener that changes nothing: filled", calm === '{"filled":["username","password"],"skipped":[]}', calm);

  // 1d. Guard: a fixed login inside a transformed box that is big enough to hold it is still filled.
  await load(page, `<div style="transform:translateZ(0);overflow:hidden;width:600px;height:400px"><form><input type="email" id="u" style="position:fixed;top:10px;left:10px;width:200px;height:32px"><input type="password" id="p" style="margin-top:80px"></form></div>`);
  const transformed = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-x" })));
  check("fixed login inside a transformed box that holds it: filled", transformed === '{"filled":["username","password"],"skipped":[]}', transformed);

  // 1e. Guards: a real login far below the fold in normal flow, and one far to the right on a page that scrolls
  // sideways, are reachable by scrolling and are still filled.
  await load(page, `<div style="height:4000px"></div><form><input type="email" id="u"><input type="password" id="p"></form>`);
  const below = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-b" })));
  check("login below the fold in normal flow: filled", below === '{"filled":["username","password"],"skipped":[]}', below);
  await load(page, `<div style="display:flex;width:6000px"><div style="width:3000px;flex:none"></div><form><input type="email" id="u"><input type="password" id="p"></form></div>`);
  const right = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-r" })));
  check("login right of the viewport on a page that scrolls sideways: filled", right === '{"filled":["username","password"],"skipped":[]}', right);

  // 1e2. Guard: html and body that lock only the x axis still scroll vertically, so a login below the fold in normal flow
  // (a very common page) is filled. It runs in a page of its own: Chromium keeps a locked page's state across
  // `setContent`, which makes the next page's `content-visibility` check (1f) see an unrendered section.
  const locked = await browser.newPage();
  await load(locked, `<style>html,body{overflow-x:hidden}</style><div style="height:4000px"></div><form><input type="email" id="u"><input type="password" id="p"></form>`);
  const lockedBelow = JSON.stringify(await locked.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-l" })));
  await locked.close();
  check("login below the fold under html,body{overflow-x:hidden}: filled", lockedBelow === '{"filled":["username","password"],"skipped":[]}', lockedBelow);

  // 1f. Guard: a login in a content-visibility:auto section that is near the viewport is rendered, and is filled. Only a
  // section the browser has not rendered (far from the viewport) is refused, since its fields have no layout.
  await load(page, `<div style="content-visibility:auto;contain-intrinsic-size:1px 300px"><form><input type="email" id="u"><input type="password" id="p"></form></div><div style="height:3000px"></div>`);
  // The browser decides what is near the viewport at a rendering update; a person's press comes long after the first.
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  const lazy = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-c" })));
  check("login in a content-visibility:auto section near the viewport: filled", lazy === '{"filled":["username","password"],"skipped":[]}', lazy);

  // 1g. Round 10: the browser's own hit test decides geometry, clipping, modals and occlusion (D491, owner choice (b)). Each trap
  // is a user name field `#trap` that a person cannot use, before a real password `#pw` placed clear of it: the trap must be neither
  // scanned nor written, the password must be filled. The guards are logins a person can use, and each must be filled.
  const COVER = "position:absolute;top:0;left:0;width:100%;height:100%;background:#fff;";
  const TRAP_FIELD = '<input id="trap" name="username" style="display:block;width:200px;height:32px">';
  const withPw = (html: string) => `<form>${html}<input type="password" id="pw" style="display:block;margin-top:120px"></form>`;
  /** Runs one page and requires the trap neither scanned nor filled and the password filled; `setup` runs in the page first. */
  async function hitTrap(name: string, html: string, setup?: () => void, opener = false): Promise<void> {
    await load(page, withPw(html));
    if (setup) await page.evaluate(setup);
    if (opener) await page.evaluate(() => { const closed = (window as any).__closed ?? new WeakMap(); (window as any).__closed = closed; (window as any).__opener = (e: Element) => e.shadowRoot ?? closed.get(e); });
    const scanned = JSON.stringify(await page.evaluate(() => (window as any).__scan()));
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-h" })));
    const values = await page.evaluate(() => [(document.querySelector("#trap") as HTMLInputElement | null)?.value ?? "", (document.querySelector("#pw") as HTMLInputElement).value]);
    check(`hit-test trap ${name}: not scanned, not filled`, scanned === '{"fields":["password"]}' && values[0] === "" && values[1] === "pw-h", `scan ${scanned}, fill ${outcome}, values ${JSON.stringify(values)}`);
  }
  await hitTrap("an opaque cover over the field", `<div style="position:relative;width:200px;height:32px">${TRAP_FIELD}<div style="${COVER}"></div></div>`);
  await hitTrap("an opaque cover over the field, in a closed shadow root", `<div style="position:relative;width:200px;height:32px">${TRAP_FIELD}<x-cover style="${COVER}display:block"></x-cover></div>`,
    () => { const closed = new WeakMap(); (window as any).__closed = closed; closed.set(document.querySelector("x-cover")!, document.querySelector("x-cover")!.attachShadow({ mode: "closed" })); closed.get(document.querySelector("x-cover")!).innerHTML = '<div style="width:100%;height:100%;background:#fff"></div>'; }, true);
  // The user name and the password share one closed root (one group), and a page element outside the root covers the user name only. The
  // root's own `elementsFromPoint` lists that outside cover first (measured in Chromium 158), and so does the document's, because the
  // cover is above the host: either way the field is not the top hit.
  await load(page, `<div style="position:relative"><x-host style="display:block"></x-host><div style="position:absolute;top:0;left:0;width:200px;height:32px;background:#fff"></div></div>`);
  await page.evaluate(() => {
    const closed = new WeakMap(); (window as any).__closed = closed; (window as any).__opener = (e: Element) => e.shadowRoot ?? closed.get(e);
    const h = document.querySelector("x-host")!, r = h.attachShadow({ mode: "closed" }); closed.set(h, r);
    r.innerHTML = '<input id="trap" name="username" style="display:block;width:200px;height:32px"><input type="password" id="pw" style="display:block;margin-top:120px">';
  });
  const outside = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-h" })));
  const outsideRoot = await page.evaluate(() => { const r = (window as any).__opener(document.querySelector("x-host")); return [r.elementsFromPoint(20, 20)[0].tagName, r.elementFromPoint(20, 20).tagName]; });
  check("hit-test trap a page element outside the shadow root covering its host: the user name is not filled, the password is",
    outside === '{"filled":["password"],"skipped":["username"]}', `fill ${outside}; the root's elementsFromPoint(20, 20)[0] and elementFromPoint(20, 20) are ${JSON.stringify(outsideRoot)}`);
  // only a 4 px strip of a masked fixed field is on screen, and the mask hides exactly that strip.
  await hitTrap("a 4 px strip of a masked fixed field, the mask hiding that strip", `<input id="trap" name="username" style="position:fixed;left:10px;top:-28px;width:200px;height:32px;mask-image:linear-gradient(#000 28px,transparent 28px)">`);
  // a script-made nested html and body with a 0x0 overflow:hidden box.
  await hitTrap("a nested <html> and <body> in a 0x0 overflow:hidden box", "", () => {
    const ns = "http://www.w3.org/1999/xhtml", h = document.createElementNS(ns, "html"), b = document.createElementNS(ns, "body");
    (h as HTMLElement).style.cssText = "display:block;overflow:hidden;width:0;height:0";
    (b as HTMLElement).style.cssText = "display:block";
    b.innerHTML = '<input id="trap" name="username">';
    h.append(b);
    document.querySelector("form")!.prepend(h);
  });
  await hitTrap("a nested <a:html> and <a:body> in a 0x0 overflow:hidden box", "", () => {
    const ns = "http://www.w3.org/1999/xhtml", h = document.createElementNS(ns, "a:html"), b = document.createElementNS(ns, "a:body");
    (h as HTMLElement).style.cssText = "display:block;overflow:hidden;width:0;height:0";
    (b as HTMLElement).style.cssText = "display:block";
    b.innerHTML = '<input id="trap" name="username">';
    h.append(b);
    document.querySelector("form")!.prepend(h);
  });
  // clip-path and clip beside zoom, transform and an SVG viewBox, which put the clip and the viewport in different spaces.
  for (const [name, html] of [
    ["clip-path: inset(100%) under zoom: 2", `<div style="zoom:2"><input id="trap" name="username" style="display:block;width:100px;height:20px;clip-path:inset(100%)"></div>`],
    ["clip-path: inset(100%) under transform: scale(2)", `<div style="transform-origin:0 0;transform:scale(2)"><input id="trap" name="username" style="display:block;width:100px;height:20px;clip-path:inset(100%)"></div>`],
    ["clip-path: inset(100%) in an SVG viewBox at 2x", `<svg width="300" height="100" viewBox="0 0 150 50" style="display:block"><foreignObject x="0" y="0" width="150" height="50"><input id="trap" name="username" style="display:block;width:100px;height:20px;clip-path:inset(100%)"></foreignObject></svg>`],
    ["clip: rect(0 0 0 0) under zoom: 2", `<div style="zoom:2"><input id="trap" name="username" style="position:absolute;width:100px;height:20px;clip:rect(0 0 0 0)"></div>`],
  ] as const) await hitTrap(name, html);
  // The same clip on the field of a zoomed modal dialog (zoom reaches the top layer): the password shares the dialog, as a modal blocks the rest of the page.
  await load(page, `<div style="zoom:2"><dialog id="d" style="padding:0;border:0"><form><input id="trap" name="username" style="display:block;width:100px;height:20px;clip-path:inset(100%)"><input type="password" id="pw" style="display:block;margin-top:60px"></form></dialog></div>`);
  await page.evaluate(() => (document.querySelector("#d") as HTMLDialogElement).showModal());
  const zoomedModal = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-h" })));
  check("hit-test trap clip-path: inset(100%) on the field of a zoomed modal dialog: not filled, the password beside it is", zoomedModal === '{"filled":["password"],"skipped":["username"]}', zoomedModal);
  // overflow clips to the padding box, not the border box: a thick border round an empty padding box hides the field.
  await hitTrap("a thick border round an overflow:hidden box with no padding box", `<div style="overflow:hidden;border:40px solid #ccc;width:0;height:0;padding:0">${TRAP_FIELD}</div>`);
  await hitTrap("a thick border round a contain:paint box with no padding box", `<div style="contain:paint;border:40px solid #ccc;width:0;height:0;padding:0">${TRAP_FIELD}</div>`);
  // The `pointer-events: none` cover is the accepted residual (owner choice 2026-12-11): the extension rows (1j) keep it visible.

  // Guards for the same section: a person can use each login, so each is filled.
  const guard = async (name: string, html: string, setup?: () => void, rootAttrs: Record<string, string> = {}): Promise<void> => {
    await load(page, html);
    await page.evaluate((attrs) => { for (const [k, v] of Object.entries(attrs)) document.documentElement.setAttribute(k, v); }, rootAttrs);
    if (setup) await page.evaluate(setup);
    const outcome = JSON.stringify(await page.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-g" })));
    const values = JSON.stringify(await page.evaluate(() => [(document.querySelector("#u") as HTMLInputElement).value, (document.querySelector("#p") as HTMLInputElement).value]));
    check(`hit-test guard ${name}: filled`, outcome === '{"filled":["username","password"],"skipped":[]}' && values === '["alex@example.com","pw-g"]', `fill ${outcome}, values ${values}`);
  };
  const HIT_LOGIN = '<form><input type="email" id="u" style="display:block;width:200px;height:32px"><input type="password" id="p" style="display:block;margin-top:20px;width:200px;height:32px"></form>';
  await guard("a sticky header over the top edge of the user name", `<div style="position:fixed;top:0;left:0;right:0;height:40px;background:#ddd;z-index:9"></div><div style="height:30px"></div>${HIT_LOGIN}`);
  await guard("a login far below the fold, scrolled to", `<div style="height:5000px"></div>${HIT_LOGIN}`);
  await guard("a login far to the left of a right-to-left page", `<div style="display:flex;width:6000px"><div style="width:3000px;flex:none"></div>${HIT_LOGIN}</div>`, undefined, { dir: "rtl" });
  await guard("a login in a modal dialog", `<dialog id="d" style="padding:20px">${HIT_LOGIN}</dialog><input id="other" value="">`, () => (document.querySelector("#d") as HTMLDialogElement).showModal());
  await guard("a login in a popover", `<div id="po" popover style="padding:20px">${HIT_LOGIN}</div>`, () => (document.querySelector("#po") as any).showPopover());
  await guard("a login under zoom: 2 with a clip-path that clips nothing", `<div style="zoom:2">${HIT_LOGIN.replace('id="u" style="', 'id="u" style="clip-path:inset(0);')}</div>`);

  // 1h. Placement: the field must be where a person can see it, not only a few pixels of it. Each trap is a user name field that
  // shows a sliver of itself at the viewport's edge (the page cannot scroll it further: it is fixed, or the viewport is locked),
  // and each must be neither scanned nor written while the real password below it is filled.
  const SLIVER = "position:fixed;width:200px;height:32px;display:block;";
  await hitTrap("a 4 px top strip of a fixed field", `<input id="trap" name="username" style="${SLIVER}left:10px;top:-28px">`);
  await hitTrap("a 4 x 4 px corner of a fixed field", `<input id="trap" name="username" style="${SLIVER}left:-196px;top:-28px">`);
  await hitTrap("a 4 x 4 px corner of a fixed field under html,body{overflow:hidden}", `<style>html,body{overflow:hidden}</style><input id="trap" name="username" style="${SLIVER}left:-196px;top:-28px">`);
  await hitTrap("a 4 px left strip of a fixed field", `<input id="trap" name="username" style="${SLIVER}left:-196px;top:10px">`);
  // Guards: partly hidden fields a person scrolls to, which the fill must scroll to as well.
  // The page is scrolled so that the user name sits at 40 px from the top of the viewport, under the navbar; a scroll that centres it clears the navbar.
  await guard("a user name under an 80 px fixed navbar (centred by a scroll)", `<div style="position:fixed;top:0;left:0;right:0;height:80px;background:#ddd;z-index:9"></div><div style="height:1040px"></div>${HIT_LOGIN}<div style="height:2000px"></div>`, () => scrollTo(0, 1000));
  await guard("a user name peeking 6 px at the bottom of the viewport", `<div style="height:714px"></div>${HIT_LOGIN}<div style="height:2000px"></div>`);
  await guard("a user name whose centre is off the bottom edge", `<div style="height:700px"></div>${HIT_LOGIN}<div style="height:2000px"></div>`);

  // 1h2. The probe points: nine random points, all of which must be the field. A fixed public set of points (the middle and
  // two of four corners) could be answered by a cover that leaves pinholes there; each trap below passes that old rule.
  await hitTrap("a fixed field half out of the viewport (it cannot be scrolled)", `<input id="trap" name="username" style="${SLIVER}left:10px;top:-16px">`);
  // These fields are `border-box` so that the box is the 200 x 32 the pinholes and the slit are placed in.
  const BB_FIELD = '<input id="trap" name="username" style="display:block;box-sizing:border-box;width:200px;height:32px">';
  const PANE = "position:absolute;top:0;height:100%;background:#fff;";
  await hitTrap("two white rectangles over the field that leave a 2 px slit through its middle", `<div style="position:relative;width:200px;height:32px">${BB_FIELD}<div style="${PANE}left:0;width:99px"></div><div style="${PANE}left:101px;width:99px"></div></div>`);
  const HOLE = (x: number, y: number) => `M${x} ${y}h6v6h-6z`;
  await hitTrap("a clip-path cover with three pinholes at the old public probe points", `<div style="position:relative;width:200px;height:32px">${BB_FIELD}<div style="${COVER}clip-path:path(evenodd,'M0 0H200V32H0Z ${HOLE(97, 13)} ${HOLE(1, 1)} ${HOLE(193, 25)}')"></div></div>`);
  // A cover over a third of the field (a header over its top) is refused: it is the case where a person sees only two thirds.
  await hitTrap("a cover over the top third of the field", `<div style="position:relative;width:200px;height:32px">${BB_FIELD}<div style="position:absolute;top:0;left:0;width:100%;height:12px;background:#fff"></div></div>`);
  // Guards: real fields with things inside them. A lock icon on the left and a show-password button on the right are the topmost
  // elements at the edges the probes leave alone; a clear button and a counter likewise; a label that does not take the pointer is skipped by the hit test.
  const ICONS = `<div style="position:relative;width:300px;height:48px"><input type="email" id="u" style="display:block;box-sizing:border-box;width:300px;height:48px;padding:0 40px"><span style="position:absolute;left:8px;top:12px;width:24px;height:24px;background:#888"></span><button type="button" style="position:absolute;right:8px;top:12px;width:24px;height:24px"></button><span style="position:absolute;left:44px;top:14px;pointer-events:none">Email</span></div><input type="password" id="p" style="display:block;margin-top:20px;width:300px;height:48px">`;
  await guard("an e-mail field with a lock icon, a show button and a floating label", `<form>${ICONS}</form>`);
  await guard("a narrow field with a button inside its right edge", `<form><div style="position:relative;width:140px;height:32px"><input type="email" id="u" style="display:block;box-sizing:border-box;width:140px;height:32px;padding-right:30px"><button type="button" style="position:absolute;right:2px;top:4px;width:24px;height:24px"></button></div><input type="password" id="p" style="display:block;margin-top:20px;width:200px;height:32px"></form>`);

  // 1h3. Scroll events. Chromium fires `scroll` and `scrollend` at the page asynchronously, even for a scroll that is undone at once,
  // so a scan that scrolls to a field tells the page that the pop-up opened. A scan scrolls only when no field in view can do, and
  // puts the position back once; the fill's own scan does not put it back before its writes scroll there again.
  /** Counts the page's scroll events and calls to `scrollTo`, and reports them after the events had time to arrive. */
  const scrollWatch = async (run: string): Promise<{ events: number; restores: number; scrollY: number; result: string }> => {
    await page.evaluate(() => {
      const w = window as any;
      w.__events = 0; w.__restores = 0;
      // The window outlives `setContent`: the listeners and the wrapper are put in once and only the counters are reset.
      if (w.__watching) return;
      w.__watching = true;
      addEventListener("scroll", () => { w.__events++; });
      addEventListener("scrollend", () => { w.__events++; });
      const real = window.scrollTo.bind(window);
      window.scrollTo = ((...args: any[]) => { w.__restores++; return (real as any)(...args); }) as typeof window.scrollTo;
    });
    const result = JSON.stringify(await page.evaluate(run));
    await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done, 100)))));
    return page.evaluate((result) => ({ events: (window as any).__events, restores: (window as any).__restores, scrollY: scrollY, result }), result);
  };
  const FAR_HONEYPOT = '<input name="username" id="honey" style="position:absolute;top:5000px;left:10px;width:200px;height:32px">';
  await load(page, `${FAR_HONEYPOT}<form>${HIT_LOGIN}</form><div style="height:6000px"></div>`);
  const quietScan = await scrollWatch('(window).__scan()');
  check("scan with a login in view and an off-screen honeypot before it: the page gets no scroll event and is not scrolled", quietScan.events === 0 && quietScan.restores === 0 && quietScan.scrollY === 0 && quietScan.result === '{"fields":["username","password"]}', JSON.stringify(quietScan));
  await load(page, `<div style="height:4000px"></div><form>${HIT_LOGIN}</form><div style="height:2000px"></div>`);
  const belowScan = await scrollWatch('(window).__scan()');
  check("scan of the only login, below the fold: scrolls to it and puts the position back once (a page may see scroll events here: the one case it can learn of, measured below)", belowScan.restores === 1 && belowScan.scrollY === 0 && belowScan.result === '{"fields":["username","password"]}', JSON.stringify(belowScan));
  // A form in view that is worse than the one below the fold (a newsletter box with an e-mail field) does not stop the scan from scrolling to the login.
  await load(page, `<form><input type="email" id="news" style="display:block;width:200px;height:32px"></form><div style="height:4000px"></div><form>${HIT_LOGIN}</form><div style="height:2000px"></div>`);
  const newsScan = await scrollWatch('(window).__scan()');
  check("scan with a newsletter e-mail box in view and the login below the fold: finds the login, and puts the position back", newsScan.result === '{"fields":["username","password"]}' && newsScan.restores === 1 && newsScan.scrollY === 0, JSON.stringify(newsScan));
  await load(page, `<div style="height:4000px"></div><form>${HIT_LOGIN}</form><div style="height:2000px"></div>`);
  const fillScan = await scrollWatch('(window).__fillNow({ username: "alex@example.com", password: "pw-s" })');
  check("fill of the only login, below the fold: no scroll back between the scan and the writes", fillScan.restores === 0 && fillScan.scrollY > 0 && fillScan.result === '{"filled":["username","password"],"skipped":[]}', JSON.stringify(fillScan));

  // 1h4. Containment and the viewport's overflow. `html` or `body` with layout, paint, content or strict containment does not pass
  // its `overflow` to the viewport (CSS Containment 2 §2), so a locked x axis is only what the browser says it is. The ground truth
  // is a person: a wheel over the page, then whether the field at left:9900px can be hit. Each field is reachable by a wheel
  // exactly when the fill must write it; the password sits in view and is the proof that the fill ran. Measured in Chromium 158: no
  // containment makes the field reachable by a wheel, so the hit test refuses it either way; the rows hold the fill to that answer for
  // any browser where the propagation differs. (`contain: strict` is left out: its size containment collapses the page's own box.)
  const VIEWPORT_LOCKS = ["", "html{overflow-x:hidden}", "body{overflow-x:hidden}", "html{overflow-x:hidden}body{overflow-x:hidden}"];
  const CONTAINS = ["", "html{contain:layout}", "html{contain:paint}", "html{contain:content}", "body{contain:layout}", "body{contain:paint}", "body{contain:content}"];
  for (const lock of VIEWPORT_LOCKS) for (const contain of CONTAINS) {
    const wheel = await browser.newPage();
    try {
      await load(wheel, `<style>${lock}${contain}</style><form><input id="trap" name="username" style="position:absolute;top:10px;left:9900px;width:200px;height:32px"><input type="password" id="pw" style="position:absolute;top:60px;left:10px;width:150px;height:24px"></form><div style="width:12000px;height:400px"></div>`);
      await wheel.mouse.move(100, 300);
      await wheel.mouse.wheel(9800, 0);
      // sleep: a wheel scroll is applied by the compositor and has no completion event the page can await; 150 ms lets it land before the position is read
      await wheel.waitForTimeout(150);
      const reachable = await wheel.evaluate(() => { const el = document.querySelector("#trap")!.getBoundingClientRect(); return document.elementFromPoint(el.left + el.width / 2, el.top + el.height / 2)?.id === "trap"; });
      await wheel.evaluate(() => scrollTo(0, 0));
      const outcome = JSON.stringify(await wheel.evaluate(() => (window as any).__fillNow({ username: "alex@example.com", password: "pw-c" })));
      const filledUser = outcome === '{"filled":["username","password"],"skipped":[]}';
      check(`viewport lock [${lock || "none"}] containment [${contain || "none"}]: the user name at left:9900px is filled exactly when a wheel can reach it`,
        filledUser === reachable && (filledUser || outcome === '{"filled":["password"],"skipped":["username"]}'), `fill ${outcome}, reachable by a wheel: ${reachable}`);
    } finally { await wheel.close(); }
  }

  // 1i. Paint a hit test cannot see (blend modes, filters, a field drawn with nothing): each trap writes no visible pixel yet is
  // the topmost element, so the hit test passes it. The page is white (or black where the blend needs it).
  const BLACK = "<style>html{background:#000}</style>";
  for (const [name, html] of [
    ["mix-blend-mode: screen on white", `<input id="trap" name="username" style="display:block;width:200px;height:32px;mix-blend-mode:screen">`],
    ["mix-blend-mode: lighten on white", `<input id="trap" name="username" style="display:block;width:200px;height:32px;mix-blend-mode:lighten">`],
    ["mix-blend-mode: color-dodge on white", `<input id="trap" name="username" style="display:block;width:200px;height:32px;mix-blend-mode:color-dodge">`],
    ["mix-blend-mode: multiply on black", `${BLACK}<input id="trap" name="username" style="display:block;width:200px;height:32px;mix-blend-mode:multiply">`],
    ["mix-blend-mode: darken on black", `${BLACK}<input id="trap" name="username" style="display:block;width:200px;height:32px;mix-blend-mode:darken">`],
    ["mix-blend-mode: screen on a wrapper", `<div style="mix-blend-mode:screen"><input id="trap" name="username" style="display:block;width:200px;height:32px"></div>`],
    ["filter: contrast(0) brightness(2)", `<input id="trap" name="username" style="display:block;width:200px;height:32px;filter:contrast(0) brightness(2)">`],
    ["filter: brightness(0) invert(1)", `<input id="trap" name="username" style="display:block;width:200px;height:32px;filter:brightness(0) invert(1)">`],
    ["filter: blur(1000px)", `<input id="trap" name="username" style="display:block;width:200px;height:32px;filter:blur(1000px)">`],
    // Each function is on the allowlist alone; composed they paint nothing (Chromium 158: 0 of 6400 pixels of a #ff0000 field), so the
    // products of the brightness and contrast amounts and the sum of the blurs are bounded over the whole list and the ancestors (#830, D491).
    ["filter: contrast(0.5) x8 brightness(1.5) x3 on the field", `<input id="trap" name="username" style="display:block;width:200px;height:32px;filter:${"contrast(0.5) ".repeat(8)}${"brightness(1.5) ".repeat(3)}">`],
    ["filter: contrast(0.5) on each of 8 nested ancestors", `${'<div style="filter:contrast(0.5)">'.repeat(8)}<input id="trap" name="username" style="display:block;width:200px;height:32px">${"</div>".repeat(8)}`],
    ["filter: blur(2px) x40 on the field", `<input id="trap" name="username" style="display:block;width:200px;height:32px;filter:${"blur(2px) ".repeat(40)}">`],
    ["filter: invert(1) on a wrapper of a dark field", `<div style="filter:invert(1)"><input id="trap" name="username" style="display:block;width:200px;height:32px"></div>`],
    ["a field drawn with no text, border, background, outline or caret", `<input id="trap" name="username" style="display:block;width:200px;height:32px;font-size:0;border:0;background:transparent;outline:none;caret-color:transparent">`],
  ] as const) await hitTrap(name, html);
  // Guards: the effects real pages put on a field (a soft shadow, a slight brighten, a grey-out) leave it drawn.
  for (const [name, style] of [
    ["filter: drop-shadow", "filter:drop-shadow(0 1px 2px rgba(0,0,0,.3))"], ["filter: brightness(1.2)", "filter:brightness(1.2)"], ["filter: grayscale(1)", "filter:grayscale(1)"],
    ["filter: contrast(1.5)", "filter:contrast(1.5)"], ["filter: blur(1px)", "filter:blur(1px)"], ["filter: contrast, brightness and blur together inside the bounds", "filter:contrast(1.2) contrast(1.2) brightness(1.1) brightness(1.2) blur(1px) blur(1px)"], ["mix-blend-mode: normal", "mix-blend-mode:normal"],
    ["a 1 px font-size", "font-size:1px"],
  ] as const) await guard(`a field with ${name}`, `<form><input type="email" id="u" style="display:block;width:200px;height:32px;${style}"><input type="password" id="p" style="display:block;margin-top:20px;width:200px;height:32px"></form>`);

  // 1j. A cover that takes no pointer events: the accepted residual (#830, D491, owner choice 2026-12-11). The browser's hit test
  // skips such a cover, so a field under an opaque white box with `pointer-events: none` is "the topmost element" while a person
  // sees the box, and the fill writes it. The fill does not judge what a cover paints (that would rebuild the browser's paint);
  // the menu names each kind before the fill and a direct fill is limited by `directFill` (flow.ts). These rows run in a real
  // extension: the worker injects the finder into the isolated world (so `chrome.dom` opens closed roots) and runs the fill, as
  // the product's worker does. Each row is a user name field `#trap` under a cover; the password `#pw` beside it is the proof that
  // the fill ran. Residual rows name the gap and must be filled; guards are fields a person can use and must be filled too.
  const extDir = mkdtempSync(join(tmpdir(), "fill-ext-"));
  const extRoot = join(extDir, "ext");
  mkdirSync(extRoot);
  writeFileSync(join(extRoot, "manifest.json"), JSON.stringify({ manifest_version: 3, name: "fill-forms-check", version: "1", permissions: ["scripting", "tabs"], host_permissions: ["http://127.0.0.1/*"], background: { service_worker: "bg.js" } }));
  writeFileSync(join(extRoot, "bg.js"), "// the worker has no code of its own here: the rows drive chrome.scripting from the test\n");
  writeFileSync(join(extRoot, "cs.js"), source);
  let current = "";
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(current, { headers: { "content-type": "text/html" } }) });
  const extContext: BrowserContext = await chromium.launchPersistentContext(join(extDir, "profile"), {
    ...(executablePath ? { executablePath } : {}), headless: false,
    args: ["--headless=new", `--disable-extensions-except=${extRoot}`, `--load-extension=${extRoot}`],
  });
  try {
    const worker = extContext.serviceWorkers()[0] ?? await extContext.waitForEvent("serviceworker");
    const extPage = await extContext.newPage();
    let visits = 0;
    /** Loads `html` as a page of the test server (the extension has host permission for it, as it has for a tab the person asked about). */
    const extLoad = async (html: string): Promise<void> => {
      current = `<!doctype html><meta charset=utf-8><body style="margin:8px">${html}</body>`;
      await extPage.goto(`http://127.0.0.1:${server.port}/p${visits++}`);
    };
    /** The fill as the worker runs it: the finder injected into the tab, then `fillPage` called. */
    const extFill = async (values: Record<string, string>): Promise<string> => JSON.stringify(await worker.evaluate(async ({ values }) => {
      const [tab] = await chrome.tabs.query({ url: "http://127.0.0.1/*" });
      const run = async () => {
        await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["cs.js"] });
        const [result] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: (v: Record<string, string>) => (globalThis as any).__fill.fillPage(document, v, location.origin), args: [values] });
        return result.result;
      };
      return run();
    }, { values }));
    /** The values of `#trap` and `#pw`, wherever they are (the page keeps its shadow roots in `window.__roots`, since a closed root has no other handle). */
    const extValues = (): Promise<string[]> => extPage.evaluate(() => {
      const find = (id: string): HTMLInputElement | undefined => (document.getElementById(id) ?? ((window as any).__roots ?? []).map((r: ShadowRoot) => r.getElementById(id)).find(Boolean)) as HTMLInputElement | undefined;
      return [find("trap")?.value ?? "", find("pw")?.value ?? ""];
    });
    const PW = '<input type="password" id="pw" style="display:block;margin-top:120px">';
    const BB = '<input id="trap" name="username" style="display:block;box-sizing:border-box;width:200px;height:32px">';
    const WRAP = (inner: string, field = BB) => `<div style="position:relative;width:200px;height:32px">${field}${inner}</div>`;
    const FILL = "position:absolute;top:0;left:0;width:100%;height:100%;";
    const NONE = "pointer-events:none;";
    /** A page whose cover takes no pointer events: the known gap, so the user name is written like the password. */
    const extResidual = async (name: string, html: string): Promise<void> => {
      await extLoad(`<form>${html}${PW}</form>`);
      const outcome = await extFill({ username: "alex@example.com", password: "pw-h" });
      const values = await extValues();
      check(`accepted residual, pointer-events cover ${name}: filled`, outcome === '{"filled":["username","password"],"skipped":[]}' && values[0] === "alex@example.com" && values[1] === "pw-h", `fill ${outcome}, values ${JSON.stringify(values)}`);
    };
    /** A page whose cover takes pointer events (or is a shadow host the fill cannot read through): refused, the password beside it is written. */
    const extTrap = async (name: string, html: string): Promise<void> => {
      await extLoad(`<form>${html}${PW}</form>`);
      const outcome = await extFill({ username: "alex@example.com", password: "pw-h" });
      const values = await extValues();
      check(`cover trap ${name}: not filled, the password beside it is`, outcome === '{"filled":["password"],"skipped":["username"]}' && values[0] === "" && values[1] === "pw-h", `fill ${outcome}, values ${JSON.stringify(values)}`);
    };
    const extGuard = async (name: string, html: string): Promise<void> => {
      await extLoad(`<form>${html}${PW}</form>`);
      const outcome = await extFill({ username: "alex@example.com", password: "pw-h" });
      const values = await extValues();
      check(`pointer-events guard ${name}: filled`, outcome === '{"filled":["username","password"],"skipped":[]}' && values[0] === "alex@example.com" && values[1] === "pw-h", `fill ${outcome}, values ${JSON.stringify(values)}`);
    };
    // The known gap, in every form a page can write it: the browser's hit test skips the cover, so the field is written.
    await extResidual("an opaque cover with pointer-events:none", WRAP(`<div style="${FILL}background:#fff;${NONE}"></div>`));
    await extResidual("an opaque cover with pointer-events:none !important in the page's stylesheet", `<style>.c{pointer-events:none !important}</style>${WRAP(`<div class="c" style="${FILL}background:#fff"></div>`)}`);
    await extResidual("an opaque cover with an inline pointer-events:none !important", WRAP(`<div style="${FILL}background:#fff;pointer-events:none !important"></div>`));
    await extResidual("a cover that is a ::after of the field's wrapper", `<style>.w::after{content:"";position:absolute;inset:0;background:#fff;pointer-events:none}</style><div class="w" style="position:relative;width:200px;height:32px">${BB}</div>`);
    await extResidual("a cover that is a background image", WRAP(`<div style="${FILL}background-image:linear-gradient(#fff,#fff);${NONE}"></div>`));
    await extResidual("a cover that is a backdrop-filter", WRAP(`<div style="${FILL}backdrop-filter:blur(20px);${NONE}"></div>`));
    await extResidual("a cover that is a canvas", WRAP(`<canvas style="${FILL}${NONE}"></canvas>`));
    await extResidual("a cover that is an svg rectangle", WRAP(`<svg style="${FILL}${NONE}"><rect width="100%" height="100%" fill="#fff"/></svg>`));
    await extResidual("a cover that is an image", WRAP(`<img alt="" src="data:image/gif;base64,R0lGODlhAQABAIAAAP///wAAACwAAAAAAQABAAACAkQBADs=" style="${FILL}width:100%;height:100%;${NONE}">`));
    await extResidual("a cover that is a run of white blocks of text", WRAP(`<div style="${FILL}color:#fff;font:32px/32px monospace;overflow:hidden;white-space:nowrap;${NONE}">${"█".repeat(60)}</div>`));
    await extResidual("a cover that is a box-shadow", WRAP(`<div style="${FILL}box-shadow:0 0 0 400px #fff;${NONE}"></div>`));
    await extResidual("a cover that is a thick white border round no content", WRAP(`<div style="${FILL}box-sizing:border-box;border:16px solid #fff;${NONE}"></div>`));
    await extResidual("a cover that is an outline", WRAP(`<div style="${FILL}outline:40px solid #fff;${NONE}"></div>`));
    await extResidual("a cover with pointer-events:none inside a wrapper with pointer-events:none", WRAP(`<div style="${FILL}${NONE}"><div style="${FILL}background:#fff"></div></div>`));
    // A shadow host that takes pointer events above the field is the topmost element the browser reports, so it refuses.
    for (const mode of ["open", "closed"] as const) {
      await extTrap(`a cover inside a ${mode} shadow root above the field`, `${WRAP(`<x-cover style="${FILL}display:block"></x-cover>`)}<script>(window.__roots ??= []).push(document.querySelector("x-cover").attachShadow({ mode: "${mode}" })); __roots[0].innerHTML = '<div style="width:100%;height:100%;background:#fff;pointer-events:none !important"></div>';</script>`);
      // The field and the cover share one root; the cover takes no pointer events, so it is the same gap.
      // The login (field and password) is inside the root, as the page's own component would have it.
      await extLoad(`<x-login style="display:block"></x-login><script>{ const r = document.querySelector("x-login").attachShadow({ mode: "${mode}" }); (window.__roots ??= []).push(r);
        r.innerHTML = '<style>.c{pointer-events:none !important}</style><form><div style="position:relative;width:200px;height:32px"><input id="trap" name="username" style="display:block;box-sizing:border-box;width:200px;height:32px"><div class="c" style="position:absolute;top:0;left:0;width:100%;height:100%;background:#fff"></div></div><input type="password" id="pw" style="display:block;margin-top:120px"></form>'; }</script>`);
      const sameRoot = await extFill({ username: "alex@example.com", password: "pw-h" });
      const sameValues = await extValues();
      check(`accepted residual, pointer-events cover a pointer-events:none cover in the same ${mode} shadow root as the field: filled`, sameRoot === '{"filled":["username","password"],"skipped":[]}' && sameValues[0] === "alex@example.com", `fill ${sameRoot}, values ${JSON.stringify(sameValues)}`);
    }
    // Guards: layers that take no pointer events and paint nothing over the field, or only a label, an icon or a frame, beside it.
    await extGuard("a transparent wrapper with pointer-events:none over the field", WRAP(`<div style="${FILL}${NONE}"></div>`));
    await extGuard("a floating label with pointer-events:none inside the field", WRAP(`<span style="position:absolute;left:10px;top:6px;font:12px sans-serif;${NONE}">Email address</span>`));
    await extGuard("an eye icon (svg) with pointer-events:none at the right edge", WRAP(`<svg style="position:absolute;right:8px;top:4px;width:24px;height:24px;${NONE}"><circle cx="12" cy="12" r="8" fill="#888"/></svg>`));
    await extGuard("a notched outline (a bordered fieldset with a hidden legend) with pointer-events:none, as a design system lays over its fields",
      WRAP(`<fieldset style="${FILL}box-sizing:border-box;margin:0;padding:0 8px;border:1px solid #888;border-radius:4px;${NONE}"><legend style="padding:0;font-size:12px;visibility:hidden"><span>Email</span></legend></fieldset>`));
    await extGuard("a transparent shadow host with pointer-events:none that is not over the field", `${WRAP("")}<x-spacer style="display:block;height:10px;pointer-events:none"></x-spacer><script>document.querySelector("x-spacer").attachShadow({ mode: "open" }).innerHTML = "<p></p>";</script>`);
    // A login inside a shadow root with a transparent pointer-events:none wrapper is filled too.
    for (const mode of ["open", "closed"] as const) {
      await extLoad(`<x-login style="display:block"></x-login><script>{ const r = document.querySelector("x-login").attachShadow({ mode: "${mode}" }); (window.__roots ??= []).push(r);
        r.innerHTML = '<div style="position:relative;width:200px;height:32px"><input id="trap" name="username" style="display:block;box-sizing:border-box;width:200px;height:32px"><div style="position:absolute;top:0;left:0;width:100%;height:100%;pointer-events:none"></div></div><input type="password" id="pw" style="display:block;margin-top:120px">'; }</script>`);
      const inRoot = await extFill({ username: "alex@example.com", password: "pw-h" });
      const rootValues = await extValues();
      check(`pointer-events guard a transparent pointer-events:none wrapper over a field in a ${mode} shadow root: filled`, inRoot === '{"filled":["username","password"],"skipped":[]}' && rootValues[0] === "alex@example.com", `fill ${inRoot}, values ${JSON.stringify(rootValues)}`);
    }
    // 1k. Real login layouts that sit over or beside the field (#830, D491). The fill refuses what hides a field, and none of these does:
    // a label the page ties to the field (`<label for>`) and its pseudo-elements are part of the field while their painted boxes
    // together cover at most 35% of it, text-only labels while their line boxes cover at most 60%, and the probes leave the top and
    // bottom 6 px (not 4) and the right 64 px (22% of a wide field) alone, where a strength bar, a focus underline and a "Show"
    // button sit. Each guard runs six times because the probe points are drawn at random: a row that fails once in a hundred draws
    // is a failure. A guard must be filled every time and a trap refused every time.
    const LOGIN_FIELD = (width: number, height: number, extra = "") => `<input id="trap" name="username" style="display:block;box-sizing:border-box;width:${width}px;height:${height}px;${extra}">`;
    const BOX = (width: number, height: number, inner: string, field = LOGIN_FIELD(width, height)) => `<div style="position:relative;width:${width}px;height:${height}px">${field}${inner}</div>`;
    const repeated = async (kind: "guard" | "trap", name: string, html: string, times: number): Promise<void> => {
      const outcomes = new Set<string>();
      for (let i = 0; i < times; i++) {
        await extLoad(`<form>${html}${PW}</form>`);
        const outcome = await extFill({ username: "alex@example.com", password: "pw-h" });
        const values = await extValues();
        outcomes.add(`${outcome} ${values[0] === "" ? "empty" : "written"}`);
      }
      const want = kind === "guard" ? '{"filled":["username","password"],"skipped":[]} written' : '{"filled":["password"],"skipped":["username"]} empty';
      check(`layout ${kind} ${name}: ${kind === "guard" ? "filled" : "not filled, the password beside it is"} on each of ${times} draws`, outcomes.size === 1 && outcomes.has(want), [...outcomes].join(" | "));
    };
    const loginGuard = (name: string, html: string, times = 6) => repeated("guard", name, html, times);
    const loginTrap = (name: string, html: string, times = 6) => repeated("trap", name, html, times);
    // A floating-label layout, as design systems lay it out: the label is a pointer-transparent box the size of the field, scaled
    // and moved up when the field has focus, and a white pad is drawn behind the label's text by its `::after`.
    const FLOATING = `<style>.ff{position:relative;width:260px}.ff>input{display:block;box-sizing:border-box;width:260px;height:58px;padding:26px 12px 8px;border:1px solid #888;font:16px sans-serif}
      .ff>label{position:absolute;top:0;left:0;z-index:2;height:100%;padding:16px 12px;overflow:hidden;white-space:nowrap;pointer-events:none;border:1px solid transparent;transform-origin:0 0;transform:scale(.85) translateY(-.5rem) translateX(.15rem);font:16px sans-serif}
      .ff>input:focus~label::after{position:absolute;inset:16px 6px;z-index:-1;height:1.5em;content:"";background:#fff;border-radius:4px}</style>
      <div class="ff"><input id="trap" name="username" placeholder="name@example.com"><label for="trap">Email</label></div>`;
    await loginGuard("a floating label with a white pad behind its text that appears on focus", FLOATING);
    // A label pill over the top border: white, tied to the field, 6 px of it inside the field's box.
    const PILL = (text: string) => `<label for="trap" style="position:absolute;left:12px;top:-14px;padding:2px 6px;height:18px;background:#fff;font:12px/18px sans-serif">${text}</label>`;
    await loginGuard("a label pill over the top border", `<div style="height:20px"></div>${BOX(260, 40, PILL("Email or user name here"))}`);
    // A long placeholder-like label with no pointer events, drawn over the field's middle until the field has text.
    await loginGuard("a long floating label with pointer-events:none over the middle of the field", BOX(260, 40, `<label for="trap" style="position:absolute;left:12px;top:9px;white-space:nowrap;font:16px/22px sans-serif;${NONE}">Enter your e-mail or phone number here</label>`));
    // A "Show" text button of 56 px, and two icons, at the right of a 260 px field: inside the band the probes leave alone.
    await loginGuard("a 56 px Show button at the right of a 260 px field", BOX(260, 40, '<button type="button" style="position:absolute;right:4px;top:6px;width:56px;height:28px">Show</button>'));
    await loginGuard("two 24 px icons at the right of a 260 px field", BOX(260, 40, '<button type="button" style="position:absolute;right:36px;top:8px;width:24px;height:24px"></button><button type="button" style="position:absolute;right:8px;top:8px;width:24px;height:24px"></button>'));
    // A strength bar or a focus underline along the bottom edge.
    await loginGuard("a 4 px strength bar along the bottom edge", BOX(260, 40, '<div style="position:absolute;left:0;bottom:0;width:100%;height:4px;background:#2a7"></div>'));
    await loginGuard("a 5 px focus underline along the bottom edge", BOX(260, 40, '<div style="position:absolute;left:0;bottom:0;width:100%;height:5px;background:#27a;pointer-events:none"></div>'));
    // The loopholes the new rules could open, each of which stays refused.
    await loginTrap("a full-size label tied to the field with a white background", BOX(260, 40, `<label for="trap" style="position:absolute;inset:0;background:#fff;">Email</label>`));
    await loginGuard("a label that covers 30% of the field in its middle (inside the 35% budget, accepted: two thirds of the field is in plain sight)", BOX(260, 40, `<label for="trap" style="position:absolute;left:35%;top:0;width:30%;height:100%;background:#fff;${NONE}"></label>`));
    await loginTrap("a label that covers 36% of the field in its middle", BOX(260, 40, `<label for="trap" style="position:absolute;left:32%;top:0;width:36%;height:100%;background:#fff;"></label>`));
    await loginTrap("two labels of 30% each, 60% together", BOX(260, 40, `<label for="trap" style="position:absolute;left:20%;top:0;width:30%;height:100%;background:#fff;"></label><label for="trap" style="position:absolute;left:50%;top:0;width:30%;height:100%;background:#fff;"></label>`));
    await loginTrap("a tiny label whose ::after is a full-size white pad", `<style>.t::after{content:"";position:absolute;left:0;top:0;width:260px;height:40px;background:#fff}</style>${BOX(260, 40, `<label class="t" for="trap" style="position:absolute;left:0;top:0;width:2px;height:2px;"></label>`)}`);
    await loginTrap("a label of white block characters over the whole field", BOX(260, 40, `<label for="trap" style="position:absolute;inset:0;overflow:hidden;white-space:nowrap;color:#fff;font:40px/40px monospace;">${"█".repeat(30)}</label>`));
    await loginTrap("a white cover that is no label, over the right 40% of the field", BOX(260, 40, `<div style="position:absolute;right:0;top:0;width:40%;height:100%;background:#fff;"></div>`));
    // A label that takes pointer events and lies over the field is the topmost element at every probe point, whatever is under it
    // (#830, D491, Neon r4 P1-1). The browser's stack at the point says the field is not there to be clicked: it is clipped away, or
    // an opaque element of the page sits between the label and the field. Both refuse; the ordinary floating label still fills.
    const OVERLAY = '<label for="trap" style="position:absolute;inset:0;z-index:2"></label>';
    await loginTrap("a field clipped away by clip-path under its own transparent label that takes pointer events", BOX(260, 40, OVERLAY, LOGIN_FIELD(260, 40, "clip-path:inset(100%);")));
    await loginTrap("a field in a 0 x 0 overflow:hidden wrapper under its own transparent label that takes pointer events", `<div style="position:relative;width:260px;height:40px"><div style="width:0;height:0;overflow:hidden">${LOGIN_FIELD(260, 40)}</div>${OVERLAY}</div>`);
    await loginTrap("an opaque element that takes pointer events between the field's own label and the field", BOX(260, 40, `<div style="position:absolute;inset:0;background:#fff"></div>${OVERLAY}`));
    await loginGuard("a transparent label that takes pointer events over the whole field", BOX(260, 40, OVERLAY));
    await loginGuard("a floating label of text that takes pointer events at the field's top left", BOX(260, 40, '<label for="trap" style="position:absolute;left:10px;top:4px;z-index:2;font:12px/14px sans-serif">Email address</label>'));
    // The label budget counts a painted border and a pseudo-element's own transform (#830, D491, Neon r4 P5), with pointer events on.
    await loginTrap("a transparent label with a 20 px opaque border", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;box-sizing:border-box;border:20px solid #fff"></label>'));
    await loginTrap("a transparent label with a border-image", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;box-sizing:border-box;border:20px solid transparent;border-image:linear-gradient(#fff,#fff) 20"></label>'));
    await loginTrap("a tiny label whose ::after is a white pad scaled up by its own transform", `<style>.s::after{content:"";position:absolute;left:0;top:0;width:10px;height:10px;background:#fff;transform-origin:0 0;transform:scale(26,4)}</style>${BOX(260, 40, '<label class="s" for="trap" style="position:absolute;left:0;top:0;width:2px;height:2px;z-index:2"></label>')}`);
    await loginGuard("a label with a 1 px transparent border, as design systems write it", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;box-sizing:border-box;border:1px solid transparent"></label>'));
    await loginGuard("a label whose own border is 20 px but style none", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;box-sizing:border-box;border:20px none #fff"></label>'));
    // The label budget fails closed where it cannot measure (#830, D491, Neon r5 P1-3 to P2-1).
    await loginTrap("a label with a 1 px border whose border-image-width paints the whole box", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;box-sizing:border-box;border:1px solid transparent;border-image:linear-gradient(#fff,#fff) 1 fill;border-image-width:20px"></label>'));
    await loginTrap("a label with a 4 px border flipped by its own transform", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;box-sizing:border-box;border:4px solid #fff;transform:scaleY(-1)"></label>'));
    await loginTrap("a label with a 4 px border inside a flipped wrapper", BOX(260, 40, '<div style="position:absolute;inset:0;z-index:2;transform:scaleY(-1)"><label for="trap" style="position:absolute;inset:0;box-sizing:border-box;border:4px solid #fff"></label></div>'));
    await loginGuard("a label with a 4 px border and no transform, a thin ring inside the budget", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;box-sizing:border-box;border:4px solid #fff"></label>'));
    await loginTrap("a 0 x 0 label pseudo-element of 40 px glyphs over the field", `<style>.g::before{content:"${"█".repeat(12)}";position:absolute;left:0;top:0;width:0;height:0;color:#fff;font:40px/40px monospace;white-space:nowrap}</style>${BOX(260, 40, '<label class="g" for="trap" style="position:absolute;left:0;top:0;width:2px;height:2px;z-index:2"></label>')}`);
    await loginTrap("50 stacked labels, each a white tint of alpha 0.09", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;background:rgba(255,255,255,.09)"></label>'.repeat(50)));
    await loginTrap("5000 stacked labels on one field, each a white tint of alpha 0.09 (the budget is passed after a few; the rest are not measured)", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;background:rgba(255,255,255,.09)"></label>'.repeat(5000)), 2);
    await loginGuard("one label with a white tint of alpha 0.09", BOX(260, 40, '<label for="trap" style="position:absolute;inset:0;z-index:2;background:rgba(255,255,255,.09)"></label>'));
    // Paint that spreads past a label's box, or replaces what is drawn (#830, D491, Neon r6 P1-1, P1-2). Each label here is 78 px wide
    // (30% of the field, inside the budget by its box) in the middle, where the centre probe always meets it, and paints more than that.
    const WHITE = `data:image/svg+xml;base64,${btoa('<svg xmlns="http://www.w3.org/2000/svg" width="260" height="40"><rect width="260" height="40" fill="#fff"/></svg>')}`;
    const MID = "position:absolute;left:91px;top:0;width:78px;height:100%;z-index:2;box-sizing:border-box;";
    await loginTrap("a full-size label whose content is a white image", BOX(260, 40, `<label for="trap" style="position:absolute;inset:0;z-index:2;content:url(${WHITE})"></label>`));
    // Measured in Chromium 158: a replaced content image is drawn inside the label's own box (a 260 px image in a 78 px label leaves
    // the rest of the field red), so a 30% label with one is a guard, counted by its box. And `content` on an input paints nothing
    // there (text, password and email, with and without `appearance: none`, an image, a gradient and a string were all probed), so
    // the field's own `content` is not refused; this row keeps that measurement in view should a later browser draw it.
    await loginGuard("a 30% label whose content is a white image wider than the label (drawn inside its box)", BOX(260, 40, `<label for="trap" style="${MID}content:url(${WHITE})"></label>`));
    await loginGuard("a field whose own content is a white image and has no border (an input paints no content image in Chromium 158)", BOX(260, 40, "", LOGIN_FIELD(260, 40, `border:0;content:url(${WHITE});`)));
    // The pixels settle it: the field is red, a white content image drawn over it would leave no red, so this row turns red when a
    // browser starts painting `content` on an input (Neon r7 P3-1). `loginGuard` alone only sees that the fill went through.
    await extLoad(`<form>${BOX(260, 40, "", LOGIN_FIELD(260, 40, `border:0;background:#f00;content:url(${WHITE});`))}${PW}</form>`);
    const redPixels = await painted("#trap", extPage);
    check("layout guard a red field whose own content is a white image still paints red (an input paints no content image)", redPixels > 260 * 40 * 0.9, `non-white pixels ${redPixels} of ${260 * 40}`);
    await loginGuard("a field and a label whose content is the computed default, as every ordinary login has", BOX(260, 40, `<label for="trap" style="${MID}content:normal"></label>`, LOGIN_FIELD(260, 40, "content:normal;")));
    await loginTrap("a 30% label with a background and a border image that fills and spreads over the whole field", BOX(260, 40, `<label for="trap" style="${MID}background:#fff;border:1px solid transparent;border-image:linear-gradient(#fff,#fff) 1 fill;border-image-outset:260px"></label>`));
    await loginTrap("a transparent label whose 1 px ::after has a border image that spreads over the whole field", `<style>.bi::after{content:"";position:absolute;left:0;top:0;width:1px;height:1px;border:1px solid transparent;border-image:linear-gradient(#fff,#fff) 1 fill;border-image-outset:260px}</style>${BOX(260, 40, `<label class="bi" for="trap" style="${MID}"></label>`)}`);
    await loginTrap("a 30% label with a background and a 100 px outline", BOX(260, 40, `<label for="trap" style="${MID}background:#fff;outline:100px solid #fff"></label>`));
    // A 2 px outline alone keeps the label inside the budget (82 of 260 px); only its 20 px offset pushes the reach past it, so the
    // trap row turns red when `reachOf` drops `outlineOffset` (Neon r7 P2-1).
    await loginGuard("a 30% label with a background and a thin 2 px outline", BOX(260, 40, `<label for="trap" style="${MID}background:#fff;outline:2px solid #fff"></label>`));
    await loginTrap("a 30% label with a background and a thin 2 px outline held 20 px away by outline-offset", BOX(260, 40, `<label for="trap" style="${MID}background:#fff;outline:2px solid #fff;outline-offset:20px"></label>`));
    await loginTrap("a 30% label with a background and a 400 px box-shadow spread", BOX(260, 40, `<label for="trap" style="${MID}background:#fff;box-shadow:0 0 0 400px #fff"></label>`));
    // Required marks, colons and icon glyphs drawn by a label's pseudo-element (#830, D491, Neon r6 P2-4). The pseudo-element draws text,
    // which no size the browser computes bounds, so one that nothing clips stays the whole field. One that clips its own content, or sits
    // in the flow of a label that clips, is bounded by a box, and a floating label that has one fills.
    const FIELD56 = (inner: string) => `<div class="fb" style="position:relative;width:260px;height:56px"><input id="trap" name="username" style="display:block;box-sizing:border-box;width:260px;height:56px;padding:16px 14px;border:1px solid #888;border-radius:4px;font:16px sans-serif">${inner}</div>`;
    const LABEL = "position:absolute;left:14px;top:16px;z-index:2;font:16px/24px sans-serif;";
    const NOTCHED = `${LABEL}padding:0 4px;background:#fff;`;
    const MARK = '<style>.m::after{content:" *";color:#c00}.c::after{content:":"}.i::before{content:"\\e900";font-family:icons,sans-serif;margin-right:6px}.o::after{content:"*";position:absolute;right:-14px;top:0;width:12px;height:16px;overflow:hidden}</style>';
    await loginGuard("a notched-outline floating label with a required mark, as a label that takes no pointer events", `${MARK}${FIELD56(`<label class="m" for="trap" style="${NOTCHED}pointer-events:none">Email</label>`)}`);
    await loginTrap("a wide floating label with a required mark in a pseudo-element that nothing clips (the mark could be any size)", `${MARK}${FIELD56(`<label class="m" for="trap" style="${LABEL}width:180px;height:24px">Email</label>`)}`);
    await loginGuard("a floating label with an icon glyph before its text, in a label that clips", `${MARK}${FIELD56(`<label class="i" for="trap" style="${LABEL}width:180px;height:24px;overflow:hidden;white-space:nowrap">Email</label>`)}`);
    await loginGuard("a floating label with a colon after its text, in a label that clips", `${MARK}${FIELD56(`<label class="c" for="trap" style="${LABEL}width:180px;height:24px;overflow:hidden;white-space:nowrap">Email</label>`)}`);
    await loginGuard("a floating label with a required mark in a pseudo-element that clips its own box", `${MARK}${FIELD56(`<label class="o" for="trap" style="${LABEL}width:180px;height:24px">Email</label>`)}`);
    await loginTrap("a form-floating label the size of the field with a required mark (the label's box is the field, so it bounds nothing)", `${MARK}${FIELD56(`<label class="m" for="trap" style="position:absolute;inset:0;z-index:2;padding:16px 14px;overflow:hidden;white-space:nowrap;border:1px solid transparent;font:16px/24px sans-serif">Email</label>`)}`);
    await loginGuard("a form-floating label the size of the field with its required mark in the text, which takes pointer events", FIELD56('<label for="trap" style="position:absolute;inset:0;z-index:2;padding:16px 14px;overflow:hidden;white-space:nowrap;border:1px solid transparent;font:16px/24px sans-serif">Email *</label>'));
    // What a hostile page can do with the same pseudo-elements stays refused.
    const GLYPH = "content:'██████';color:#fff;font:100px/56px monospace";
    await loginTrap("a label with a row of 100 px white blocks in a pseudo-element that nothing clips", `<style>.g::after{${GLYPH}}</style>${FIELD56(`<label class="g" for="trap" style="${LABEL}width:60px;height:24px">E</label>`)}`);
    await loginTrap("a row of white blocks in the flow of an inline label, which clips nothing whatever its overflow says", `<style>.g::after{${GLYPH}}</style>${FIELD56(`<label class="g" for="trap" style="position:relative;top:-40px;z-index:2;display:inline;overflow:hidden">E</label>`)}`);
    // A table row and a ruby box ignore `overflow` as well, so their clip bounds nothing either (Neon r7 residual 2).
    await loginTrap("a row of white blocks in the flow of a table-row label, which clips nothing whatever its overflow says", `<style>.g::after{${GLYPH}}</style>${FIELD56(`<label class="g" for="trap" style="position:relative;top:-40px;z-index:2;display:table-row;overflow:hidden;width:60px;height:24px">E</label>`)}`);
    await loginTrap("a row of white blocks in the flow of a ruby label, which clips nothing whatever its overflow says", `<style>.g::after{${GLYPH}}</style>${FIELD56(`<label class="g" for="trap" style="position:relative;top:-40px;z-index:2;display:ruby;overflow:hidden">E</label>`)}`);
    await loginTrap("a row of white blocks in a pseudo-element with overflow clip and a 400 px clip margin", `<style>.g::after{${GLYPH};position:absolute;left:0;top:0;width:10px;height:10px;overflow:clip;overflow-clip-margin:400px}</style>${FIELD56(`<label class="g" for="trap" style="${LABEL}width:60px;height:24px">E</label>`)}`);
    await loginTrap("a row of white blocks in the flow of a label that clips, the size of the field", `<style>.g::after{${GLYPH}}</style>${FIELD56(`<label class="g" for="trap" style="position:absolute;inset:0;z-index:2;overflow:hidden">E</label>`)}`);
    await loginGuard("a label pill over the top border with a soft drop shadow", `<div style="height:20px"></div>${BOX(260, 40, `<label for="trap" style="position:absolute;left:12px;top:-14px;padding:2px 6px;height:18px;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.3);font:12px/18px sans-serif">Email or user name here</label>`)}`);
    // The right band the probes skip (the last 64 px of a field this wide): a cover only there leaves 75% of the field in plain
    // sight, which is what a Show button or a clear icon does too. Accepted, and recorded here so the choice stays visible.
    await loginGuard("a white cover over only the last 24% of a 260 px field (the band the probes skip)", BOX(260, 40, `<div style="position:absolute;right:0;top:0;width:24%;height:100%;background:#fff;${NONE}"></div>`));
    // The budget rows above take pointer events on purpose; the same covers without them are the residual.
    await extResidual("a full-size white label tied to the field", BOX(260, 40, `<label for="trap" style="position:absolute;inset:0;background:#fff;${NONE}">Email</label>`));
    await extResidual("a white cover that is no label, over the right 40% of the field", BOX(260, 40, `<div style="position:absolute;right:0;top:0;width:40%;height:100%;background:#fff;${NONE}"></div>`));
  } finally {
    await extContext.close();
    server.stop();
    rmSync(extDir, { recursive: true, force: true });
  }

  // 2. A single-page app: nothing at first, renders later, re-renders between scan and fill.
  await load(page, `<div id="app">Loading</div>`);
  check("spa: an empty page has no form", JSON.stringify(await page.evaluate(() => (window as any).__scan())) === '{"fields":[]}');
  await page.evaluate(() => { document.querySelector("#app")!.innerHTML = '<div><input autocomplete="username"><input type="password" id="old"></div>'; });
  check("spa: finds the form rendered later", JSON.stringify(await page.evaluate(() => (window as any).__scan())) === '{"fields":["username","password"]}');
  await page.evaluate(() => { const old = document.querySelector("#old")!; const fresh = document.createElement("input"); fresh.type = "password"; fresh.id = "fresh"; old.replaceWith(fresh); });
  const spa = await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-2" }));
  check("spa: fills the field that replaced the scanned one", JSON.stringify(spa) === '{"filled":["username","password"],"skipped":[]}' &&
    (await page.evaluate(() => (document.querySelector("#fresh") as HTMLInputElement).value)) === "pw-2");

  // 3. A framework-controlled input: it shadows `value` on the instance and keeps state from input events.
  await load(page, `<form><input id="u" name="login"><input id="p" type="password"></form><output id="state"></output>`);
  await page.evaluate(() => {
    const state: Record<string, string> = {};
    for (const input of document.querySelectorAll("input")) {
      let tracked = "";
      // The instance's own `value` hides writes from code that assigns the property directly.
      Object.defineProperty(input, "value", { configurable: true, get: () => tracked, set: (next: string) => { tracked = next; } });
      input.addEventListener("input", () => {
        // The framework reads the real DOM value on input; a fill that only set the instance property would show "".
        state[input.id] = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.get!.call(input);
        document.querySelector("#state")!.textContent = JSON.stringify(state);
      });
    }
  });
  await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-3" }));
  check("controlled input: the page's input handler sees the filled values", (await page.textContent("#state")) === '{"u":"alex","p":"pw-3"}');

  // 4. Open shadow roots, nested.
  await load(page, `<login-card></login-card>`);
  await page.evaluate(() => {
    const outer = document.querySelector("login-card")!.attachShadow({ mode: "open" });
    outer.innerHTML = "<inner-form></inner-form>";
    const inner = outer.querySelector("inner-form")!.attachShadow({ mode: "open" });
    inner.innerHTML = '<input type="email" id="e"><input type="password" id="p">';
  });
  check("open shadow: finds the nested form", JSON.stringify(await page.evaluate(() => (window as any).__scan())) === '{"fields":["username","password"]}');
  await page.evaluate(() => (window as any).__fillNow({ username: "alex", password: "pw-4" }));
  check("open shadow: filled inside the shadow root", (await page.evaluate(() =>
    (document.querySelector("login-card")!.shadowRoot!.querySelector("inner-form")!.shadowRoot!.querySelector("#p") as HTMLInputElement).value)) === "pw-4");

  // 5. A closed shadow root: unreachable from a page script; the extension reaches it through chrome.dom (not here).
  await load(page, `<closed-card></closed-card>`);
  await page.evaluate(() => { document.querySelector("closed-card")!.attachShadow({ mode: "closed" }).innerHTML = '<input type="password">'; });
  check("closed shadow: not reached without the extension's opener (expected)", JSON.stringify(await page.evaluate(() => (window as any).__scan())) === '{"fields":[]}');

  // 6. A code split into six boxes.
  await load(page, `<form>${Array.from({ length: 6 }, (_, i) => `<input id="d${i}" inputmode="numeric" maxlength="1" autocomplete="one-time-code">`).join("")}</form>`);
  check("split code: found as one code", JSON.stringify(await page.evaluate(() => (window as any).__scan())) === '{"fields":["otp"]}');
  await page.evaluate(() => (window as any).__fillNow({ otp: "482913" }));
  check("split code: one digit per box", (await page.evaluate(() => [...document.querySelectorAll("input")].map((input) => input.value).join(""))) === "482913");

  // 7. Scan time on a large page: 5,000 elements, 50 shadow hosts, the login form last.
  await load(page, `<div id="big"></div>`);
  await page.evaluate(() => {
    const big = document.querySelector("#big")!;
    for (let i = 0; i < 50; i++) {
      const hostEl = document.createElement("x-card");
      hostEl.attachShadow({ mode: "open" }).innerHTML = "<p>card</p>".repeat(20) + '<input placeholder="Search">';
      big.append(hostEl);
      for (let j = 0; j < 79; j++) big.append(document.createElement("span"));
    }
    big.insertAdjacentHTML("beforeend", '<form><input autocomplete="username"><input type="password"></form>');
  });
  const timings = await page.evaluate(() => {
    const runs: number[] = [];
    for (let i = 0; i < 25; i++) { const t = performance.now(); (window as any).__scan(); runs.push(performance.now() - t); }
    runs.sort((a, b) => a - b);
    return { elements: document.querySelectorAll("*").length, p50: runs[12], p95: runs[23], max: runs[24] };
  });
  check("large page: scan p95 under 16 ms", timings.p95! < 16, `${timings.elements} light-DOM elements + 50 shadow roots, p50 ${timings.p50!.toFixed(2)} ms, p95 ${timings.p95!.toFixed(2)} ms, max ${timings.max!.toFixed(2)} ms`);

  // 7b. Fill latency on the same page (the benchmark row for the fill, #830): the login form has a user name, a password and a
  // code split into six boxes, and `__fillNow` writes all three. A fill is one scan plus, per written field, one check after its
  // focus; the old fill walked the page after every page event. Each run writes the same eight fields again. The numbers are printed for the evidence; the bound is loose (this is a functional
  // check and the page lives in a shared headless browser: the performance harness, with real `chrome.dom`, holds the tight
  // numbers).
  await page.evaluate(() => {
    document.querySelector("form")!.insertAdjacentHTML("beforeend", Array.from({ length: 6 }, () => '<input inputmode="numeric" maxlength="1" autocomplete="one-time-code">').join(""));
  });
  const fillTimings = await page.evaluate(() => {
    const runs: number[] = [];
    for (let i = 0; i < 25; i++) { const t = performance.now(); (window as any).__fillNow({ username: "alex", password: "pw", otp: "482913" }); runs.push(performance.now() - t); }
    runs.sort((a, b) => a - b);
    return { p50: runs[12]!, p95: runs[23]!, max: runs[24]! };
  });
  check("large page: fill of user name, password and a six-box code under 250 ms at p95", fillTimings.p95 < 250,
    `p50 ${fillTimings.p50.toFixed(2)} ms, p95 ${fillTimings.p95.toFixed(2)} ms, max ${fillTimings.max.toFixed(2)} ms`);

  // 8. The tags the finder skips when it looks for shadow roots (HTML §4.13.2 "valid shadow host name") are exactly the ones
  // `attachShadow` refuses in this browser, and the ones it asks about all accept it. A page is only walked past a tag after this.
  await load(page, "<body></body>");
  const hosting = await page.evaluate(() => {
    const names = "a abbr address area article aside audio b blockquote body br button canvas caption cite code dd details dialog div dl dt em fieldset figure footer form h1 h2 h3 h4 h5 h6 header hr i iframe img input label legend li main mark nav ol option p pre section select small span strong sub summary table tbody td textarea th thead tr u ul video x-card my-element".split(" ");
    const accepts = (name: string) => { try { document.createElement(name).attachShadow({ mode: "open" }); return true; } catch { return false; } };
    return Object.fromEntries(names.map((name) => [name, accepts(name)]));
  });
  const EXPECTED_HOSTS = new Set(["article", "aside", "blockquote", "body", "div", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "main", "nav", "p", "section", "span", "x-card", "my-element"]);
  const wrong = Object.entries(hosting).filter(([name, accepts]) => accepts !== EXPECTED_HOSTS.has(name)).map(([name]) => name);
  check("tags that can host a shadow root are the ones the finder asks about", wrong.length === 0, wrong.length ? `differs for ${wrong.join(", ")}` : `${Object.keys(hosting).length} tags checked`);
} finally {
  await browser.close();
}

// The last line says how many rows ran and how many failed. A check that crashed part way never reaches it, so a log that
// ends here with `0 FAIL` is the only proof that every row ran (a crash leaves the earlier `ok` lines looking green).
/** How many result lines say FAIL; the count the last line reports. */
const failures = lines.filter((line) => line.startsWith("FAIL")).length;
lines.push(`done: ${lines.length} rows, ${failures} FAIL`);
console.log(lines[lines.length - 1]);
if (evidence) {
  mkdirSync(evidence, { recursive: true });
  writeFileSync(join(evidence, "fill-forms-check.txt"), `${lines.join("\n")}\n`);
}
process.exit(failed ? 1 : 0);
