// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Real-browser check of the fill menu's disclosure line (#830 B4, D491), run by hand or by a job:
 *
 *   FILL_CHECK_CHROMIUM=<path> bun run test/extension-fill-menu.check.ts [evidence-dir]
 *
 * It bundles the extension's mockup page (`fill-preview.ts`, which runs the real fill flow over the release test double and
 * a fake page that asks for a user name, a password and a one-time code), serves it with the product's own styles, and checks
 * in headless Chromium that the one line under the list names exactly what a press would fill for the highlighted login, in
 * the extension's own words, and follows the highlight with the arrow keys. A locked page shows no such line. It writes a
 * screenshot beside the result lines when an evidence folder is given. Every check prints `ok` or `FAIL`; the exit code is
 * non-zero on any FAIL.
 */
import { chromium } from "playwright";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fillStyles } from "../../browser-extension/page-styles";

/** Where the result lines and the screenshot are written; optional. */
const evidence = process.argv[2] ? resolve(process.argv[2]) : undefined;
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

/** The mockup page bundled for the browser, built fresh from the extension source on every run. */
const bundle = await Bun.build({ entrypoints: [resolve(import.meta.dir, "../../browser-extension/src/fill-preview.ts")], target: "browser", format: "esm" });
if (!bundle.success) throw new AggregateError(bundle.logs, "could not bundle fill-preview.ts");
/** The bundled mockup script, served as `/fill-preview.js`. */
const script = await bundle.outputs[0]!.text();
/** The product's own fill-window styles, so the line is checked in its real look. */
const css = await fillStyles();
/** The page shell: the extension window's menu container plus the bundled script. */
const html = `<!doctype html><meta charset=utf-8><link rel=stylesheet href=/fill.css><body class="fill-body"><main class="fill-menu" id="menu" aria-live="polite"></main><script type="module" src="/fill-preview.js"></script>`;
/** A local server on a free port for the shell, the styles and the script. */
const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (request) => {
  const path = new URL(request.url).pathname;
  if (path === "/fill.css") return new Response(css, { headers: { "content-type": "text/css" } });
  if (path === "/fill-preview.js") return new Response(script, { headers: { "content-type": "text/javascript" } });
  return new Response(html, { headers: { "content-type": "text/html" } });
} });
/** Headless Chromium, from FILL_CHECK_CHROMIUM when set, otherwise the playwright default. */
const browser = await chromium.launch(process.env.FILL_CHECK_CHROMIUM ? { executablePath: process.env.FILL_CHECK_CHROMIUM } : {});
try {
  const page = await browser.newPage({ viewport: { width: 360, height: 420 } });
  const line = () => page.locator("#menu .fill-line").allTextContents();
  await page.goto(`http://127.0.0.1:${server.port}/?state=choose&theme=ink`);
  await page.waitForSelector("html[data-ready=true]");
  check("menu: the line under the list names the first login's kinds in the extension's words", JSON.stringify(await line()) === '["Fills username, password and one-time code on login.example.com"]', JSON.stringify(await line()));
  await page.keyboard.press("ArrowDown");
  check("menu: the line follows the highlight to a login with no one-time code", JSON.stringify(await line()) === '["Fills username and password on login.example.com"]', JSON.stringify(await line()));
  await page.keyboard.press("ArrowDown");
  check("menu: a same-site login has its own line", JSON.stringify(await line()) === '["Fills username and password on login.example.com"]', JSON.stringify(await line()));
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("ArrowUp");
  check("menu: the line follows the highlight back up", JSON.stringify(await line()) === '["Fills username, password and one-time code on login.example.com"]', JSON.stringify(await line()));
  check("menu: one line only, no text from the page", (await page.locator("#menu .fill-line").count()) === 1);
  if (evidence) { mkdirSync(evidence, { recursive: true }); await page.screenshot({ path: join(evidence, "fill-menu-disclosure-ink.png") }); }
  // A page on another port is another site to the match policy, so the title line and the disclosure line both say the port.
  await page.goto(`http://127.0.0.1:${server.port}/?state=port&theme=ink`);
  await page.waitForSelector("html[data-ready=true]");
  check("menu: a non-default port is in the host line", JSON.stringify(await page.locator("#menu .fill-host").allTextContents()) === '["login.example.com:8443"]', JSON.stringify(await page.locator("#menu .fill-host").allTextContents()));
  check("menu: a non-default port is in the disclosure line", JSON.stringify(await line()) === '["Fills username, password and one-time code on login.example.com:8443"]', JSON.stringify(await line()));
  // A press fills only when the line already on screen names exactly that login's kinds (#830, D491, Neon r4 P1-2). The gestures below are
  // dispatched inside one task, so no frame can draw the line between reaching a login and pressing it; `frames` lets the line be drawn.
  const frames = (count = 2) => page.evaluate((n) => new Promise<void>((done) => { const step = (left: number): void => { if (left === 0) done(); else requestAnimationFrame(() => step(left - 1)); }; step(n); }), count);
  const filled = () => page.locator("#menu").getAttribute("data-filled");
  const selected = async () => (await page.locator("#menu .ui-grouped-row[data-selected=true] .ui-grouped-title").allTextContents()).join("|");
  const open = async (state: string, theme = "ink") => { await page.goto(`http://127.0.0.1:${server.port}/?state=${state}&theme=${theme}`); await page.waitForSelector("html[data-ready=true]"); await frames(); };
  /** A real click on row `index`: the pointer moves, goes down, is held for `hold` ms (the browser draws frames meanwhile), and comes up. */
  const clickRow = async (index: number, hold = 100): Promise<void> => {
    const rect = (await page.locator("#menu .ui-grouped-leaf").nth(index).boundingBox())!;
    await page.mouse.move(rect.x + rect.width / 2, rect.y + rect.height / 2);
    await page.mouse.down();
    // sleep: the hold is the gesture under test, a real press held as long as a person holds one, so the browser draws frames between down and up.
    await page.waitForTimeout(hold);
    await page.mouse.up();
  };
  const ONE = "Fills username and password on login.example.com";
  await open("choose");
  await clickRow(1);
  check("gesture: a click on an unselected login whose kinds differ from the line selects it and fills nothing", (await filled()) === null && (await selected()) === "Example (work)", `filled ${await filled()}, selected ${await selected()}`);
  check("gesture: that click updated the line to the login it reached", JSON.stringify(await line()) === JSON.stringify([ONE]), JSON.stringify(await line()));
  await frames();
  await clickRow(1);
  check("gesture: a second click, once the line has been drawn, fills", (await filled()) === "filled", String(await filled()));
  await open("choose");
  await page.keyboard.press("ArrowDown");
  await frames();
  await clickRow(2);
  check("gesture: one click fills when the line already names the same kinds", (await filled()) === "filled" && (await selected()) === "Example forum", `filled ${await filled()}, selected ${await selected()}`);
  await open("choose");
  await page.evaluate(() => { const leaf = document.querySelectorAll<HTMLElement>("#menu .ui-grouped-leaf")[1]!; leaf.focus(); leaf.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })); });
  check("gesture: Return on a row that was only just focused, with different kinds, selects it and fills nothing", (await filled()) === null && (await selected()) === "Example (work)", `filled ${await filled()}, selected ${await selected()}`);
  check("gesture: focusing a row updates the line", JSON.stringify(await line()) === JSON.stringify([ONE]), JSON.stringify(await line()));
  await frames();
  await page.keyboard.press("Enter");
  check("gesture: Return once the line has been drawn fills", (await filled()) === "filled", String(await filled()));
  await open("choose");
  await clickRow(1);
  check("gesture: a real press on a login whose kinds differ, held 100 ms and released, only selects it", (await filled()) === null && (await selected()) === "Example (work)", `filled ${await filled()}, selected ${await selected()}`);
  await clickRow(1);
  check("gesture: a second real press, now that the line was on screen before it began, fills", (await filled()) === "filled", String(await filled()));
  await open("choose");
  await clickRow(0);
  check("gesture: one real press on the first login, whose line is already on screen, fills", (await filled()) === "filled", String(await filled()));
  // The line is drawn only after two real frames, and only while the page is visible (#830, D491, Neon r5 P1-2).
  await open("choose");
  await page.evaluate(() => { const leaf = document.querySelectorAll<HTMLElement>("#menu .ui-grouped-leaf")[0]!; leaf.focus(); for (let i = 0; i < 6; i++) (document.activeElement as HTMLElement).dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true, repeat: i > 0 })); (document.activeElement as HTMLElement).dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })); });
  check("gesture: key-repeat ArrowDown and Return inside one frame fill nothing", (await filled()) === null, String(await filled()));
  await frames(3);
  await page.keyboard.press("Enter");
  check("gesture: Return after the frames fills the login the repeat arrived at", (await filled()) === "filled", String(await filled()));
  await open("choose");
  await page.evaluate(() => { Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" }); document.dispatchEvent(new Event("visibilitychange")); });
  await page.keyboard.press("ArrowDown");
  await frames(3);
  await page.keyboard.press("Enter");
  check("gesture: a pop-up that is hidden never counts its line as shown, so Return fills nothing", (await filled()) === null, String(await filled()));
  await page.evaluate(() => { Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" }); document.dispatchEvent(new Event("visibilitychange")); });
  await frames(3);
  await page.keyboard.press("Enter");
  check("gesture: once visible again and painted, Return fills", (await filled()) === "filled", String(await filled()));
  // The rows above run in one task, so they hold even when a line counts as shown after one frame. These pace real frames (Neon r6 P2-5).
  // Each row drives its keys and counts its frames inside one `page.evaluate`, so a vsync cannot land between a key and the wait that
  // follows it (Neon r7 P3-3): a number is that many animation frames, a string is a key sent to the focused row. The fill answers a
  // task later than the key, so the answer is which Return (1 for the first) the fill followed, or null when none did.
  const drive = (steps: (string | number)[]): Promise<number | null> => page.evaluate(async (list) => {
    const menu = document.querySelector("#menu")!;
    let returns = 0, at: number | null = null;
    const watch = new MutationObserver(() => { if (at === null && menu.getAttribute("data-filled") !== null) at = returns; });
    watch.observe(menu, { attributes: true, attributeFilter: ["data-filled"] });
    for (const step of list) {
      if (typeof step === "number") { for (let i = 0; i < step; i++) await new Promise<void>((done) => requestAnimationFrame(() => done())); continue; }
      if (step === "Enter") returns++;
      (document.activeElement as HTMLElement).dispatchEvent(new KeyboardEvent("keydown", { key: step, bubbles: true }));
    }
    // sleep: the fill answers through a promise, a task or two after the last key; the keys and frames above are already counted.
    await new Promise<void>((done) => setTimeout(done, 100));
    watch.disconnect();
    return at;
  }, steps);
  await open("choose");
  const paced = await drive(["ArrowDown", 1, "Enter", 1, "Enter"]);
  check("frames: Return one frame after ArrowDown fills nothing, and the Return one frame later (two after it) fills the login it reached", paced === 2 && (await selected()) === "Example (work)", `fill followed Return ${paced}, selected ${await selected()}`);
  await open("choose");
  const restarted = await drive(["ArrowDown", 1, "ArrowUp", 1, "Enter", 1, "Enter"]);
  check("frames: changing the login after one frame restarts the wait: Return one frame after the change fills nothing, two frames after fills", restarted === 2, `fill followed Return ${restarted}`);
  // A press that never ends in a click on a row must not leave its snapshot behind to block the next key (Neon r6 P2-3).
  const centre = async (index: number) => { const rect = (await page.locator("#menu .ui-grouped-leaf").nth(index).boundingBox())!; return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 }; };
  await open("choose");
  const second = await centre(1);
  await page.mouse.click(second.x, second.y, { button: "right" });
  await frames(3);
  check("gesture: a right click on a login moves the line to it and fills nothing", (await filled()) === null && JSON.stringify(await line()) === JSON.stringify([ONE]), `filled ${await filled()}, line ${JSON.stringify(await line())}`);
  await page.keyboard.press("Enter");
  check("gesture: Return after a right click, once the line has been drawn, fills", (await filled()) === "filled", String(await filled()));
  await open("choose");
  await page.mouse.move(second.x, second.y);
  await page.mouse.down();
  // sleep: the hold is the gesture under test, a real press held as long as a person holds one, so the browser draws frames between down and up.
  await page.waitForTimeout(100);
  await page.mouse.move(8, 8);
  await page.mouse.up();
  await frames(3);
  check("gesture: a press on a login released outside the list fills nothing", (await filled()) === null, String(await filled()));
  await page.keyboard.press("Enter");
  check("gesture: Return after a press released outside the list, once the line has been drawn, fills", (await filled()) === "filled", String(await filled()));
  // A press is judged by the line on screen when it began, and a press that cannot say so fills nothing (Neon r7 P1-1). `send` dispatches a
  // pointer event to a login's row at once, inside one task, so each row decides exactly which pointers and timers overlap; the
  // real mouse rows above cover the ordinary gestures.
  const send = (index: number, type: string, extra: Record<string, unknown> = {}, onWindow = false): Promise<void> => page.evaluate(({ index, type, extra, onWindow }) => {
    const target: EventTarget = onWindow ? window : document.querySelectorAll<HTMLElement>("#menu .ui-grouped-leaf")[index]!;
    const rect = document.querySelectorAll<HTMLElement>("#menu .ui-grouped-leaf")[index]!.getBoundingClientRect();
    target.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, pointerId: 1, isPrimary: true, button: 0, pointerType: "mouse", clientX: rect.x + rect.width / 2, clientY: rect.y + rect.height / 2, ...extra }));
  }, { index, type, extra, onWindow });
  const clickOn = (index: number): Promise<void> => page.evaluate((i) => {
    document.querySelectorAll<HTMLElement>("#menu .ui-grouped-leaf")[i]!.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 1 }));
  }, index);
  const focusRow = (index: number): Promise<void> => page.evaluate((i) => document.querySelectorAll<HTMLElement>("#menu .ui-grouped-leaf")[i]!.focus(), index);
  // A second pointer (another finger) goes down during the hold: it is not the press, and must not wipe what the press recorded.
  await open("choose");
  await send(1, "pointerdown");
  await focusRow(1);
  await frames(3);
  await send(2, "pointerdown", { pointerId: 2, isPrimary: false, pointerType: "touch" });
  await send(0, "pointerup", { pointerId: 2, isPrimary: false, pointerType: "touch" }, true);
  await send(1, "pointerup", {}, true);
  await clickOn(1);
  check("press: a second pointer going down during the hold does not let the click fill", (await filled()) === null && (await selected()) === "Example (work)", `filled ${await filled()}, selected ${await selected()}`);
  // A real mouse: the right button pressed and released while the left is held.
  await open("choose");
  {
    const at = await centre(1);
    await page.mouse.move(at.x, at.y);
    await page.mouse.down();
    // sleep: the hold is the gesture under test, so the browser draws the frames the line needs before the second button goes down.
    await page.waitForTimeout(100);
    await page.mouse.down({ button: "right" });
    await page.mouse.up({ button: "right" });
    await page.mouse.up();
  }
  check("press: the right button pressed during a primary hold does not let the release fill", (await filled()) === null, String(await filled()));
  // Two presses in quick succession: the first one's cleanup must not wipe the second's snapshot.
  await open("choose");
  // One task: the first press ends (its cleanup timer is queued) and the second begins before that timer can run, as a quick double tap does.
  await page.evaluate(() => {
    const leaf = document.querySelectorAll<HTMLElement>("#menu .ui-grouped-leaf")[1]!;
    const rect = leaf.getBoundingClientRect();
    const pointer = (type: string, target: EventTarget) => target.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, pointerId: 1, isPrimary: true, button: 0, pointerType: "touch", clientX: rect.x + rect.width / 2, clientY: rect.y + rect.height / 2 }));
    pointer("pointerdown", leaf);
    leaf.focus();
    pointer("pointerup", window);
    pointer("pointerdown", leaf);
  });
  await frames(3);
  await clickOn(1);
  check("press: the cleanup of a press that ended does not wipe the snapshot of the next one", (await filled()) === null && (await selected()) === "Example (work)", `filled ${await filled()}, selected ${await selected()}`);
  // The window loses focus during a hold: the press is no longer known, so its release fills nothing.
  await open("choose");
  {
    const at = await centre(1);
    await page.mouse.move(at.x, at.y);
    await page.mouse.down();
    // sleep: the hold is the gesture under test, so the line for the pressed login has been drawn before the focus is lost.
    await page.waitForTimeout(100);
    await page.evaluate(() => window.dispatchEvent(new Event("blur")));
    await page.mouse.up();
  }
  check("press: a window blur during the hold, then the release, fills nothing", (await filled()) === null, String(await filled()));
  await page.keyboard.press("Enter");
  check("press: Return after that blur, once the line has been drawn, fills", (await filled()) === "filled", String(await filled()));
  // A touch tap: the click can arrive in a task after the finger lifts.
  {
    const touchContext = await browser.newContext({ viewport: { width: 360, height: 420 }, hasTouch: true });
    const touch = await touchContext.newPage();
    const tFilled = () => touch.locator("#menu").getAttribute("data-filled");
    const tSelected = async () => (await touch.locator("#menu .ui-grouped-row[data-selected=true] .ui-grouped-title").allTextContents()).join("|");
    const tOpen = async () => { await touch.goto(`http://127.0.0.1:${server.port}/?state=choose&theme=ink`); await touch.waitForSelector("html[data-ready=true]"); await touch.evaluate(() => new Promise<void>((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())))); };
    const tCentre = async (index: number) => { const rect = (await touch.locator("#menu .ui-grouped-leaf").nth(index).boundingBox())!; return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 }; };
    await tOpen();
    const first = await tCentre(0);
    await touch.touchscreen.tap(first.x, first.y);
    check("touch: one tap on the already-painted first login fills", (await tFilled()) === "filled", String(await tFilled()));
    await tOpen();
    const next = await tCentre(1);
    await touch.touchscreen.tap(next.x, next.y);
    check("touch: one tap on a login whose line changed only selects it", (await tFilled()) === null && (await tSelected()) === "Example (work)", `filled ${await tFilled()}, selected ${await tSelected()}`);
    await touchContext.close();
  }
  // A login with nothing to write on this form is never pressed.
  await open("user-only");
  check("gesture: the first login has nothing to write and its line says so", JSON.stringify(await line()) === '["Nothing to fill on forms.shop.co.uk"]', JSON.stringify(await line()));
  await page.keyboard.press("Enter");
  await clickRow(0);
  check("gesture: a login with nothing to write is filled by neither Return nor a click", (await filled()) === null, String(await filled()));
  await page.keyboard.press("ArrowDown");
  await frames();
  await page.keyboard.press("Enter");
  check("gesture: the next login, which has a user name, is filled", (await filled()) === "filled" && JSON.stringify(await line()) === '["Fills username on forms.shop.co.uk"]', `filled ${await filled()}, line ${JSON.stringify(await line())}`);
  // 50 logins and a long punycode host: the line stays in the pop-up (at most 600 px tall), before and after the list is moved.
  await page.setViewportSize({ width: 360, height: 600 });
  for (const theme of ["ink", "paper"]) {
    await open("many", theme);
    const inside = async (when: string): Promise<void> => {
      const view = await page.evaluate(() => ({ w: innerWidth, h: innerHeight, scroll: document.documentElement.scrollHeight }));
      const lineBox = (await page.locator("#menu .fill-line").boundingBox())!;
      const fits = lineBox.x >= 0 && lineBox.y >= 0 && lineBox.x + lineBox.width <= view.w && lineBox.y + lineBox.height <= view.h;
      check(`many (${theme}): the line is inside the pop-up ${when}, and the page does not scroll`, fits && view.scroll <= view.h, `line ${JSON.stringify(lineBox)}, view ${JSON.stringify(view)}`);
      const wrapped = await page.evaluate(() => [".fill-host", ".fill-line"].map((selector) => { const node = document.querySelector<HTMLElement>(`#menu ${selector}`)!; return node.scrollWidth <= node.clientWidth; }));
      check(`many (${theme}): a long host wraps in the title and in the line ${when}`, wrapped.every(Boolean), JSON.stringify(wrapped));
    };
    check(`many (${theme}): 50 logins are listed`, (await page.locator("#menu .ui-grouped-row").count()) === 50);
    await inside("before a login is selected");
    if (evidence) { mkdirSync(evidence, { recursive: true }); await page.screenshot({ path: join(evidence, `fill-menu-many-${theme}-before.png`) }); }
    await page.keyboard.press("End");
    await frames();
    check(`many (${theme}): the line follows to the last login`, (await selected()).startsWith("Account 50"), await selected());
    await inside("after the last login is selected");
    if (evidence) await page.screenshot({ path: join(evidence, `fill-menu-many-${theme}-after.png`) });
  }
  await page.setViewportSize({ width: 360, height: 420 });
  await page.goto(`http://127.0.0.1:${server.port}/?state=locked&theme=ink`);
  await page.waitForSelector("html[data-ready=true]");
  check("menu: a locked state shows its own sentence and no fill line about kinds", !(await line()).some((text) => text.startsWith("Fills ")), JSON.stringify(await line()));
} finally {
  await browser.close();
  server.stop();
}
if (evidence) { mkdirSync(evidence, { recursive: true }); writeFileSync(join(evidence, "fill-menu-check.txt"), `${lines.join("\n")}\n`); }
process.exit(failed ? 1 : 0);
