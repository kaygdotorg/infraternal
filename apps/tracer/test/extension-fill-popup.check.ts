// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Pop-up flow check for the extension's fill (#830, D491): the fill gates every write on `document.activeElement`, so it must
 * be proven that `focus()` updates the page's active element when the fill is started from the extension's own pop-up, not
 * only from a test page's script.
 *
 *   DISPLAY=:99 FILL_CHECK_CHROMIUM=<path> bun run test/extension-fill-popup.check.ts [evidence-dir]
 *
 * It needs a display (a real, headed Chromium: extension pop-ups do not exist headless); on a host with none, run it under
 * `Xvfb :99`. It builds a small test extension in a temporary folder: a worker, a pop-up page (`popup.html`) and the real
 * `forms.ts` bundled as a content script. The pop-up injects the script into the tab through `chrome.scripting` the way
 * the product's worker does, and calls `fillPage`. Five flows are driven:
 *
 *   A. the pop-up as a real pop-up window (`chrome.windows.create({ type: "popup" })`);
 *   B. the same, closing at once after it asked for the fill;
 *   C. the tab's document is not focused (no system focus, no focus emulation), so `document.hasFocus()` is false;
 *   D. the toolbar action's own pop-up (`chrome.action.openPopup()`).
 *
 *   E. the tab has no system focus (as in C) and an open modal dialog blocks the login: nothing may be written.
 *
 * A to D require both fields filled and `document.activeElement` in the tab to be the password field afterwards. Every check
 * prints one line, `ok` or `FAIL`, and the script exits non-zero on any FAIL. The test extension takes host permission
 * for the page instead of `activeTab`, because `activeTab` is granted only by a real toolbar click, which a script cannot make.
 */
import { chromium } from "playwright";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

/** The extension API, which exists only inside the browser: the callbacks below run there. */
declare const chrome: any;

/** Where the result lines are written as well as printed; optional. */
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

/** A private folder for the test extension, its browser profile and the throwaway entry file. */
const work = mkdtempSync(join(tmpdir(), "fill-popup-"));
/** The test extension's folder. */
const ext = join(work, "ext");
mkdirSync(ext);
/** The entry that puts the finder on `globalThis.__fill` in the content script. */
const entry = join(work, "entry.ts");
writeFileSync(entry, `import { fillPage, findForms, summarise } from ${JSON.stringify(resolve(import.meta.dir, "../../browser-extension/src/fill/forms.ts"))};
(globalThis as any).__fill = { fillPage, findForms, summarise };\n`);
/** The finder as the extension would ship it: one minified script. */
const bundle = await Bun.build({ entrypoints: [entry], target: "browser", format: "iife", minify: true });
if (!bundle.success) throw new AggregateError(bundle.logs, "could not bundle forms.ts");
writeFileSync(join(ext, "cs.js"), await bundle.outputs[0]!.text());
writeFileSync(join(ext, "manifest.json"), JSON.stringify({
  manifest_version: 3, name: "fill-popup-check", version: "1", permissions: ["scripting", "tabs"], host_permissions: ["http://127.0.0.1/*"],
  background: { service_worker: "bg.js" }, action: { default_title: "fill", default_popup: "popup.html" },
}));
writeFileSync(join(ext, "bg.js"), "// The pop-up flows are started from the check, through the worker's chrome.* API.\n");
writeFileSync(join(ext, "popup.html"), '<!doctype html><meta charset=utf-8><body><script src="popup.js"></script>');
writeFileSync(join(ext, "popup.js"), `(async () => {
  const q = new URLSearchParams(location.search);
  let tabId = Number(q.get("tab"));
  if (!tabId) { const [t] = await chrome.tabs.query({ active: true, windowType: "normal" }); tabId = t.id; }
  // Let the pop-up take focus first, as a person's click would.
  await new Promise((r) => setTimeout(r, 400));
  const run = (async () => {
    await chrome.scripting.executeScript({ target: { tabId }, files: ["cs.js"] });
    const started = chrome.scripting.executeScript({ target: { tabId }, func: () => {
      const before = document.activeElement && document.activeElement.id;
      const out = globalThis.__fill.fillPage(document, { username: "alex", password: "pw" }, location.origin);
      return { before, hasFocus: document.hasFocus(), out, after: document.activeElement && document.activeElement.id };
    } });
    // Flow B closes the pop-up as soon as the fill is asked for.
    if (q.get("close") === "1") window.close();
    return started;
  })();
  document.title = JSON.stringify(await run.catch((e) => ({ error: String(e) })));
})();`);

/** A page with a login that logs the focus events the page itself sees. */
const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (request) => new Response(
  `<!doctype html><body><form><input id=u autocomplete=username><input id=pw type=password></form>${new URL(request.url).pathname === "/modal" ? "<dialog id=m><button>ok</button></dialog><script>document.getElementById('m').showModal()</script>" : ""}<script>window.__log=[];for(const t of ["focus","focusin","blur","focusout"])addEventListener(t,e=>__log.push(t+":"+(e.target.id||e.target.nodeName)),true)</script>`,
  { headers: { "content-type": "text/html" } }) });
/** The page's address. */
const url = `http://127.0.0.1:${server.port}/`;
/** A Chromium to run instead of the bundled one, for hosts where the bundled one lacks libraries. */
const executablePath = process.env.FILL_CHECK_CHROMIUM;
/** The headed browser with the test extension loaded. */
const ctx = await chromium.launchPersistentContext(join(work, "profile"), {
  ...(executablePath ? { executablePath } : {}), headless: false, args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, "--no-first-run"],
});
try {
  const worker = ctx.serviceWorkers()[0] ?? await ctx.waitForEvent("serviceworker");
  const tab = await ctx.newPage();
  await tab.goto(url);
  const tabId = await worker.evaluate(async (u) => (await chrome.tabs.query({ url: u + "*" }))[0]!.id!, url);
  const state = () => tab.evaluate(() => ({ active: document.activeElement?.id ?? "", hasFocus: document.hasFocus(), u: (document.getElementById("u") as HTMLInputElement).value, pw: (document.getElementById("pw") as HTMLInputElement).value, log: (window as any).__log as string[] }));
  const reset = () => tab.evaluate(() => { for (const id of ["u", "pw"]) (document.getElementById(id) as HTMLInputElement).value = ""; (document.activeElement as HTMLElement)?.blur(); (window as any).__log.length = 0; });
  const openWindow = (close: boolean) => worker.evaluate(async ([id, close]) => {
    const w = await chrome.windows.create({ url: chrome.runtime.getURL("popup.html") + `?tab=${id}&close=${close ? 1 : 0}`, type: "popup", width: 360, height: 300, focused: true });
    return w.id!;
  }, [tabId, close] as const);
  const settle = () => new Promise((r) => setTimeout(r, 2500));

  await reset(); await tab.bringToFront();
  const popA = ctx.waitForEvent("page");
  await openWindow(false);
  const pageA = await popA; await settle();
  const resultA = await pageA.title(); const a = await state();
  check("A pop-up window: both fields filled and the password is the tab's active element", a.u === "alex" && a.pw === "pw" && a.active === "pw" && resultA.includes('"filled":["username","password"]'), `result ${resultA}, tab ${JSON.stringify(a)}`);
  await pageA.close();

  await reset(); await tab.bringToFront();
  await openWindow(true); await settle();
  const b = await state();
  check("B pop-up window closing at once: both fields filled and the password is the tab's active element", b.u === "alex" && b.pw === "pw" && b.active === "pw", JSON.stringify(b));

  // C: turn off the focus emulation Playwright adds, put another tab in front, and fill the tab by id: no system focus.
  const other = await ctx.newPage(); await other.goto("about:blank");
  await reset();
  await (await ctx.newCDPSession(tab)).send("Emulation.setFocusEmulationEnabled", { enabled: false });
  await other.bringToFront();
  const before = await tab.evaluate(() => document.hasFocus());
  const popC = ctx.waitForEvent("page");
  await openWindow(false);
  const pageC = await popC; await settle();
  const c = await state();
  check("C the tab's document is not focused: both fields filled and the password is still the active element", before === false && c.hasFocus === false && c.u === "alex" && c.pw === "pw" && c.active === "pw", `document.hasFocus() before ${before}, after ${c.hasFocus}; the page saw focus events: ${JSON.stringify(c.log)}`);
  await pageC.close();

  await tab.bringToFront(); await reset();
  const windowId = await worker.evaluate(async () => (await chrome.windows.getLastFocused()).id!);
  const opened = await worker.evaluate(async (id) => { try { await (chrome.action as any).openPopup({ windowId: id }); return true; } catch { return false; } }, windowId);
  await settle();
  const d = await state();
  check("D the toolbar action's pop-up (action.openPopup): both fields filled and the password is the tab's active element", opened && d.u === "alex" && d.pw === "pw" && d.active === "pw", `opened ${opened}, tab ${JSON.stringify(d)}`);

  // E: a modal dialog is open on the page, and the tab has no system focus as in C. The login behind the modal cannot take focus,
  // so the fill must write nothing. Without focus the page cannot tell it apart by `document.hasFocus()`, so this is the row
  // that proves the focus gate and the hit test hold in that state too.
  await tab.goto(url + "modal"); await reset();
  await (await ctx.newCDPSession(tab)).send("Emulation.setFocusEmulationEnabled", { enabled: false });
  await other.bringToFront();
  const beforeE = await tab.evaluate(() => document.hasFocus());
  const popE = ctx.waitForEvent("page");
  await openWindow(false);
  const pageE = await popE; await settle();
  const e = await state(); const resultE = await pageE.title();
  check("E a modal dialog blocks the login while the tab is unfocused: nothing is written", beforeE === false && e.u === "" && e.pw === "" && resultE.includes('"filled":[]'), `document.hasFocus() before ${beforeE}, result ${resultE}, tab ${JSON.stringify(e)}`);
  await pageE.close();
} finally {
  await ctx.close(); server.stop(); rmSync(work, { recursive: true, force: true });
}
if (evidence) { mkdirSync(evidence, { recursive: true }); writeFileSync(join(evidence, "extension-fill-popup.txt"), `${lines.join("\n")}\n`); }
process.exit(failed ? 1 : 0);
