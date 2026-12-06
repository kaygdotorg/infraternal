// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The terminal host never keeps a caret range while its input has focus (#727, J1730): WebKit animates such a range natively and a focused Safari
 * then spends 6.5% of a core, against 0.1% without it. The fix must leave the clipboard selection, accessibility and input composition alone, so
 * each of those has its own test here. A range is made by hand where WebKit would make one, so the checks run in any engine; the numbers come
 * from the Safari measurement on #727, not from here.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the plain test terminal and waits until its input has focus. */
async function open(page: Page): Promise<void> {
  await page.setViewportSize({ width: 900, height: 600 });
  await page.context().request.post("/__mock/reset");
  // The test double accepts a non-Secure fixture cookie on plain HTTP loopback.
  const origin = test.info().project.use.baseURL!;
  const seeded = await page.request.get("/auth/status", { headers: { referer: origin + "/?mock=1&proto=product" } });
  expect(seeded.headers()["set-cookie"]?.startsWith("infraternal-mock-session=")).toBe(true);
  await page.goto("/?mock=1&bg=none");
  await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.isConnected() === true), { timeout: 30_000 }).toBe(true);
  await page.evaluate(() => window.__tracerTestDouble!.seedPrompt());
  await page.locator("#terminal-host textarea").focus();
}

/**
 * Makes a collapsed range in the terminal host, then gives the input focus, in this order: WebKit leaves such a range in place when focus
 * goes to the input, which is the state under test. (Chromium moves focus to the host when a range lands in it while the input has focus, so
 * the range cannot be made after focusing there.) Returns how many ranges the document held before the focus.
 */
const putCaretInHost = (page: Page) => page.evaluate(() => {
  const host = document.querySelector<HTMLElement>("#terminal-host")!;
  document.getSelection()!.collapse(host, 0);
  const held = document.getSelection()!.rangeCount;
  document.querySelector<HTMLTextAreaElement>("#terminal-host textarea")!.focus();
  return held;
});

/** The number of ranges whose anchor is in the host: the thing the fix must keep at zero. */
const hostRanges = (page: Page) => page.evaluate(() => {
  const host = document.querySelector("#terminal-host")!;
  const selection = document.getSelection()!;
  return selection.rangeCount > 0 && selection.anchorNode !== null && host.contains(selection.anchorNode) ? selection.rangeCount : 0;
});

test("a caret range in the host is cleared while the input has focus, and typing still reaches the terminal", async ({ page }) => {
  await open(page);
  expect(await putCaretInHost(page)).toBe(1);
  await expect.poll(() => hostRanges(page)).toBe(0);
  await page.keyboard.type("echo caret");
  await expect.poll(() => hostRanges(page)).toBe(0);
  await expect.poll(() => page.evaluate(() => window.__tracerTestDouble!.screenText())).toContain("echo caret");
});

test("the clipboard selection survives: a dragged selection keeps its text and copies", async ({ page, context, browserName }) => {
  // WebKit refuses the permission and lets a trusted copy and paste through; Chromium needs it.
  if (browserName === "chromium") await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await open(page);
  await page.evaluate(() => window.__tracerTestDouble!.writeText("alpha beta gamma\r\n"));
  const box = (await page.locator("#terminal-host canvas").first().boundingBox())!;
  await page.mouse.move(box.x + 4, box.y + 6);
  await page.mouse.down();
  await page.mouse.move(box.x + 160, box.y + 6, { steps: 6 });
  await page.mouse.up();
  const chosen = await page.evaluate(() => window.__tracerTestDouble!.selectionText());
  expect(chosen.length).toBeGreaterThan(0);
  // A caret appears and is cleared; the chosen text must still be there afterwards and must still copy.
  await putCaretInHost(page);
  await expect.poll(() => hostRanges(page)).toBe(0);
  expect(await page.evaluate(() => window.__tracerTestDouble!.selectionText())).toBe(chosen);
  await page.keyboard.press("ControlOrMeta+c");
  // Chromium lets the page read the clipboard it was granted; WebKit refuses the permission, so a trusted paste carries the text.
  if (browserName === "chromium") {
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(chosen);
    return;
  }
  await page.evaluate(() => {
    document.querySelector("#terminal-host textarea")!.addEventListener("paste", (event: Event) => {
      const paste = event as ClipboardEvent;
      document.body.dataset.clipboard = paste.clipboardData?.getData("text/plain") ?? "";
      document.body.dataset.clipboardTrusted = String(event.isTrusted);
    }, { capture: true, once: true });
  });
  await page.keyboard.press("ControlOrMeta+v");
  await expect.poll(() => page.locator("body").getAttribute("data-clipboard")).toBe(chosen);
  await expect(page.locator("body")).toHaveAttribute("data-clipboard-trusted", "true");
  await expect.poll(() => page.evaluate(() => window.__tracerTestDouble!.screenText())).toContain(chosen);
});

test("a range that has length is a selection and is never cleared", async ({ page }) => {
  await open(page);
  await page.evaluate(() => { document.getSelection()!.selectAllChildren(document.querySelector("#terminal-host")!); });
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  expect(await page.evaluate(() => document.getSelection()!.rangeCount)).toBe(1);
  expect(await page.evaluate(() => document.getSelection()!.isCollapsed)).toBe(false);
});

test("accessibility is untouched: focus stays on the input, which keeps its attributes, and the host stays editable", async ({ page }) => {
  await open(page);
  const read = () => page.evaluate(() => {
    const input = document.querySelector<HTMLTextAreaElement>("#terminal-host textarea")!;
    const host = document.querySelector<HTMLElement>("#terminal-host")!;
    return {
      focused: document.activeElement === input,
      inputAttributes: Object.fromEntries([...input.attributes].filter((a) => a.name !== "style").map((a) => [a.name, a.value])),
      hostEditable: host.getAttribute("contenteditable"), hostHidden: host.closest("[aria-hidden='true']") !== null, inputHidden: input.getAttribute("aria-hidden"),
    };
  });
  const before = await read();
  await putCaretInHost(page);
  await expect.poll(() => hostRanges(page)).toBe(0);
  expect(await read()).toEqual(before);
  expect(before.focused).toBe(true);
});

test("composition keeps its range until it ends: an input method, dead key or dictation is not interrupted", async ({ page }) => {
  await open(page);
  await page.evaluate(() => document.querySelector("#terminal-host textarea")!.dispatchEvent(new CompositionEvent("compositionstart", { bubbles: true, data: "" })));
  expect(await putCaretInHost(page)).toBe(1);
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  expect(await hostRanges(page), "the range stays while composing").toBe(1);
  await page.evaluate(() => document.querySelector("#terminal-host textarea")!.dispatchEvent(new CompositionEvent("compositionend", { bubbles: true, data: "é" })));
  await expect.poll(() => hostRanges(page)).toBe(0);
});
