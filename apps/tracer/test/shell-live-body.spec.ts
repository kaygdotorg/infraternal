// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A window that is worked in (a terminal, a remote screen) is drawn under its header and above the phone's dock (#691, D427).
 * Both fill their box with `position: absolute`, so the room must not be a padding of that box: they would cover it.
 */
import { expect, test } from "playwright/test";

for (const width of [390, 820, 1440]) {
  test(`a terminal and a remote screen keep clear of the header and the dock at ${width}`, async ({ browser }) => {
    const phone = width < 640;
    const context = await browser.newContext({ viewport: { width, height: phone ? 844 : 900 }, hasTouch: phone });
    const page = await context.newPage();
    await page.request.post("/__mock/reset");
    await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
    await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
    await page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first().click();
    const card = page.locator(".ui-window[data-interactive]:visible");
    const text = card.locator(".terminal-host canvas").first();
    await expect(text).toBeVisible();
    /** The box of the terminal's text, and of a remote screen's stage in the same body. */
    const boxes = () => card.evaluate((el) => {
      const body = el.querySelector(".sh-live-body")!;
      const stage = body.appendChild(Object.assign(document.createElement("div"), { className: "aw-stage" }));
      stage.style.cssText = "position: absolute; inset: 0"; // as appwin.css, which loads with a stream, draws it
      const of = (node: Element): { top: number; bottom: number } => { const r = node.getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom) }; };
      const head = el.querySelector(".ui-window-head")!;
      const out = { text: of(body.querySelector("canvas")!), stage: of(stage), head: head.getClientRects().length ? of(head).bottom : 0, end: Math.round(document.querySelector(".sh-root[data-phone] .sh-dock")?.getBoundingClientRect().top ?? el.getBoundingClientRect().bottom) };
      stage.remove();
      return out;
    });
    // The first line is one content gap (12 px) under the header. On a phone it starts the safe area plus 2 rem down (32 px
    // here, where the safe area is 0), below every top fade: the owner's rule of 2026-12-03 in docs/design/taste/phone.md
    // ("A terminal's visible rows never sit under the top fade", ad5b3e24f3), which replaced the 16 px page inset of the
    // mockup this check was first written against (#906).
    await expect.poll(async () => { const at = await boxes(); return at.text.top - (phone ? 0 : at.head); }).toBe(phone ? 32 : 12);
    const at = await boxes();
    expect(at.stage.top).toBe(phone ? 0 : at.head);
    expect(at.text.bottom).toBeLessThanOrEqual(at.end);
    expect(at.stage.bottom).toBe(at.end);
    await context.close();
  });
}
