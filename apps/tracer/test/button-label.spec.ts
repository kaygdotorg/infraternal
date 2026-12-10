// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A button's label sits on the icon's centre line (#580, "fix alignment please", owner 2026-12-09). The shared button
 * kinds (`.ui-button[data-button]`) centre an icon and a `<span>` label; the label's capitals must be centred too, not
 * its line box. Both kinds are mounted on a real page with the build's own stylesheet, in the body and the label sizes.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { stripTypeScriptTypes } from "node:module";
import { expect, test } from "playwright/test";

test("an icon button's label is centred on its capitals, within half a pixel of the icon", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink");
  await expect(page.locator(".ui-window").first()).toBeVisible({ timeout: 15_000 });
  const rows = await page.evaluate(() => {
    const bench = document.createElement("div");
    bench.style.cssText = "position: fixed; inset: 0; z-index: 99999; display: flex; gap: 8px; align-items: start; padding: 16px; background: var(--bg)";
    for (const [kind, font] of [["primary", "var(--ui-type-body)"], ["secondary", "var(--ui-type-label)"]] as const) {
      const button = document.createElement("button");
      button.className = "ui-button";
      button.dataset.button = kind;
      button.style.font = font;
      button.innerHTML = '<svg class="ui-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="5" width="16" height="14" rx="2"/></svg><span>Terminal</span>';
      bench.append(button);
    }
    document.body.append(bench);
    return [...bench.querySelectorAll("button")].map((button) => {
      const icon = button.querySelector("svg")!.getBoundingClientRect();
      const label = button.querySelector("span")!;
      const text = getComputedStyle(label);
      const canvas = document.createElement("canvas").getContext("2d")!;
      // Measured at 1000 px and scaled: the canvas rounds a glyph's bounds to whole pixels.
      canvas.font = `${text.fontWeight} 1000px ${text.fontFamily}`;
      const cap = canvas.measureText("H").actualBoundingBoxAscent * parseFloat(text.fontSize) / 1000;
      const mark = document.createElement("span");
      mark.style.cssText = "display: inline-block; width: 0; height: 0; vertical-align: baseline";
      label.append(mark);
      const baseline = mark.getBoundingClientRect().top;
      mark.remove();
      return { kind: button.dataset.button, offset: Math.round(((baseline - cap / 2) - (icon.top + icon.height / 2)) * 100) / 100 };
    });
  });
  for (const row of rows) expect(Math.abs(row.offset), JSON.stringify(row)).toBeLessThanOrEqual(0.5);
});

/**
 * A filled and an outlined button side by side are one shape ("alignment, come on!", owner 2026-12-10, #580, on the host
 * page's "+ Add lab-mac to the mesh" beside "Screen"). In a shared pair, both kinds have the same outer height, top and
 * bottom edges, label baseline and capital-letter centre, and their icon and label start the same distance from the
 * outer edge, so the same label makes the same width. Measured with and without an icon, in the body and label sizes.
 */
test("a filled and an outlined button in a pair share one height, one baseline and one inset", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink");
  await expect(page.locator(".ui-window").first()).toBeVisible({ timeout: 15_000 });
  const pairs = await page.evaluate(() => {
    const bench = document.createElement("div");
    bench.style.cssText = "position: fixed; inset: 0; z-index: 99999; display: grid; align-content: start; gap: 12px; padding: 16px; background: var(--bg)";
    const icon = '<svg class="ui-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="5" width="16" height="14" rx="2"/></svg>';
    const shapes = [["icon and label", `${icon}<span>Screen</span>`], ["label only", "<span>Screen</span>"]] as const;
    const result = [];
    for (const [shape, html] of shapes) {
      for (const font of ["var(--ui-type-body)", "var(--ui-type-label)"]) {
        const pair = document.createElement("div");
        pair.className = "ui-button-pair";
        for (const kind of ["primary", "secondary"]) {
          const button = document.createElement("button");
          button.className = "ui-button";
          button.dataset.button = kind;
          button.style.font = font;
          button.innerHTML = html;
          pair.append(button);
        }
        bench.append(pair);
        result.push({ shape, font, pair });
      }
    }
    document.body.append(bench);
    return result.map(({ shape, font, pair }) => ({
      shape, font,
      buttons: [...pair.querySelectorAll<HTMLButtonElement>("button")].map((button) => {
        const box = button.getBoundingClientRect();
        const label = button.querySelector("span")!;
        const first = (button.querySelector("svg") ?? label).getBoundingClientRect();
        const text = getComputedStyle(label);
        const canvas = document.createElement("canvas").getContext("2d")!;
        // Measured at 1000 px and scaled: the canvas rounds a glyph's bounds to whole pixels.
        canvas.font = `${text.fontWeight} 1000px ${text.fontFamily}`;
        const cap = canvas.measureText("H").actualBoundingBoxAscent * parseFloat(text.fontSize) / 1000;
        const mark = document.createElement("span");
        mark.style.cssText = "display: inline-block; width: 0; height: 0; vertical-align: baseline";
        label.append(mark);
        const baseline = mark.getBoundingClientRect().top;
        mark.remove();
        return {
          kind: button.dataset.button, top: box.top, bottom: box.bottom, width: box.width, baseline,
          inset: first.left - box.left, end: box.right - label.getBoundingClientRect().right,
          capOffset: baseline - cap / 2 - (box.top + box.height / 2),
        };
      }),
    }));
  });
  for (const { shape, font, buttons } of pairs) {
    const filled = buttons[0]!, outlined = buttons[1]!;
    const where = `${shape}, ${font}: ${JSON.stringify({ filled, outlined })}`;
    for (const key of ["top", "bottom", "baseline", "inset", "end", "width"] as const) {
      expect(Math.abs(filled[key] - outlined[key]), `${key} differs (${where})`).toBeLessThanOrEqual(0.25);
    }
    for (const button of [filled, outlined]) expect(Math.abs(button.capOffset), `capitals off the centre (${where})`).toBeLessThanOrEqual(0.5);
  }
});

/**
 * The shared label helpers (packages/ui/src/button-label.ts), run in a real browser DOM. The module is compiled from
 * its source here and loaded on its own, so this checks the helpers themselves, not a caller. Relabelling must keep
 * everything else a button carries: its icon, its aria and disabled state and its click listeners. Stray words written
 * straight in are dropped, so the span is the only label, and a label that looks like HTML is taken as text.
 */
test("setButtonLabel and createButton keep a button whole and its words in one span", async ({ page }) => {
  const source = readFileSync(resolve(import.meta.dirname, "../../../packages/ui/src/button-label.ts"), "utf8");
  // Types are stripped (the module has no other syntax to compile), and it runs as a module script that hands its exports over.
  const compiled = stripTypeScriptTypes(source);
  await page.goto("/health");
  await page.addScriptTag({ type: "module", content: `${compiled}\nwindow.buttonLabel = { setButtonLabel, createButton };` });
  await page.waitForFunction(() => "buttonLabel" in window);
  const result = await page.evaluate(() => {
    const { setButtonLabel, createButton } = (window as unknown as { buttonLabel: typeof import("../../../packages/ui/src/button-label") }).buttonLabel;
    // An icon button with words written straight in, a stray text node, state and a listener.
    const button = document.createElement("button");
    button.innerHTML = '<svg class="ui-icon" viewBox="0 0 24 24"><rect x="4" y="5" width="16" height="14"/></svg>Old';
    button.append(document.createTextNode(" words"));
    button.setAttribute("aria-label", "Install as root");
    button.setAttribute("aria-busy", "true");
    button.disabled = true;
    let clicks = 0;
    button.addEventListener("click", () => clicks++);
    document.body.append(button);
    setButtonLabel(button, "First");
    const span = button.querySelector(":scope > span");
    setButtonLabel(button, "<b>Second</b>");
    button.disabled = false;
    button.click();
    const made = createButton("Approve", "primary", "cl-node-button");
    made.disabled = true;
    setButtonLabel(made, "Approving");
    return {
      children: [...button.childNodes].map((node) => node.nodeType === Node.TEXT_NODE ? `#text:${node.textContent}` : (node as Element).tagName.toLowerCase()),
      sameSpan: button.querySelector(":scope > span") === span,
      label: button.querySelector(":scope > span")!.textContent,
      boldInside: button.querySelector("b") !== null,
      aria: [button.getAttribute("aria-label"), button.getAttribute("aria-busy")],
      clicks,
      made: { tag: made.tagName, type: made.type, className: made.className, kind: made.dataset.button, html: made.innerHTML, disabled: made.disabled },
    };
  });
  expect(result.children).toEqual(["svg", "span"]);
  expect(result.sameSpan).toBe(true);
  expect(result.label).toBe("<b>Second</b>");
  expect(result.boldInside).toBe(false);
  expect(result.aria).toEqual(["Install as root", "true"]);
  expect(result.clicks).toBe(1);
  expect(result.made).toEqual({ tag: "BUTTON", type: "button", className: "ui-button cl-node-button", kind: "primary", html: "<span>Approving</span>", disabled: true });
});
