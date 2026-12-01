/**
 * Settings → Terminal → Hosts puts each setting under its heading in the shared inset card. This checks the full-width
 * card, row tint bounds, and touch target at desktop and phone sizes in Ink and Paper, then saves review screenshots.
 */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("hosts");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** Selector for the Terminal → Hosts Settings window. */
const windowSelector = '.ui-window[data-window-id="s-terminal-hosts"]';

/** Opens the supported Terminal → Hosts window and waits for the grouped rows to render. */
async function openHosts(page: Page, theme: string): Promise<void> {
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0&at=terminal.hosts`);
  const settings = page.locator(windowSelector);
  await expect(settings).toBeVisible({ timeout: 20_000 });
  await expect.poll(() => page.evaluate(() => (window as unknown as { __tracerClusters: { activeWindow(): string | undefined } }).__tracerClusters.activeWindow())).toBe("s-terminal-hosts");
  await page.evaluate(async () => {
    const probe = (window as unknown as { __tracerClusters: { camera(): { cx: number; cy: number; z: number; tx: number; ty: number }; setCamera(cx: number, cy: number, z: number): void } }).__tracerClusters;
    const read = (): number[] => { const camera = probe.camera(); return [camera.cx, camera.cy, camera.z, camera.tx, camera.ty]; };
    const frame = (): Promise<void> => new Promise((resolve) => requestAnimationFrame(() => resolve()));
    const settle = async (): Promise<void> => {
      let previous = read(), still = 0;
      for (let count = 0; count < 120; count++) {
        await frame();
        const next = read();
        still = next.every((value, index) => Math.abs(value - previous[index]!) < 0.01) ? still + 1 : 0;
        if (still >= 8) return;
        previous = next;
      }
      throw new Error("Camera did not settle on the Hosts window");
    };
    await settle();
    const settings = document.querySelector<HTMLElement>('.ui-window[data-window-id="s-terminal-hosts"]')!;
    const viewport = document.querySelector<HTMLElement>(".cl-viewport")!;
    const target = settings.getBoundingClientRect(), bounds = viewport.getBoundingClientRect(), camera = probe.camera();
    const offsetX = (target.left + target.width / 2 - (bounds.left + bounds.width / 2)) / camera.z;
    const offsetY = (target.top + target.height / 2 - (bounds.top + bounds.height / 2)) / camera.z;
    probe.setCamera(camera.cx + offsetX, camera.cy + offsetY, camera.z);
    await settle();
  });
  await expect(settings).toBeInViewport({ ratio: 0.5 });
  await expect(settings.locator(".ui-sp-row.ui-list-tint").first()).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
}

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`Terminal Hosts grouped cards fill the window in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
    test.setTimeout(120_000);
    await mkdir(captures, { recursive: true });
    const context = await browser.newContext({
      viewport: { width: size.width, height: size.height },
      hasTouch: size.touch,
      isMobile: size.touch,
      deviceScaleFactor: size.dpr,
    });
    const page = await context.newPage();
    try {
      await openHosts(page, theme);
      const measurements = await page.locator(windowSelector).evaluate((root) => {
        const textLineCount = (node: HTMLElement): number => {
          const range = document.createRange();
          range.selectNodeContents(node);
          return new Set([...range.getClientRects()].filter((rect) => rect.width > 0).map((rect) => Math.round(rect.top * 10) / 10)).size;
        };
        const result: Array<{
          kind: string; cardLeft: number; cardRight: number; sectionLeft: number; sectionRight: number;
          headingBottom: number; cardTop: number; rowLeft: number; rowRight: number; cardBorderLeft: number;
          cardBorderRight: number; rowHeight: number; rowTintLeft: string; rowTintRight: string; background: string;
          contentInsetLeft: number; contentInsetRight: number; labelControlCenterDelta: number; labelLines: number; labelOverflow: number;
          hintInRow: string; noteText: string; noteTop: number; rowBottom: number;
        }> = [];
        for (const row of root.querySelectorAll<HTMLElement>(".ui-sp-row.ui-list-tint")) {
          if (row.closest<HTMLElement>("section")?.hidden) continue;
          const card = row.closest<HTMLElement>(".ui-row-card")!;
          const section = row.closest<HTMLElement>("section")!;
          const heading = section.querySelector<HTMLElement>(".ui-ts-title")!;
          const cardStyle = getComputedStyle(card), tint = getComputedStyle(row, "::before");
          const rect = (node: Element) => node.getBoundingClientRect();
          const label = row.querySelector<HTMLElement>(".ui-sp-label")!;
          const control = row.querySelector<HTMLElement>(".ui-switch, .ui-sp-status-action")!;
          const note = section.querySelector<HTMLElement>(":scope > .ui-row-card-note");
          const labelRect = rect(label), controlRect = rect(control);
          result.push({
            kind: section.dataset.kind ?? "",
            cardLeft: rect(card).left, cardRight: rect(card).right,
            sectionLeft: rect(section).left, sectionRight: rect(section).right,
            headingBottom: rect(heading).bottom, cardTop: rect(card).top,
            rowLeft: rect(row).left, rowRight: rect(row).right,
            cardBorderLeft: Number.parseFloat(cardStyle.borderLeftWidth),
            cardBorderRight: Number.parseFloat(cardStyle.borderRightWidth),
            rowHeight: rect(row).height, rowTintLeft: tint.left, rowTintRight: tint.right,
            background: cardStyle.backgroundColor,
            contentInsetLeft: labelRect.left - rect(card).left - Number.parseFloat(cardStyle.borderLeftWidth),
            contentInsetRight: rect(card).right - Number.parseFloat(cardStyle.borderRightWidth) - controlRect.right,
            labelControlCenterDelta: Math.abs((labelRect.top + labelRect.height / 2) - (controlRect.top + controlRect.height / 2)),
            labelLines: textLineCount(label),
            labelOverflow: label.scrollWidth - label.clientWidth,
            hintInRow: row.querySelector<HTMLElement>(".ui-sp-hint")?.textContent?.trim() ?? "",
            noteText: note?.textContent?.trim() ?? "",
            noteTop: note ? rect(note).top : 0,
            rowBottom: rect(row).bottom,
          });
        }
        return result;
      });

      expect(measurements.filter((group) => group.kind === "extended-info"), "Details is a grouped row").toHaveLength(1);
      expect(measurements.filter((group) => group.kind === "program-copy"), "Clipboard is a grouped row").toHaveLength(1);
      expect(measurements.length, "visible Settings rows use grouped cards").toBeGreaterThanOrEqual(2);
      for (const group of measurements) {
        expect(Math.abs(group.cardLeft - group.sectionLeft), `${group.kind}: card starts at the section edge`).toBeLessThanOrEqual(1);
        expect(Math.abs(group.cardRight - group.sectionRight), `${group.kind}: card reaches the section edge`).toBeLessThanOrEqual(1);
        expect(group.cardTop, `${group.kind}: heading comes before its card`).toBeGreaterThan(group.headingBottom - 1);
        expect(group.rowLeft, `${group.kind}: row fills the card's inside edge`).toBeCloseTo(group.cardLeft + group.cardBorderLeft, 1);
        expect(group.rowRight, `${group.kind}: row fills the card's inside edge`).toBeCloseTo(group.cardRight - group.cardBorderRight, 1);
        expect(group.rowTintLeft, `${group.kind}: hover tint reaches the leading card edge`).toBe("0px");
        expect(group.rowTintRight, `${group.kind}: hover tint reaches the trailing card edge`).toBe("0px");
        expect(group.background, `${group.kind}: card has a visible translucent fill`).not.toBe("rgba(0, 0, 0, 0)");
        expect(group.contentInsetLeft, `${group.kind}: label stays inside the shared card inset`).toBeGreaterThanOrEqual(11);
        expect(group.contentInsetRight, `${group.kind}: control stays inside the shared card inset`).toBeGreaterThanOrEqual(11);
        expect(group.labelControlCenterDelta, `${group.kind}: label and control share one line`).toBeLessThanOrEqual(2);
        expect(group.labelLines, `${group.kind}: label stays on one line`).toBe(1);
        expect(group.labelOverflow, `${group.kind}: label is not clipped`).toBeLessThanOrEqual(1);
        expect(group.hintInRow, `${group.kind}: explanatory text is not a second row line`).toBe("");
        if (group.kind === "extended-info") expect(group.noteText).toContain("Init, virtualization, shell and locale");
        if (group.kind === "program-copy") expect(group.noteText).toContain("Off: a Copy button appears instead");
        if (group.noteText) expect(group.noteTop, `${group.kind}: its note follows the card`).toBeGreaterThanOrEqual(group.rowBottom - 1);
        if (size.touch) expect(group.rowHeight, `${group.kind}: touch target is at least 44 px`).toBeGreaterThanOrEqual(44);
      }

      const paneOverflow = await page.locator(windowSelector).evaluate((root) => {
        const pane = root.querySelector<HTMLElement>(".ui-settings-pane")!;
        return pane.scrollWidth - pane.clientWidth;
      });
      expect(paneOverflow, "Terminal Hosts rows stay within the window width").toBeLessThanOrEqual(1);
      await page.screenshot({ path: resolve(captures, `hosts-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
