// SPDX-License-Identifier: AGPL-3.0-only
/** Shared browser checks for grouped Settings rows: inline fit, card insets, and help below each card. */
import { expect, type Locator } from "playwright/test";

/** Checks that grouped setting rows keep their label and control inset, share one line, and leave help below the card. */
export async function expectInlineSettingCard(card: Locator, options: { note?: boolean } = {}): Promise<void> {
  const metrics = await card.evaluate((element) => {
    const cardBounds = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    const borderLeft = Number.parseFloat(style.borderLeftWidth);
    const borderRight = Number.parseFloat(style.borderRightWidth);
    const lineCount = (node: HTMLElement): number => {
      const range = document.createRange();
      range.selectNodeContents(node);
      return new Set([...range.getClientRects()].filter((rect) => rect.width > 0).map((rect) => Math.round(rect.top * 10) / 10)).size;
    };
    const rows = [...element.querySelectorAll<HTMLElement>(":scope > .ui-setting")].map((row) => {
      const title = row.querySelector<HTMLElement>(".ui-setting-title")!;
      const control = row.querySelector<HTMLElement>(".ui-setting-control")!;
      const titleBounds = title.getBoundingClientRect();
      const controlBounds = control.getBoundingClientRect();
      return {
        titleText: title.textContent?.trim() ?? "",
        layout: row.dataset.layout,
        stacked: row.hasAttribute("data-stacked"),
        titleLines: lineCount(title),
        titleOverflow: title.scrollWidth - title.clientWidth,
        titleWidth: titleBounds.width,
        titleScrollWidth: title.scrollWidth,
        controlWidth: controlBounds.width,
        controlText: control.textContent?.trim() ?? "",
        titleLeft: titleBounds.left,
        controlLeft: controlBounds.left,
        titleRight: titleBounds.right,
        availableWidth: row.clientWidth - (Number.parseFloat(getComputedStyle(row).paddingInlineStart) || 0) - (Number.parseFloat(getComputedStyle(row).paddingInlineEnd) || 0),
        requiredWidth: title.scrollWidth + (Number.parseFloat(getComputedStyle(row).columnGap) || 0) + control.scrollWidth,
        leftInset: titleBounds.left - cardBounds.left - borderLeft,
        rightInset: cardBounds.right - borderRight - controlBounds.right,
        gap: controlBounds.left - titleBounds.right,
        centerDelta: Math.abs((titleBounds.top + titleBounds.height / 2) - (controlBounds.top + controlBounds.height / 2)),
        explanationInRow: Boolean(row.querySelector(".ui-setting-explain")),
        rangeInRow: Boolean(row.querySelector(".ui-setting-caption")),
      };
    });
    const note = element.nextElementSibling instanceof HTMLElement && element.nextElementSibling.matches(".ui-row-card-note")
      ? element.nextElementSibling
      : undefined;
    return {
      rows,
      noteText: note?.textContent?.trim() ?? "",
      noteAfterCard: Boolean(note && note.getBoundingClientRect().top >= cardBounds.bottom - 1),
    };
  });
  expect(metrics.rows.length, "the card has setting rows").toBeGreaterThan(0);
  expect(metrics.rows.every((row) => row.layout === "inline"), "setting rows use the shared inline layout").toBe(true);
  expect(metrics.rows.every((row) => row.stacked === (row.requiredWidth > row.availableWidth + 1)), "only rows that cannot fit stack their controls").toBe(true);
  expect(metrics.rows.every((row) => row.titleLines === 1), "setting labels stay on one line").toBe(true);
  expect(metrics.rows.every((row) => row.titleOverflow <= 1), `setting labels fit on one line: ${JSON.stringify(metrics.rows)}`).toBe(true);
  expect(metrics.rows.every((row) => row.leftInset >= 11 && row.rightInset >= 11), "labels and controls stay inside the shared card inset").toBe(true);
  expect(metrics.rows.every((row) => row.stacked ? Math.abs(row.controlLeft - row.titleLeft) <= 1 : row.gap >= 0), "controls sit beside labels or below them at the same leading edge").toBe(true);
  expect(metrics.rows.every((row) => row.stacked ? row.centerDelta > 2 : row.centerDelta <= 2), "fitting controls share the label line; other controls use the next line").toBe(true);
  expect(metrics.rows.every((row) => !row.explanationInRow && !row.rangeInRow), "help and range are not extra row lines").toBe(true);
  // A card whose rows have nothing to explain (a plain choice) has no note; when it has one, it sits below the card.
  if (options.note ?? true) expect(metrics.noteText, "the card has a help note below it").not.toBe("");
  if (metrics.noteText) expect(metrics.noteAfterCard, "the help note follows the card").toBe(true);
}
