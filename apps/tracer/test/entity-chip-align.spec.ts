// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Alignment of inline entity chips (`.ui-entity`) inside toasts and confirm tips (#710).
 *
 * Exercises the real Mesh view grant-removal and grant-move flows on the production build at
 * 100 % and 110 % UI scale, desktop (1440x900) and phone (390x844) widths, in Ink and Paper
 * themes. Measures:
 *   - baseline offset between each `.ui-entity-name` text range and adjacent plain text on the
 *     same visual line (`|Δ| <= 1 px`);
 *   - vertical centring of each `.ui-entity` pill box on its line;
 *   - vertical centring of the toast check marker (`.ui-toast-marker`) on the first line;
 *   - clean wrapping inside the card and viewport at 390 px phone width.
 *
 * Set `ENTITY_ALIGN_SHOTS=1` (with `ENTITY_ALIGN_LABEL=before|after`) to save screenshots under
 * `INFRATERNAL_EVIDENCE_DIR`. When `ENTITY_ALIGN_LABEL=before`, measurements are printed without
 * failing so the spec can capture before-fix evidence.
 */
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { expect, test, type Locator, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Whether to save review screenshots during this run. */
const SHOTS = process.env.ENTITY_ALIGN_SHOTS === "1";
/** Folder label for captured screenshots (`before` or `after`). */
const LABEL = process.env.ENTITY_ALIGN_LABEL ?? "after";
/** Measurements assert the fixed layout; a `before` capture only records them. */
const ASSERT_ALIGN = LABEL !== "before";

/** One viewport configuration tested by the alignment matrix. */
interface ViewportCase {
  name: "desktop" | "phone";
  size: { width: number; height: number };
}

/** Desktop and 390 px phone viewports required for the alignment check. */
const VIEWPORTS: readonly ViewportCase[] = [
  { name: "desktop", size: { width: 1440, height: 900 } },
  { name: "phone", size: { width: 393, height: 852 } },
];

/** Narrow phone viewport used for 390 px wrapping evidence. */
const PHONE_390: ViewportCase = { name: "phone", size: { width: 390, height: 844 } };

/** Measured alignment between entity chips and surrounding plain text inside one text block. */
interface BlockMetrics {
  /** Number of entity chips measured in this block. */
  chips: number;
  /** Maximum `|Δ|` in CSS pixels between a chip's label text and plain text on the same line. */
  maxBaselineDelta: number;
  /** Maximum `|Δ|` in CSS pixels between a chip's pill vertical centre and plain text vertical centre. */
  maxPillCenterDelta: number;
  /** Every chip's measured baseline and pill-centre offsets for diagnostics. */
  details: Array<{ name: string; baselineDelta: number; pillCenterDelta: number; chipTop: number; chipBottom: number; textTop: number; textBottom: number }>;
  /** Whether every chip fits horizontally inside the container box. */
  chipsInsideContainer: boolean;
}

/** Measured alignment of a visible toast, including its check marker and viewport bounds. */
interface ToastMetrics extends BlockMetrics {
  /** Vertical offset between the toast check marker centre and the first line centre. */
  markerCenterDelta: number;
  /** Whether the toast card sits inside the viewport horizontally. */
  cardInsideViewport: boolean;
}

/** Calls a probe helper against the clusters preview runtime. */
const probe = <T>(page: Page, fn: (p: { views(): unknown[]; flyView(id: string): void; setCamera(cx: number, cy: number, z: number): void }) => T): Promise<T> =>
  page.evaluate((source) => (new Function("p", `return (${source})(p)`) as (p: unknown) => T)((window as unknown as { __tracerClusters: unknown }).__tracerClusters), fn.toString());

/** Returns the viewport centre of the first element matching `selector`. */
async function centre(page: Page, selector: string): Promise<{ x: number; y: number }> {
  const box = (await page.locator(selector).first().boundingBox())!;
  return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
}

/** Opens the real production Mesh view in `theme`, `viewport`, and UI `scale` percent (100 or 110). */
async function openMesh(page: Page, theme: "ink" | "paper", viewport: ViewportCase, scale: 100 | 110): Promise<void> {
  await page.setViewportSize(viewport.size);
  await page.addInitScript((pct: number) => {
    localStorage.setItem("tracer.ui-size.v3", String(pct));
  }, scale);
  await page.goto(`/?mock=1&proto=clusters&scene=6&theme=${theme}&bg=none`);
  await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
  await expect.poll(() => probe(page, (p) => p.views().length)).toBeGreaterThan(0);
  await page.keyboard.press("Control+Shift+Digit3");
  // sleep: wait for the Mesh view flight and layout pass to settle before dragging an arrow.
  await page.waitForTimeout(900);
  if (viewport.name === "phone") {
    // Frame the mesh view wide enough on 390 px phone so g6 (tag:ops -> nix-cache) and empty drop space below it are in view.
    await probe(page, (p) => p.setCamera(520, 2320, 0.42));
    // sleep: let the camera move settle so arrow handles are stationary before pointer drag.
    await page.waitForTimeout(500);
  }
}

/** Drags a Mesh grant arrow's head off its target node onto empty canvas (or onto `targetNode`) to open the confirm tip. */
async function dragGrantHead(page: Page, grantId: string, targetNode?: string): Promise<void> {
  const mid = await centre(page, `.cl[data-view="mesh"] .cl-arrow[data-grant="${grantId}"] .cl-arrow-hit`);
  await page.mouse.move(mid.x, mid.y);
  const handle = await centre(page, `.cl-arrow[data-grant="${grantId}"] .cl-arrow-handle[data-end="head"]`);
  await page.mouse.move(handle.x, handle.y);
  await page.mouse.down();
  await page.mouse.move(handle.x + 10, handle.y + 80, { steps: 5 });
  if (targetNode) {
    const dest = await centre(page, `.ui-window[data-window-id="n-${targetNode}"]`);
    await page.mouse.move(dest.x, dest.y, { steps: 14 });
  } else {
    // Pick an empty point below every mesh node card so the drop always triggers removal, even on 390 px viewports.
    const drop = await page.evaluate(() => {
      const cards = [...document.querySelectorAll<HTMLElement>('.ui-window[data-kind="node"]')].map((n) => n.getBoundingClientRect());
      const maxBottom = cards.reduce((m, r) => Math.max(m, r.bottom), 0);
      return { x: Math.round(window.innerWidth / 2), y: Math.min(window.innerHeight - 80, Math.round(maxBottom + 60)) };
    });
    await page.mouse.move(drop.x, drop.y, { steps: 10 });
  }
  await page.mouse.up();
}

/** Measures baseline and pill-centre alignment between `.ui-entity` chips and adjacent plain text inside `container`. */
async function measureBlock(container: Locator): Promise<BlockMetrics> {
  return container.evaluate((root) => {
    const host = root as HTMLElement;
    const hostRect = host.getBoundingClientRect();
    const chips = [...host.querySelectorAll<HTMLElement>(".ui-entity")];

    // Collect every plain-text client rect outside `.ui-entity` (one rect per visual line fragment).
    const plainRects: DOMRect[] = [];
    const walker = document.createTreeWalker(host, NodeFilter.SHOW_TEXT);
    let node: Node | null;
    while ((node = walker.nextNode())) {
      const parent = node.parentElement;
      if (!parent || parent.closest(".ui-entity")) continue;
      if (!node.textContent || !node.textContent.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const rect of range.getClientRects()) {
        if (rect.width > 0.5 && rect.height > 0.5) plainRects.push(rect);
      }
    }

    let maxBaselineDelta = 0;
    let maxPillCenterDelta = 0;
    let chipsInsideContainer = true;
    const details: BlockMetrics["details"] = [];

    for (const chip of chips) {
      const chipRect = chip.getBoundingClientRect();
      if (chipRect.left < hostRect.left - 1 || chipRect.right > hostRect.right + 1) {
        chipsInsideContainer = false;
      }
      const nameEl = chip.querySelector<HTMLElement>(".ui-entity-name");
      const nameNode = nameEl?.firstChild;
      if (!nameNode) continue;
      const range = document.createRange();
      range.selectNodeContents(nameNode);
      const labelRect = range.getBoundingClientRect();
      const labelMid = (labelRect.top + labelRect.bottom) / 2;

      // Match this chip against plain text fragments on the same visual line.
      const sameLine = plainRects.filter((r) => Math.abs((r.top + r.bottom) / 2 - labelMid) < r.height * 0.9);
      if (sameLine.length === 0) continue;
      const textTop = sameLine.reduce((sum, r) => sum + r.top, 0) / sameLine.length;
      const textBottom = sameLine.reduce((sum, r) => sum + r.bottom, 0) / sameLine.length;
      const textMid = (textTop + textBottom) / 2;
      const pillMid = (chipRect.top + chipRect.bottom) / 2;

      // Same font family & size: top and bottom offsets both reflect the baseline shift.
      const baselineDelta = Math.max(Math.abs(labelRect.top - textTop), Math.abs(labelRect.bottom - textBottom));
      const pillCenterDelta = Math.abs(pillMid - textMid);
      maxBaselineDelta = Math.max(maxBaselineDelta, baselineDelta);
      maxPillCenterDelta = Math.max(maxPillCenterDelta, pillCenterDelta);
      details.push({
        name: nameEl.textContent ?? "",
        baselineDelta: Number(baselineDelta.toFixed(2)),
        pillCenterDelta: Number(pillCenterDelta.toFixed(2)),
        chipTop: Number(labelRect.top.toFixed(2)),
        chipBottom: Number(labelRect.bottom.toFixed(2)),
        textTop: Number(textTop.toFixed(2)),
        textBottom: Number(textBottom.toFixed(2)),
      });
    }

    return {
      chips: chips.length,
      maxBaselineDelta: Number(maxBaselineDelta.toFixed(2)),
      maxPillCenterDelta: Number(maxPillCenterDelta.toFixed(2)),
      details,
      chipsInsideContainer,
    };
  });
}

/** Measures a visible toast card: chip baselines, pill centring, check marker centring on line 1, and viewport fit. */
async function measureToast(page: Page): Promise<ToastMetrics> {
  const toast = page.locator(".ui-toast").first();
  const block = await measureBlock(toast.locator(".ui-toast-message"));
  const extra = await toast.evaluate((card) => {
    const c = card.getBoundingClientRect();
    const marker = card.querySelector<HTMLElement>(".ui-toast-marker");
    const msg = card.querySelector<HTMLElement>(".ui-toast-message")!;
    const range = document.createRange();
    range.selectNodeContents(msg);
    const rects = [...range.getClientRects()].filter((r) => r.width > 0.5 && r.height > 0.5);
    const minTop = Math.min(...rects.map((r) => r.top));
    const line1 = rects.filter((r) => r.top - minTop < 10);
    const line1Top = Math.min(...line1.map((r) => r.top));
    const line1Bottom = Math.max(...line1.map((r) => r.bottom));
    const line1Mid = (line1Top + line1Bottom) / 2;
    const markerRect = marker?.getBoundingClientRect();
    const markerMid = markerRect ? (markerRect.top + markerRect.bottom) / 2 : line1Mid;
    return {
      markerCenterDelta: Number(Math.abs(markerMid - line1Mid).toFixed(2)),
      cardInsideViewport: c.left >= -0.5 && c.right <= window.innerWidth + 0.5,
    };
  });
  return { ...block, ...extra };
}

/** Saves a cropped element screenshot into the job evidence directory when `ENTITY_ALIGN_SHOTS=1`. */
async function saveShot(target: Locator, name: string): Promise<void> {
  if (!SHOTS) return;
  const out = tracerEvidencePath("entity-align", LABEL, `${name}.png`);
  mkdirSync(dirname(out), { recursive: true });
  await target.screenshot({ path: out });
}

test.describe("inline entity chip alignment in mesh toasts and confirm tips", () => {
  const matrix: Array<{ theme: "ink" | "paper"; viewport: ViewportCase; scale: 100 | 110 }> = SHOTS
    ? [
        { theme: "ink", viewport: VIEWPORTS[0]!, scale: 100 },
        { theme: "ink", viewport: VIEWPORTS[0]!, scale: 110 },
        { theme: "paper", viewport: VIEWPORTS[0]!, scale: 100 },
        { theme: "paper", viewport: VIEWPORTS[0]!, scale: 110 },
        { theme: "ink", viewport: PHONE_390, scale: 100 },
        { theme: "ink", viewport: PHONE_390, scale: 110 },
        { theme: "paper", viewport: PHONE_390, scale: 100 },
        { theme: "paper", viewport: PHONE_390, scale: 110 },
      ]
    : [
        { theme: "ink", viewport: VIEWPORTS[0]!, scale: 100 },
        { theme: "ink", viewport: VIEWPORTS[0]!, scale: 110 },
        { theme: "paper", viewport: PHONE_390, scale: 100 },
        { theme: "ink", viewport: PHONE_390, scale: 110 },
      ];

  for (const { theme, viewport, scale } of matrix) {
    test(`${theme} ${viewport.name} (${viewport.size.width}px) ${scale}%: toast and confirm tip chips align on baseline`, async ({ page }) => {
      await openMesh(page, theme, viewport, scale);

      // Drag grant g6 (tag:ops -> nix-cache) off nix-cache to trigger "Stop tag:ops reaching nix-cache?"
      // and on confirm, "tag:ops can no longer reach nix-cache".
      await dragGrantHead(page, "g6");
      const tip = page.locator(".ui-confirm-tip");
      await expect(tip).toHaveAttribute("data-open", "true");
      await expect(tip).toContainText("Stop tag:ops reaching nix-cache?");
      // sleep: let the confirm tip's 200 ms open scale/opacity transition finish before measuring.
      await page.waitForTimeout(280);

      const titleMetrics = await measureBlock(tip.locator(".ui-confirm-tip-message"));
      const effectMetrics = await measureBlock(tip.locator(".ui-confirm-tip-detail"));
      await saveShot(tip, `confirm-${theme}-${viewport.name}-${scale}`);

      await tip.locator(".ui-confirm-yes").click();
      const toast = page.locator(".ui-toast").first();
      await expect(toast).toHaveAttribute("data-open", "true");
      await expect(toast).toContainText("tag:ops can no longer reach nix-cache");
      // sleep: wait for the toast open transition and tick SVG draw-in to complete before measuring and photographing.
      await page.waitForTimeout(650);

      const toastMetrics = await measureToast(page);
      await saveShot(toast, `toast-${theme}-${viewport.name}-${scale}`);

      console.log(
        `[entity-align ${LABEL}] ${theme} ${viewport.name} ${scale}%: ` +
        `toast baselineDelta=${toastMetrics.maxBaselineDelta}px pillCenter=${toastMetrics.maxPillCenterDelta}px markerCenter=${toastMetrics.markerCenterDelta}px | ` +
        `tipTitle baselineDelta=${titleMetrics.maxBaselineDelta}px | tipEffect baselineDelta=${effectMetrics.maxBaselineDelta}px`,
      );

      if (ASSERT_ALIGN) {
        expect(toastMetrics.chips, "toast must render both entity chips").toBe(2);
        expect(toastMetrics.maxBaselineDelta, `toast chip baseline offset: ${JSON.stringify(toastMetrics.details)}`).toBeLessThanOrEqual(1);
        expect(toastMetrics.maxPillCenterDelta, `toast pill vertical centre: ${JSON.stringify(toastMetrics.details)}`).toBeLessThanOrEqual(1.5);
        expect(toastMetrics.markerCenterDelta, "toast check marker centred on first line").toBeLessThanOrEqual(1.5);
        expect(toastMetrics.chipsInsideContainer, "toast chips stay inside message box").toBe(true);
        expect(toastMetrics.cardInsideViewport, "toast stays inside viewport").toBe(true);

        expect(titleMetrics.chips, "confirm title must render both entity chips").toBe(2);
        expect(titleMetrics.maxBaselineDelta, `confirm title baseline offset: ${JSON.stringify(titleMetrics.details)}`).toBeLessThanOrEqual(1);
        expect(titleMetrics.chipsInsideContainer, "confirm title chips stay inside box").toBe(true);

        expect(effectMetrics.chips, "confirm effect must render both entity chips").toBe(2);
        expect(effectMetrics.maxBaselineDelta, `confirm effect baseline offset: ${JSON.stringify(effectMetrics.details)}`).toBeLessThanOrEqual(1);
        expect(effectMetrics.chipsInsideContainer, "confirm effect chips stay inside box").toBe(true);
      }
    });
  }

  test("ink desktop (1440px) 100%: 'can now reach' toast chips align on baseline", async ({ page }) => {
    await openMesh(page, "ink", VIEWPORTS[0]!, 100);
    // Retarget grant g3 (nix-cache -> studio-mac) onto edge-arm to trigger "nix-cache can now reach edge-arm".
    await dragGrantHead(page, "g3", "edge-arm");
    const tip = page.locator(".ui-confirm-tip");
    await expect(tip).toHaveAttribute("data-open", "true");
    await expect(tip).toContainText("Let nix-cache reach edge-arm instead of studio-mac?");
    await tip.locator(".ui-confirm-yes").click();
    const toast = page.locator(".ui-toast").first();
    await expect(toast).toHaveAttribute("data-open", "true");
    await expect(toast).toContainText("nix-cache can now reach edge-arm");
    // sleep: wait for the toast open transition and tick SVG draw-in to complete before measuring.
    await page.waitForTimeout(650);
    const toastMetrics = await measureToast(page);
    if (ASSERT_ALIGN) {
      expect(toastMetrics.chips, "toast must render both entity chips").toBe(2);
      expect(toastMetrics.maxBaselineDelta, `can-now-reach baseline offset: ${JSON.stringify(toastMetrics.details)}`).toBeLessThanOrEqual(1);
      expect(toastMetrics.maxPillCenterDelta).toBeLessThanOrEqual(1.5);
      expect(toastMetrics.markerCenterDelta).toBeLessThanOrEqual(1.5);
    }
  });
});
