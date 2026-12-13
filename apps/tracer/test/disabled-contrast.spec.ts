// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A disabled button stays readable and still looks disabled (TASTE 56 and 201, #671, #853).
 *
 * The shared disabled style used to fade the whole button with `opacity`, which faded its label to 2.5 to 3.3:1 and, over glass,
 * let the backdrop show through the glyphs. The token audit (`theme-audit.test.ts`) only checks colours, so this spec measures
 * what the page paints. It opens the product's own disabled buttons, one per surface they live on:
 *
 * - the add-host Continue, a shared `.ui-button` primary on the glass overlay of the add-host card;
 * - the Access "Add rule" Continue, a shell `.ui-btn` primary on the window's card;
 * - the steps of that flow that cannot be reached yet, shell step pills on the same card. An enabled step pill has only a
 *   faint hairline, so a disabled one is not held to a 3:1 edge; it drops the hairline instead, and that is checked here,
 *   because on a solved glass window its label colour can measure within a few hundredths of an enabled step's;
 * - the sign-in card's "Approve" while it waits for the person to authenticate, an `.auth-primary` disabled with its busy counter
 *   showing. The counter is text inside the disabled button, so it is held to 4.5:1 like the label. Its edge is not measured:
 *   the card is translucent over the moving glyph backdrop, so a glyph passing beside the button changes the edge reading from
 *   one run to the next (2.86 to 3.89:1 measured on #853), and the edge is judged from the captures on the issue instead.
 *
 * In Ink and Paper, at 1440 x 900 and 393 x 852, each is measured from pixels: the label against the fill under it (at least
 * 4.5:1, with `measure` from `glass-pixels.ts`, which composites a label faded by `opacity` as it is seen), the edge against what is
 * around it (at least 3:1, `measureEdge`), and the label again with the same button enabled, which must measure higher: a
 * disabled button keeps lower emphasis. Each reading goes to `ratios.jsonl` in the evidence directory.
 */
import { appendFileSync } from "node:fs";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { measure, measureEdge } from "./glass-pixels";
import { LINE, SIZES } from "./glass-scenes";
import { settled } from "./glass-settled";

/** Every reading, one JSON line each. */
const OUT = tracerEvidencePath("disabled-contrast", "ratios.jsonl");
/** The line a control's edge must reach against what is around it (TASTE 56). */
const EDGE_LINE = 3;

/** One product place with a disabled button: how to reach it and which button to measure. */
interface Place {
  /** Short name for titles and the evidence file. */
  id: string;
  /** The surface the button sits on, for the report. */
  surface: "glass" | "card" | "sign-in card";
  /** The address inside the product preview, or the device approval page of a signed-in owner (see `approval`). */
  hash: string | "approval";
  /** Selects the one disabled button that is measured. */
  selector: string;
  /**
   * What is checked of its edge: held to 3:1 (`measured`), gone while it is disabled (`dropped`, a step pill), or not measured
   * from pixels (`skipped`, the sign-in button over the moving backdrop); see the module note.
   */
  edge: "measured" | "dropped" | "skipped";
  /** Text inside the button besides its label that must also read at 4.5:1, unhidden before measuring (the busy counter). */
  extra?: { selector: string; text: string };
}

/** The product places measured: one disabled button per surface a disabled button lives on (see the module note). */
const PLACES: readonly Place[] = [
  { id: "add-host continue", surface: "glass", hash: "#/mesh/add-host", selector: '.ah-float [data-ah="continue"]', edge: "measured" },
  { id: "add rule continue", surface: "card", hash: "#/mesh/access-rules/add/who", selector: ".sh-step-pane .ui-btn-primary", edge: "measured" },
  { id: "add rule step", surface: "card", hash: "#/mesh/access-rules/add/who", selector: ".sh-step-pill:disabled", edge: "dropped" },
  { id: "approve button busy", surface: "sign-in card", hash: "approval", selector: "#device-approval-approve", edge: "skipped", extra: { selector: ".busy-count", text: "2.4s" } },
];

/** Serves the device approval page to a signed-in owner reviewing one laptop's request (the routes device-approval.spec.ts fulfils). */
async function approvalRoutes(page: Page): Promise<void> {
  await page.route("**/auth/status", (route) => route.fulfill({ json: { setup_required: false } }));
  await page.route("**/auth/session", (route) => route.fulfill({ json: { user_id: "11111111-1111-4111-8111-111111111111", username: "fixture_owner", display_name: "Fixture owner", device: "Browser", fresh: Math.floor(Date.now() / 1000) } }));
  await page.route("**/auth/device-inspect", (route) => route.fulfill({ json: { device: "kayg-laptop", scopes: ["hosts:read", "sessions:read", "status:read"], lifetime_seconds: 86400 } }));
}

/** Marks the measured button so the selector still finds it once it is enabled for the comparison. */
const MARK = "[data-disabled-probe]";

/** Opens `place` signed in as an account that can add rules, and waits until its button is on screen, disabled and still. */
async function open(page: Page, scheme: "ink" | "paper", place: Place): Promise<void> {
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [], rules: true } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  if (place.hash === "approval") await approvalRoutes(page);
  // Through a blank page, so the address with its hash is a real load and not a jump inside the last one.
  await page.goto("about:blank");
  await page.goto(place.hash === "approval" ? `/?device_code=AbCdEfGhIjKlMnOp&theme=${scheme}` : `/?mock=1&proto=product&fresh=1&theme=${scheme}${place.hash}`);
  const button = page.locator(place.selector).filter({ visible: true }).first();
  await expect(button).toBeVisible({ timeout: 30_000 });
  await expect(button).toBeDisabled();
  await button.evaluate((b) => { b.setAttribute("data-disabled-probe", ""); });
  // The counter as the busy wait shows it (`loading` in countup.ts unhides it and writes the elapsed seconds), held still.
  if (place.extra) await button.locator(place.extra.selector).evaluate((el, text) => { (el as HTMLElement).hidden = false; el.textContent = text; }, place.extra.text);
  await page.evaluate(() => document.fonts.ready);
  await page.mouse.move(0, 0);
  await settled(page, MARK);
}

for (const size of SIZES) {
  for (const scheme of ["ink", "paper"] as const) {
    for (const place of PLACES) {
      test(`${size.id} ${scheme === "ink" ? "Ink" : "Paper"}: the disabled ${place.id} on ${place.surface} reads at ${LINE}:1 and stays quieter than enabled`, async ({ browser }) => {
        const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, deviceScaleFactor: 2, colorScheme: scheme === "ink" ? "dark" : "light", ...(size.phone ? { hasTouch: true, isMobile: true } : {}) });
        const page = await context.newPage();
        await open(page, scheme, place);
        const runs = await measure(page, MARK);
        // The label is the run that is not the extra text; the extra text is checked on its own below.
        const label = runs.filter((run) => run.text !== place.extra?.text);
        const extra = runs.find((run) => run.text === place.extra?.text);
        expect(label.length, "the label was found").toBeGreaterThan(0);
        if (place.extra) expect(extra, `"${place.extra.text}" was found`).toBeDefined();
        const edge = place.edge === "measured" ? await measureEdge(page, MARK) : undefined;
        const edgeAlpha = (): Promise<number> => page.locator(MARK).evaluate((b) => {
          const probe = new OffscreenCanvas(1, 1).getContext("2d", { willReadFrequently: true })!;
          probe.fillStyle = getComputedStyle(b).borderTopColor;
          probe.fillRect(0, 0, 1, 1);
          return probe.getImageData(0, 0, 1, 1).data[3]!;
        });
        const disabledEdgeAlpha = await edgeAlpha();
        // The same button enabled, for the emphasis comparison; disabled again afterwards.
        await page.locator(MARK).evaluate((b) => { (b as HTMLButtonElement).disabled = false; });
        await settled(page, MARK);
        const enabled = (await measure(page, MARK)).filter((run) => run.text !== place.extra?.text);
        const enabledEdgeAlpha = await edgeAlpha();
        await page.locator(MARK).evaluate((b) => { (b as HTMLButtonElement).disabled = true; });
        const reading = { size: size.id, scheme, place: place.id, surface: place.surface, label: Number(label[0]!.ratio.toFixed(2)), edge: edge === undefined ? null : Number(edge.toFixed(2)), extra: extra === undefined ? null : Number(extra.ratio.toFixed(2)), enabled: Number(enabled[0]!.ratio.toFixed(2)) };
        appendFileSync(OUT, `${JSON.stringify(reading)}\n`);
        expect.soft(label[0]!.ratio, `disabled label "${label[0]!.text}" ${label[0]!.colour}`).toBeGreaterThanOrEqual(LINE);
        if (extra) expect.soft(extra.ratio, `"${extra.text}" inside the disabled button ${extra.colour}`).toBeGreaterThanOrEqual(LINE);
        if (edge !== undefined) expect.soft(edge, "disabled edge against its surroundings").toBeGreaterThanOrEqual(EDGE_LINE);
        if (place.edge === "dropped") expect.soft([disabledEdgeAlpha, enabledEdgeAlpha > 0], "the disabled step drops the hairline an enabled step has").toEqual([0, true]);
        expect.soft(label[0]!.ratio, `disabled label below the enabled label (${enabled[0]!.ratio.toFixed(2)}:1)`).toBeLessThan(enabled[0]!.ratio);
        await context.close();
      });
    }
  }
}
