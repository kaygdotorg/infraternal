// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The setup card's token step keeps every line in view and breaks its command only at safe points (#1059), from a
 * small phone to a desktop.
 *
 * Two faults were seen on an iPhone-sized screen: "The token lasts 30 minutes." clipped under the footer, and the
 * command wrapped mid-word as "setup-" / "token". The clip came from the step's viewport gliding to a new height for
 * 240 ms after a width change re-wrapped the command, so these checks read the layout right after a resize as well
 * as at rest. The command checks run on the system service's command and on a long foreground one with a path.
 *
 * Screenshots go to the evidence folder (`INFRATERNAL_EVIDENCE_DIR`), under `setup-phone-layout/`.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** The system service's command, whose hyphen broke on a phone. */
const SUDO_COMMAND = "sudo infraternal server setup-token";
/** A foreground server's command, with a path longer than a phone's row. */
const PATH_COMMAND = "cd '/home/kayg/.local/share/infraternal/a-long-server-folder/state' && infraternal server setup-token --data .";
/** The widths checked: a small phone, an iPhone, a tablet and a desktop, each with a height that fits it. */
const SIZES = [{ width: 320, height: 568 }, { width: 390, height: 844 }, { width: 768, height: 1024 }, { width: 1440, height: 900 }] as const;

/** Opens the setup card with `command` as the server's token command, at `size`, once its fonts are in. */
async function openSetup(page: Page, command: string, size: { width: number; height: number }): Promise<void> {
  await page.setViewportSize(size);
  await page.context().request.post("/__mock/reset");
  await page.route("**/auth/status", (route) => route.fulfill({ status: 200, json: { setup_required: true, setup_token_command: command } }));
  await page.goto("/?mock=1");
  await expect(page.locator("[data-setup-token-command]")).toHaveText(command);
  await page.evaluate(() => document.fonts.ready);
  // The card rises in (`auth-card-in`, 240 ms from scale 0.99); a box read during the rise is scaled while the
  // viewport's padding is not, so wait for the rise to end before measuring.
  await page.locator("#setup-card").evaluate((card) => Promise.all(card.getAnimations().map((animation) => animation.finished.catch(() => undefined))));
}

/**
 * How the token step lies out now: how far its last line ("The token lasts 30 minutes.") reaches past the
 * viewport's content box (zero or less when it is all in view), and each place the command breaks onto a new line
 * after a character other than a space or `/`, written as the two characters around the break.
 */
async function layout(page: Page): Promise<{ overflow: number; badBreaks: string[]; pageOverflow: boolean }> {
  return await page.evaluate(() => {
    const viewport = document.querySelector<HTMLElement>("#setup-viewport")!;
    const box = viewport.getBoundingClientRect();
    const contentBottom = box.bottom - parseFloat(getComputedStyle(viewport).paddingBottom);
    const hint = document.querySelector<HTMLElement>("#setup-expiry-hint")!.getBoundingClientRect();
    // Each visible character with the top of its line; a character on a lower line than the one before starts a line.
    const code = document.querySelector<HTMLElement>("[data-setup-token-command]")!;
    const characters: { char: string; top: number }[] = [];
    const walker = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      for (let offset = 0; offset < node.textContent!.length; offset += 1) {
        const range = document.createRange();
        range.setStart(node, offset);
        range.setEnd(node, offset + 1);
        const rect = range.getClientRects()[0];
        if (rect && rect.width > 0) characters.push({ char: node.textContent![offset]!, top: rect.top });
      }
    }
    const badBreaks: string[] = [];
    for (let index = 1; index < characters.length; index += 1) {
      const before = characters[index - 1]!;
      if (characters[index]!.top > before.top + 1 && !/[\s/]/.test(before.char)) badBreaks.push(`${before.char}|${characters[index]!.char}`);
    }
    return { overflow: hint.bottom - contentBottom, badBreaks, pageOverflow: document.documentElement.scrollWidth > window.innerWidth };
  });
}

for (const size of SIZES) {
  test(`the token step shows every line and breaks its commands only at safe points at ${size.width} px`, async ({ page }) => {
    for (const [name, command] of [["sudo", SUDO_COMMAND], ["path", PATH_COMMAND]] as const) {
      await openSetup(page, command, size);
      const code = page.locator("[data-setup-token-command]");
      // Lines break at a space or after a `/`: no word or path segment that fits a line is split across two.
      expect(await layout(page)).toMatchObject({ badBreaks: [], pageOverflow: false });
      expect((await layout(page)).overflow).toBeLessThanOrEqual(0.01);
      // Selecting the shown command by hand gives the command, with nothing added where the lines break.
      expect(await code.evaluate((element) => element.textContent)).toBe(command);
      await page.screenshot({ path: tracerEvidencePath("setup-phone-layout", `${size.width}-${name}.png`), animations: "disabled" });
      await page.unroute("**/auth/status");
    }
  });
}

test("turning a wide screen into a phone re-flows the token step at once, with nothing clipped meanwhile", async ({ page }) => {
  await openSetup(page, SUDO_COMMAND, { width: 1440, height: 900 });
  // On a desktop the command is one line; at 390 px it takes two. The step must take the taller height in the same
  // frame, not glide to it with the last line hidden under the footer.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  const turned = await layout(page);
  expect(turned.overflow).toBeLessThanOrEqual(0.01);
  expect(turned.badBreaks).toEqual([]);
  await page.screenshot({ path: tracerEvidencePath("setup-phone-layout", "1440-to-390.png") });
});
