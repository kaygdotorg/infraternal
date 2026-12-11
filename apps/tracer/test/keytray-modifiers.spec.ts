/** Verifies touch-safe keybar focus, modifier states, terminal bytes, and screenshots. */
import { mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import { devices, expect, test, type Browser, type BrowserContext, type Locator, type Page, type TestInfo } from "playwright/test";

const baseURL = `http://localhost:${Number(process.env.TRACER_TEST_PORT ?? "4173")}`;

/** Opens the mock product's terminal at iPhone 15 size in `theme`, focused and connected, with clipboard access. */
async function mobilePage(browser: Browser, theme = "ink"): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext({ ...devices["iPhone 15"], baseURL });
  // An iPhone reports its platform as "iPhone", which names the modifier Option (Apple keyboard); the emulation runs on Linux.
  await context.addInitScript(() => Object.defineProperty(navigator, "platform", { get: () => "iPhone" }));
  // Paste reads the clipboard; without the permission it opens a paste target, which (rightly) takes the focus.
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: baseURL });
  await context.request.post("/__mock/open-terminal");
  const page = await context.newPage();
  await page.goto(`/?mock=1&theme=${theme}&bg=none`);
  await expect.poll(() => page.locator("#terminal-screen").getAttribute("data-connected"), { timeout: 30_000 }).toBe("true");
  await focusTerminal(page);
  return { context, page };
}

async function focusTerminal(page: Page): Promise<void> {
  await page.locator("#terminal-host").evaluate((host) => {
    const input = host.querySelector<HTMLElement>("textarea, input, [contenteditable='true']") ?? host;
    input.focus({ preventScroll: true });
  });
  await expect.poll(() => page.evaluate(() => {
    const host = document.querySelector<HTMLElement>("#terminal-host");
    return Boolean(host && (document.activeElement === host || host.contains(document.activeElement)));
  })).toBe(true);
}

async function inputBytes(context: BrowserContext): Promise<number[]> {
  const response = await context.request.get("/__mock/state?input_bytes=1");
  const state = await response.json() as { input_bytes: number[] };
  return state.input_bytes;
}

async function expectInputBytes(context: BrowserContext, expected: number[]): Promise<void> {
  await expect.poll(() => inputBytes(context)).toEqual(expected);
}

async function doubleTap(button: Locator): Promise<void> {
  // Locator.tap waits for Chromium's touch click delay; dispatch the two touch
  // pointer pairs at once so this test covers the real 300 ms pointer window.
  await button.evaluate((element) => {
    const rect = element.getBoundingClientRect();
    const point = { clientX: rect.left + rect.width / 2, clientY: rect.top + rect.height / 2 };
    for (const pointerId of [41, 42]) {
      element.dispatchEvent(new PointerEvent("pointerdown", {
        bubbles: true, cancelable: true, pointerId, pointerType: "touch", isPrimary: true, button: 0, buttons: 1, ...point,
      }));
      element.dispatchEvent(new PointerEvent("pointerup", {
        bubbles: true, cancelable: true, pointerId, pointerType: "touch", isPrimary: true, button: 0, buttons: 0, ...point,
      }));
      element.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, detail: 1 }));
    }
  });
}

/**
 * A locked key's dot sits centred under the word and wholly inside the held capsule, clear of its bottom edge (#726). At the
 * key's bottom-right corner it straddled the capsule's edge. The dot is the button's `::after` and the capsule its `::before`;
 * both are laid out against the button, so their computed offsets are in the button's own box.
 */
async function expectLockDotCentredInCapsule(key: Locator): Promise<void> {
  const geometry = await key.evaluate((button) => {
    const box = button.getBoundingClientRect();
    const dot = getComputedStyle(button, "::after"), capsule = getComputedStyle(button, "::before");
    const px = (value: string) => Number.parseFloat(value);
    const left = px(dot.left), width = px(dot.width);
    return {
      offCentre: left + width / 2 - box.width / 2,
      dotBottom: px(dot.bottom), capsuleBottom: px(capsule.bottom),
      dotLeft: left, dotRight: box.width - left - width, capsuleSide: px(capsule.left),
    };
  });
  expect(Math.abs(geometry.offCentre), "the dot is centred under the word").toBeLessThanOrEqual(0.5);
  expect(geometry.dotBottom - geometry.capsuleBottom, "the dot clears the capsule's bottom edge").toBeGreaterThanOrEqual(1);
  expect(Math.min(geometry.dotLeft, geometry.dotRight), "the dot is inside the capsule's sides").toBeGreaterThan(geometry.capsuleSide);
}

/** How much wider than tall the held capsule must be to read as a pill and not a rounded square
 * (kayg, 2026-12-11). 54 x 40 px is 1.35; the 46 x 40 px capsule before it was 1.15. */
const PILL_RATIO = 1.3;

/** A held modifier's capsule (the key's `::before`) is a pill: wider than it is tall, fully rounded. */
async function expectHeldCapsuleIsAPill(key: Locator): Promise<void> {
  const capsule = await key.evaluate((button) => {
    const box = button.getBoundingClientRect(), style = getComputedStyle(button, "::before");
    const px = (value: string) => Number.parseFloat(value);
    const width = box.width - px(style.left) - px(style.right), height = box.height - px(style.top) - px(style.bottom);
    return { width, height, radius: px(style.borderTopLeftRadius) };
  });
  expect(capsule.width / capsule.height, `the held capsule is ${capsule.width} x ${capsule.height} px, not a pill`)
    .toBeGreaterThanOrEqual(PILL_RATIO);
  expect(capsule.radius, "the held capsule's ends are round").toBeGreaterThanOrEqual(capsule.height / 2);
}

async function saveState(page: Page, testInfo: TestInfo, state: "off" | "armed" | "locked"): Promise<void> {
  const path = testInfo.outputPath(`keytray-${state}.png`);
  await mkdir(dirname(path), { recursive: true });
  await page.screenshot({ path, animations: "disabled" });
  await testInfo.attach(`keytray-${state}`, { path, contentType: "image/png" });
}

test("iPhone 15 tray modifiers send one-shot, locked, combined, and xterm arrow bytes", async ({ browser }, testInfo) => {
  test.setTimeout(60_000);
  const { context, page } = await mobilePage(browser);
  try {
    const control = page.getByRole("button", { name: "Control" });
    const option = page.getByRole("button", { name: "Option" });
    const up = page.getByRole("button", { name: "Up" });

    await expect(control).toHaveAttribute("aria-pressed", "false");
    await saveState(page, testInfo, "off");
    await control.tap();
    await expect(control).toHaveAttribute("aria-pressed", "true");
    await expect(control).toHaveAttribute("aria-label", "Control, armed");
    await expectHeldCapsuleIsAPill(control);
    await saveState(page, testInfo, "armed");

    // A fresh page resets the tap interval so screenshot work cannot make the double tap late.
    await page.reload();
    await expect.poll(() => page.locator("#terminal-screen").getAttribute("data-connected"), { timeout: 30_000 }).toBe("true");
    await focusTerminal(page);
    const lockedControl = page.getByRole("button", { name: "Control" });
    await doubleTap(lockedControl);
    await expect(lockedControl).toHaveAttribute("aria-pressed", "mixed");
    await expect(lockedControl).toHaveAttribute("aria-label", "Control, locked");
    await saveState(page, testInfo, "locked");
    await expectHeldCapsuleIsAPill(lockedControl);
    await expectLockDotCentredInCapsule(lockedControl);
    await lockedControl.tap();
    await expect(lockedControl).toHaveAttribute("aria-pressed", "false");

    await lockedControl.tap();
    await page.keyboard.press("c");
    await page.keyboard.press("c");
    await expectInputBytes(context, [0x03, 0x63]);

    await doubleTap(lockedControl);
    await page.keyboard.press("c");
    await page.keyboard.press("c");
    await page.keyboard.press("c");
    await expectInputBytes(context, [0x03, 0x63, 0x03, 0x03, 0x03]);
    await lockedControl.tap();
    await expect(lockedControl).toHaveAttribute("aria-pressed", "false");
    await page.keyboard.press("c");
    await expectInputBytes(context, [0x03, 0x63, 0x03, 0x03, 0x03, 0x63]);

    await option.tap();
    await page.keyboard.press("c");
    await page.keyboard.press("c");
    await expectInputBytes(context, [0x03, 0x63, 0x03, 0x03, 0x03, 0x63, 0x1b, 0x63, 0x63]);

    await doubleTap(option);
    await expect(option).toHaveAttribute("aria-pressed", "mixed");
    await page.keyboard.press("c");
    await page.keyboard.press("c");
    await expectInputBytes(context, [0x03, 0x63, 0x03, 0x03, 0x03, 0x63, 0x1b, 0x63, 0x63, 0x1b, 0x63, 0x1b, 0x63]);
    await option.tap();

    await lockedControl.tap();
    await up.tap();
    await expectInputBytes(context, [
      0x03, 0x63, 0x03, 0x03, 0x03, 0x63, 0x1b, 0x63, 0x63, 0x1b, 0x63, 0x1b, 0x63,
      0x1b, 0x5b, 0x31, 0x3b, 0x35, 0x41,
    ]);

    await lockedControl.tap();
    await option.tap();
    await up.tap();
    await expectInputBytes(context, [
      0x03, 0x63, 0x03, 0x03, 0x03, 0x63, 0x1b, 0x63, 0x63, 0x1b, 0x63, 0x1b, 0x63,
      0x1b, 0x5b, 0x31, 0x3b, 0x35, 0x41, 0x1b, 0x5b, 0x31, 0x3b, 0x37, 0x41,
    ]);
  } finally {
    await context.close();
  }
});

test("every visible iPhone 15 key tray button keeps focus in the terminal input", async ({ browser }) => {
  const { context, page } = await mobilePage(browser);
  try {
    const keys = page.locator("#keybar .keyrow > button:not([hidden])");
    const count = await keys.count();
    expect(count).toBeGreaterThan(0);
    for (let index = 0; index < count; index += 1) {
      await keys.nth(index).tap();
      await expect.poll(() => page.evaluate(() => {
        const host = document.querySelector<HTMLElement>("#terminal-host");
        return Boolean(host && (document.activeElement === host || host.contains(document.activeElement)));
      }), { message: `keybar button ${index + 1} moved focus away from the terminal` }).toBe(true);
    }
    expect(await keys.evaluateAll((buttons) => buttons.every((button) => (button as HTMLButtonElement).tabIndex === -1))).toBe(true);

    const beforeKeyboardTray = await inputBytes(context);
    await page.keyboard.press("F6");
    await expect.poll(() => page.evaluate(() => document.activeElement?.id)).toBe("keytray");
    await page.keyboard.press("ArrowRight");
    await expect(page.locator("#keytray")).toHaveAttribute("aria-activedescendant", "key-tab");
    await page.keyboard.press("Enter");
    await expect.poll(() => page.evaluate(() => {
      const host = document.querySelector<HTMLElement>("#terminal-host");
      return Boolean(host && (document.activeElement === host || host.contains(document.activeElement)));
    })).toBe(true);
    await expectInputBytes(context, [...beforeKeyboardTray, 0x09]);
  } finally {
    await context.close();
  }
});

/** What a held modifier draws: its word's colour, and the selection layer's box, corners and fill, against the theme's tokens. */
async function heldLook(button: Locator): Promise<{ word: string; fg: string; fill: string; card: string; ring: string; width: number; height: number; round: boolean }> {
  return button.evaluate((element) => {
    const layer = getComputedStyle(element, "::before");
    const probe = document.createElement("span");
    element.append(probe);
    const token = (name: string): string => { probe.style.color = `var(${name})`; return getComputedStyle(probe).color; };
    const fg = token("--fg"); const card = token("--overlay-solid");
    probe.remove();
    // Layout size, not the bounding box: the press scale (0.97) is still easing out right after a tap.
    const box = element as HTMLElement;
    const px = (value: string): number => Number.parseFloat(value);
    const width = box.offsetWidth - px(layer.left) - px(layer.right);
    const height = box.offsetHeight - px(layer.top) - px(layer.bottom);
    return { word: getComputedStyle(element).color, fg, fill: layer.backgroundColor, card, ring: layer.boxShadow, width, height, round: px(layer.borderTopLeftRadius) >= height / 2 };
  });
}

/** WCAG contrast of two opaque `rgb()` colours. */
function contrast(a: string, b: string): number {
  const lum = (colour: string): number => {
    const [r, g, b] = (colour.match(/[\d.]+/g) ?? []).slice(0, 3).map((v) => Number(v) / 255).map((c) => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
  };
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

// kayg, 2026-12-10, on the held ctrl key: "wtf is that ctrl selection pill?" It was the accent word on a 40 px accent-soft circle.
// A held modifier now sits on the app's selected look, the capsule tabs' raised thumb (opaque card fill, hairline ring), as a
// 54 x 40 pill with its word in the text colour, and the word must read on it (#726). It was 46 x 40 until kayg asked on
// 2026-12-11 for the held capsule to be widened into a pill.
for (const theme of ["ink", "paper"]) {
  test(`a held modifier sits on the raised selected capsule and its word reads (${theme})`, async ({ browser }) => {
    const { context, page } = await mobilePage(browser, theme);
    try {
      const control = page.getByRole("button", { name: "Control" });
      await control.tap();
      await expect(control).toHaveAttribute("aria-pressed", "true");
      // The fill fades in over the press transition; read it once it has settled.
      await expect.poll(async () => { const look = await heldLook(control); return look.fill === look.card; }, { message: "the capsule is the opaque card fill" }).toBe(true);
      const armed = await heldLook(control);
      expect(armed.word, "the held word is the text colour, not the accent").toBe(armed.fg);
      expect(armed.fill, "the capsule is the opaque card fill").toBe(armed.card);
      expect(armed.ring, "the capsule has the thumb's hairline ring").toContain("0px 0px 0px 1px");
      expect([armed.width, armed.height]).toEqual([54, 40]);
      expect(armed.round, "pill corners").toBe(true);
      expect(contrast(armed.word, armed.fill)).toBeGreaterThanOrEqual(4.5);
      // Typing a key uses the armed modifier up, which lets it go.
      await page.keyboard.press("c");
      await expect(control).toHaveAttribute("aria-pressed", "false");
      await expect.poll(async () => (await heldLook(control)).fill, { message: "nothing is drawn behind a key that is not held" }).toBe("rgba(0, 0, 0, 0)");
    } finally {
      await context.close();
    }
  });
}
