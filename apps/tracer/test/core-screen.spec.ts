/** Exercises the authenticated core screen and saves the requested production-build views. */
import { tracerEvidencePath } from "./evidence-path";
import { mkdir } from "node:fs/promises";
import { DOUBLE_HOSTNAME } from "./double-hostname";
import { resolve } from "node:path";
import { expect, test, type Page, type TestInfo } from "playwright/test";
import { contrastRatio } from "../../../packages/ui/src/color";
import { settled } from "./glass-settled";
import { THEMES, overlayMaterial } from "../../../packages/ui/src/themes";
import { DEFAULT_TERMINAL_FONT_ID, FONTS } from "../../../packages/ui/src/fonts";

/**
 * The monospace face this screen's text is drawn in. On this single-terminal screen a mono page has no interface font of its
 * own: style.css points `--font-ui` and the page's family at `--font-face`, the account's terminal font. The test account never
 * picked one, so it is on the terminal default (Cascadia Code since #691; the interface font of the app shell is separate).
 */
const MONO_FAMILY = FONTS.find((font) => font.id === DEFAULT_TERMINAL_FONT_ID)!.family;

async function waitForAttached(page: Page): Promise<void> {
  await expect.poll(() => page.locator("#terminal-screen").getAttribute("data-connected"), { timeout: 30_000 }).toBe("true");
  await expect(page.locator("#rtt")).toHaveText(/^\d+ ms$/, { timeout: 10_000 });
}

/** Saves a screen capture outside the checkout and attaches it to the Playwright result. */
async function saveScreenshot(page: Page, testInfo: TestInfo, name: string): Promise<string> {
  const path = tracerEvidencePath("playwright", "core-screen", `${name}.png`);
  await mkdir(resolve(path, ".."), { recursive: true });
  await page.screenshot({ path, animations: "disabled" });
  await testInfo.attach(name, { path, contentType: "image/png" });
  return path;
}

/** Reads both legacy RGB and the computed sRGB form emitted by D322's color-mix surfaces. */
function cssChannels(value: string): [number, number, number, number] {
  const channels = [...value.matchAll(/[\d.]+/g)].map((match) => Number(match[0]));
  if (channels.length < 3) throw new Error(`Expected an RGB color, received ${value}`);
  const scale = value.startsWith("color(srgb ") ? 255 : 1;
  // Resolving a nested color-mix can round its serialized channels differently below one hundred-thousandth.
  const rounded = [channels[0]! * scale, channels[1]! * scale, channels[2]! * scale, channels[3] ?? 1]
    .map((channel) => Math.round(channel * 100_000) / 100_000);
  return [rounded[0]!, rounded[1]!, rounded[2]!, rounded[3]!];
}

function overlaySurface(overlay: string, background: string): string {
  const tint = cssChannels(overlay);
  const base = [1, 3, 5].map((index) => Number.parseInt(background.slice(index, index + 2), 16));
  const channels = base.map((channel, index) => Math.round(tint[index]! * tint[3] + channel * (1 - tint[3])));
  return `#${channels.map((channel) => channel.toString(16).padStart(2, "0")).join("")}`;
}

test("curated overlay materials preserve foreground contrast in every theme", () => {
  for (const theme of Object.values(THEMES)) {
    const surface = overlayMaterial(theme).surface;
    expect(contrastRatio(theme.fg, surface), `${theme.name} fg on overlay`).toBeGreaterThanOrEqual(7);
    expect(contrastRatio(theme.fg2, surface), `${theme.name} fg-2 on overlay`).toBeGreaterThanOrEqual(4.5);
  }
});

/**
 * Opens the core screen in the paper and ink themes at one viewport size, checks each theme's floating-surface
 * materials (pill, sidebar, palette) and saves a screenshot of each state. Returns the screenshot paths.
 */
async function screenshotMatrix(page: Page, testInfo: TestInfo, width: number, height: number): Promise<string[]> {
  const paths: string[] = [];
  await page.setViewportSize({ width, height });
  for (const theme of ["paper", "ink"] as const) {
    await page.goto(`/?theme=${theme}&bg=mesh`);
    await waitForAttached(page);
    // D352 gives the saved account look priority over URL startup values. Choose the colour through its real action.
    await page.keyboard.press("Control+Shift+K");
    await page.locator("#palette-input").fill(THEMES[theme]!.name);
    await page.locator(`#palette-results [data-action="theme:${theme}"]`).click();
    await expect(page.locator("#terminal-screen")).toHaveAttribute("data-theme", theme);
    await page.mouse.move(width / 2, height / 2);
    // D322's theme background can use a CSS gradient directly; a raster worker URL is an implementation detail.
    await expect.poll(() => page.evaluate(() => getComputedStyle(document.querySelector(".backdrop")!).backgroundImage)).toMatch(/gradient\(|url\(/);

    const material = await page.evaluate(() => {
      const root = getComputedStyle(document.documentElement);
      const stage = document.querySelector<HTMLElement>("#terminal-screen")!;
      // Custom properties retain color-mix expressions; resolve them in the same element's colour context.
      const resolveColor = (selector: string, property: string): string => {
        const owner = document.querySelector<HTMLElement>(selector)!;
        const probe = document.createElement("div");
        probe.style.background = getComputedStyle(owner).getPropertyValue(property);
        owner.append(probe);
        const color = getComputedStyle(probe).backgroundColor;
        probe.remove();
        return color;
      };
      const layers = ["#sidebar-toggle", ".capsule"];
      if (getComputedStyle(document.querySelector<HTMLElement>(".tabs")!).display !== "none") layers.push(".tab-add");
      if (getComputedStyle(document.querySelector<HTMLElement>(".keybar")!).display !== "none") layers.push(".keytray");
      return {
        // The card tint lives on the elements that read it, not on the root (a root token restyles the whole page).
        root: resolveColor(".capsule", "--overlay"),
        rootLine: resolveColor(":root", "--overlay-line"),
        rootShadow: root.getPropertyValue("--shadow").trim(),
        rootLargeShadow: root.getPropertyValue("--overlay-shadow-large").trim(),
        stage: resolveColor("#sidebar-toggle", "--overlay"),
        stageLine: resolveColor("#terminal-screen", "--overlay-line"),
        stageShadow: getComputedStyle(stage).getPropertyValue("--shadow").trim(),
        layers: layers.map((selector) => {
          const style = getComputedStyle(document.querySelector<HTMLElement>(selector)!);
          return { selector, background: style.backgroundColor, line: style.borderTopColor, shadow: style.boxShadow };
        }),
      };
    });
    const active = THEMES[theme]!;
    expect(material.stage).toBe(material.root);
    expect(material.stageLine).toBe(material.rootLine);
    expect(material.stageShadow).toBe(material.rootShadow);
    for (const layer of material.layers) {
      expect(cssChannels(layer.background), `${theme} ${layer.selector} surface`).toEqual(cssChannels(material.root));
      expect(cssChannels(layer.line), `${theme} ${layer.selector} line`).toEqual(cssChannels(material.rootLine));
      expect(layer.shadow, `${theme} ${layer.selector} shadow`).toBe(material.layers[0]!.shadow);
    }
    const surface = overlaySurface(material.root, active.bg);
    expect(contrastRatio(active.fg, surface), `${active.name} fg on overlay`).toBeGreaterThanOrEqual(7);
    expect(contrastRatio(active.fg2, surface), `${active.name} fg-2 on overlay`).toBeGreaterThanOrEqual(4.5);
    const menuStroke = await page.locator("#sidebar-toggle svg path").evaluate((path) => getComputedStyle(path).stroke);
    expect(menuStroke).not.toBe("none");

    const prefix = `tracer-core-${width}x${height}-${theme}`;
    paths.push(await saveScreenshot(page, testInfo, `${prefix}-sidebar-closed`));
    await page.locator("#sidebar-toggle").click();
    await expect(page.locator("#sidebar")).toBeVisible();
    // The panel material is the sidebar's own card tint (the glass rules, D365, give a surface over the terminal its own solved
    // tint: the static floor until the glass has read the cells), so the fill and the expected colour are read together.
    await settled(page, "#sidebar");
    const { sidebarMaterial, sidebarFill } = await page.locator("#sidebar").evaluate((element) => {
      const style = getComputedStyle(element);
      const probe = document.createElement("div");
      probe.style.background = style.getPropertyValue("--overlay");
      element.append(probe);
      const fill = getComputedStyle(probe).backgroundColor;
      probe.remove();
      return { sidebarMaterial: { background: style.backgroundColor, line: style.borderTopColor, shadow: style.boxShadow }, sidebarFill: fill };
    });
    // The sidebar is a large floating surface: its fill is exactly its own panel tint, never the pill's.
    expect(cssChannels(sidebarMaterial.background)).toEqual(cssChannels(sidebarFill));
    expect(cssChannels(sidebarMaterial.line)).toEqual(cssChannels(material.rootLine));
    expect(material.rootLargeShadow).not.toBe("");
    paths.push(await saveScreenshot(page, testInfo, `${prefix}-sidebar-open`));
    await page.locator("#sidebar-toggle").click();
    await expect(page.locator("#sidebar")).toBeHidden();
    await page.keyboard.press("Control+Shift+K");
    await expect(page.getByRole("dialog", { name: "Go to anything" })).toBeVisible();
    // The glass answers some tens of milliseconds after the palette opens (the floor first, then what it read under the card)
    // and cross-fades to it for 160 ms, during which the painted fill is not the tint. Wait for it to settle, then read the fill
    // and the expected colour in one go.
    await settled(page, "#palette");
    const readPalette = (): Promise<{ paletteMaterial: { background: string; line: string; shadow: string }; paletteFill: string }> => page.locator("#palette").evaluate((element) => {
      const style = getComputedStyle(element);
      const probe = document.createElement("div");
      // The palette uses its own solved shared fill. Resolve the token inside the palette so the browser reads the same
      // adaptive tint that its background uses, including any fallback for text on the terminal below it.
      probe.style.background = style.getPropertyValue("--overlay");
      element.append(probe);
      const fill = getComputedStyle(probe).backgroundColor;
      probe.remove();
      return { paletteMaterial: { background: style.backgroundColor, line: style.borderTopColor, shadow: style.boxShadow }, paletteFill: fill };
    });
    // Under load the glass can answer a little after the card settled (its fade then starts), and a read inside the 160 ms fade sees
    // the painted fill mid-way while the property already holds the end. The fill must match its formula once the fade is over, so
    // the pair is read again until it does (the nightly of 2026-11-21 failed on one such read, #567); a fill that never matches still fails.
    await expect.poll(async () => { const read = await readPalette(); return cssChannels(read.paletteMaterial.background).join() === cssChannels(read.paletteFill).join(); }, { timeout: 5_000 }).toBe(true);
    const { paletteMaterial, paletteFill } = await readPalette();
    expect(cssChannels(paletteMaterial.background)).toEqual(cssChannels(paletteFill));
    expect(cssChannels(paletteMaterial.background)[3]).toBeGreaterThanOrEqual(cssChannels(material.root)[3]);
    expect(cssChannels(paletteMaterial.line)).toEqual(cssChannels(material.rootLine));
    expect(paletteMaterial.shadow).toBe(sidebarMaterial.shadow);
    expect(paletteMaterial.shadow).not.toBe(material.layers[0]!.shadow);
    paths.push(await saveScreenshot(page, testInfo, `${prefix}-palette-open`));
    await page.keyboard.press("Escape");
  }
  return paths;
}

test("core screen themes, tree, RTT, mobile tray, and screenshots", async ({ browser, page }, testInfo) => {
  // This production matrix captures twelve views and can outlast Playwright's 30 s default under load.
  test.setTimeout(120_000);
  const context = page.context();
  const backdropWorkers: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname.endsWith("/backdrop.worker.js")) backdropWorkers.push(request.url());
  });
  await context.request.post("/__mock/reset");
  await context.request.post("/__mock/open-terminal");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?mock=1&theme=paper&bg=mesh");
  await waitForAttached(page);
  await expect(page.locator("#terminal-host").locator("xpath=..")).toHaveClass(/pane-card/);
  await expect(page.locator("#tree .bm-sec[data-id='current-host']")).toHaveAttribute("aria-label", DOUBLE_HOSTNAME);
  await expect(page.locator("#tree .bm-sec")).toHaveCount(1);
  await expect(page.locator("#tree .bm-leaf:not(:disabled)")).toHaveCount(1);
  await expect(page.locator("#tree .bm-leaf:disabled")).toHaveCount(0);
  await expect(page.locator(".tabs .tab")).toHaveCount(1);
  await expect(page.locator(".tabs .tab-add")).toBeVisible();
  await expect(page.locator("#tree")).not.toContainText(/static example|name unavailable|not available yet|not connected/i);
  await expect(page.locator(".tabs")).toBeVisible();
  expect(await page.locator("#terminal-host").locator("xpath=..").evaluate((element) => getComputedStyle(element).backdropFilter)).toBe("none");
  await expect(page.locator(".terminal-screen")).not.toContainText(/static example|STATIC|name unavailable|not available yet|not connected/i);
  await expect.poll(() => page.evaluate(() => getComputedStyle(document.querySelector(".backdrop")!).getPropertyValue("--mesh-image"))).toContain("blob:");
  await expect.poll(() => backdropWorkers.length).toBe(1);
  await page.waitForTimeout(2100);
  expect(backdropWorkers).toHaveLength(1);

  await page.locator("#sidebar-toggle").click();
  await expect(page.locator("#sidebar")).toBeVisible();
  // The tree draws a section again only when what it is drawn from changed (D427): clicking the session that is already
  // current draws nothing, so no branch plays its draw-on.
  await page.locator("#tree .bm-leaf[data-id='current-shell']").click();
  expect(await page.evaluate(() => [...document.querySelectorAll<SVGPathElement>("#tree .bm-lit")].flatMap((path) => path.getAnimations()).length)).toBe(0);
  // The draw-on plays when a pointer moves the selection. The test double has one host, so a copy of its section stands in for
  // a second one; it is selected from the keyboard (which never animates) and the pointer then picks the real session again.
  await page.evaluate(() => {
    const tree = document.querySelector<HTMLElement>("#tree")!;
    const other = tree.querySelector<HTMLElement>(".bm-sec")!.cloneNode(true) as HTMLElement;
    other.dataset.id = "core-screen-other";
    other.classList.remove("is-current");
    const leaf = other.querySelector<HTMLButtonElement>(".bm-leaf")!;
    leaf.dataset.id = "core-screen-other-shell";
    leaf.removeAttribute("aria-current");
    tree.append(other);
  });
  await page.locator("#tree .bm-leaf[data-id='core-screen-other-shell']").focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#tree .bm-sec[data-id='core-screen-other']")).toHaveClass(/is-current/);
  await page.locator("#tree .bm-leaf[data-id='current-shell']").click();
  const branchMotion = await page.evaluate(() => ({
    marker: Number.parseFloat(document.querySelector<HTMLElement>("#tree .bm-marker")!.style.transitionDuration),
    draw: document.querySelector<SVGPathElement>("#tree .bm-sec[data-id='current-host'] .bm-lit")!.getAnimations()
      .map((animation) => Number(animation.effect?.getTiming().duration)),
  }));
  expect(branchMotion.marker, "the marker glide must stay under the 300 ms motion cap").toBeLessThan(300);
  expect(branchMotion.draw).toContain(300);
  await page.locator("#tree .bm-sec[data-id='core-screen-other']").evaluate((section) => section.remove());
  await expect(page.locator("#tree")).not.toContainText(/static example|STATIC|name unavailable|not available yet|not connected/i);
  await page.keyboard.press("Escape");
  await expect(page.locator("#sidebar")).toBeHidden();

  await page.keyboard.press("Control+Shift+K");
  const palette = page.locator("#palette");
  await expect(palette).toBeVisible();
  await expect(palette).not.toContainText(/static example|STATIC|name unavailable|not available yet|not connected/i);
  await expect(palette.locator(".result:disabled")).toHaveCount(0);
  const paletteActions = await palette.locator(".result").evaluateAll((results) =>
    results.map((result) => (result as HTMLButtonElement).dataset.action ?? ""));
  expect(paletteActions.sort()).toEqual([
    "session:current", "host:current", "bg:mesh", "bg:soft", "bg:none", ...[1, 2, 3, 4].flatMap((n) => [`card:${n}`, `windows:${n}`]), ...Object.keys(THEMES).map((id) => `theme:${id}`), ...FONTS.map((font) => `font:${font.id}`),
  ].sort());
  // Keyboard opens instantly (#427, owner 2026-11-08): a key-triggered open has no transition at all. keyboard-instant.spec.ts samples the frames.
  expect(await palette.evaluate((element) => getComputedStyle(element).transitionDuration)).toBe("0s");
  const previousMesh = await page.evaluate(() => getComputedStyle(document.querySelector(".backdrop")!).getPropertyValue("--mesh-image"));
  await page.locator("#palette-input").fill("dracula");
  await expect(page.getByRole("option", { name: /Dracula/ })).toBeVisible();
  await page.keyboard.press("Enter");
  await expect(page.locator("#terminal-screen")).toHaveAttribute("data-theme", "dracula");
  await expect.poll(() => page.evaluate(() => getComputedStyle(document.querySelector(".backdrop")!).getPropertyValue("--mesh-image"))).not.toBe(previousMesh);
  expect(backdropWorkers).toHaveLength(1);

  await page.keyboard.press("Control+Shift+K");
  await page.locator("#palette-input").fill("background: plain");
  await page.keyboard.press("Enter");
  await expect(page.locator("#terminal-screen")).toHaveAttribute("data-bg", "none");
  await expect.poll(() => page.locator("#rtt").textContent()).toMatch(/^\d+ ms$/);

  const screenshotPaths = await screenshotMatrix(page, testInfo, 1440, 900);
  const mobileContext = await browser.newContext({
    baseURL: new URL(page.url()).origin,
    viewport: { width: 393, height: 852 },
    deviceScaleFactor: 1,
    isMobile: true,
    hasTouch: true,
  });
  try {
    await mobileContext.request.post("/__mock/open-terminal");
    const mobilePage = await mobileContext.newPage();
    await mobilePage.goto("/?theme=paper&bg=mesh");
    await waitForAttached(mobilePage);
    await expect(mobilePage.locator("#keybar")).toBeVisible();
    // The key row exists only while a terminal has input focus (a phone needs a tap for that).
    await mobilePage.locator(".terminal-host").first().tap();
    // The product screen is the canvas: on a phone the top bar keeps only the "+" (a new window) beside the pill.
    await expect(mobilePage.locator(".tabs .tab-add")).toBeVisible();
    for (const desktopOnly of [".tabs .cl-snap"]) await expect(mobilePage.locator(desktopOnly)).toBeHidden();
    const controls = await mobilePage.locator("#sidebar-toggle, #capsule, #keybar button:not([hidden])").evaluateAll((items) => items.map((item) => {
      const rect = item.getBoundingClientRect();
      return { width: rect.width, height: rect.height };
    }));
    expect(controls.every((rect) => rect.width >= 44 && rect.height >= 44)).toBe(true);
    await expect(mobilePage.locator(".dpad[data-tip-off]")).toHaveCount(1);
    screenshotPaths.push(...await screenshotMatrix(mobilePage, testInfo, 393, 852));
  } finally {
    await mobileContext.close();
  }

  expect(screenshotPaths).toHaveLength(12);
  console.log(`Core-screen screenshots (production build):\n${screenshotPaths.join("\n")}`);
});

test("the UI stays monospace and a URL font preview never becomes a preference", async ({ browser, page }, testInfo) => {
  test.setTimeout(180_000);
  await page.context().request.post("/__mock/reset");
  await page.context().request.post("/__mock/open-terminal");

  const captures = new Map<string, string>();
  const sizes = [
    { width: 1440, height: 900 },
    { width: 393, height: 852 },
  ];

  async function capture(pageToUse: Page, width: number, height: number, state: "sidebar-open" | "palette-open"): Promise<void> {
    await pageToUse.setViewportSize({ width, height });
    await pageToUse.goto("/?mock=1&theme=ink&bg=none&ui=mono");
    await waitForAttached(pageToUse);
    await expect(pageToUse.locator("html")).toHaveAttribute("data-ui-font", "mono");
    const typography = await pageToUse.evaluate((mono) => {
      const selected = document.documentElement.dataset.uiFont === "mono" ? mono : "Geist Sans";
      const stage = document.querySelector<HTMLElement>("#terminal-screen")!;
      return {
        family: getComputedStyle(stage).fontFamily,
        // A face of that family is declared and has loaded. `document.fonts.check` alone also says true when no face matches.
        selectedFaceLoaded: [...document.fonts].some((face) => face.family.replaceAll('"', "") === selected && face.status === "loaded")
          && document.fonts.check(`450 13px "${selected}"`),
        stored: localStorage.getItem("tracer.ui-font"),
      };
    }, MONO_FAMILY);
    expect(typography.family).toContain(MONO_FAMILY);
    expect(typography.selectedFaceLoaded).toBe(true);
    expect(typography.stored).toBeNull();

    if (width === 393) {
      await expect(pageToUse.locator(".tabs")).toBeHidden();
      const mobileLayout = await pageToUse.evaluate(() => {
        const capsule = document.querySelector<HTMLElement>("#capsule")!;
        const capsuleRect = capsule.getBoundingClientRect();
        const host = document.querySelector<HTMLElement>(".capsule-host")!;
        const children = [...capsule.children].map((child) => {
          const rect = child.getBoundingClientRect();
          return { left: rect.left, right: rect.right, width: rect.width };
        }).filter((rect) => rect.width > 0);
        const controls = [...document.querySelectorAll<HTMLElement>("#sidebar-toggle, #capsule, #keybar button:not([hidden])")]
          .map((element) => {
            const rect = element.getBoundingClientRect();
            return { width: rect.width, height: rect.height };
          });
        return {
          capsule: { left: capsuleRect.left, right: capsuleRect.right, width: capsuleRect.width, height: capsuleRect.height },
          hostOverflowMode: getComputedStyle(host).textOverflow,
          hostWhiteSpace: getComputedStyle(host).whiteSpace,
          children,
          controls,
        };
      });
      expect(mobileLayout.capsule.left).toBeGreaterThanOrEqual(0);
      expect(mobileLayout.capsule.right).toBeLessThanOrEqual(393);
      expect(mobileLayout.capsule.height).toBe(44);
      expect(mobileLayout.children.every((item, index, all) => index === 0 || all[index - 1]!.right <= item.left + 1)).toBe(true);
      expect(mobileLayout.hostOverflowMode).toBe("ellipsis");
      expect(mobileLayout.hostWhiteSpace).toBe("nowrap");
      expect(mobileLayout.controls.every((rect) => rect.width >= 44 && rect.height >= 44)).toBe(true);
    } else {
      const desktopTabs = await pageToUse.locator(".tabs").boundingBox();
      expect(desktopTabs).not.toBeNull();
      expect(desktopTabs!.x + desktopTabs!.width).toBeLessThanOrEqual(width);
    }

    if (state === "sidebar-open") {
      await pageToUse.locator("#sidebar-toggle").click();
      await expect(pageToUse.locator("#sidebar")).toBeVisible();
    } else {
      await pageToUse.keyboard.press("Control+Shift+K");
      await expect(pageToUse.getByRole("dialog", { name: "Go to anything" })).toBeVisible();
    }
    const name = `ui-${width}x${height}-${state}`;
    captures.set(name, await saveScreenshot(pageToUse, testInfo, name));
  }

  for (const size of sizes) {
    if (size.width === 393) {
      const mobileContext = await browser.newContext({
        baseURL: new URL(page.url()).origin,
        viewport: { width: size.width, height: size.height },
        deviceScaleFactor: 1,
        isMobile: true,
        hasTouch: true,
      });
      try {
        await mobileContext.request.post("/__mock/open-terminal");
        const mobilePage = await mobileContext.newPage();
        await capture(mobilePage, size.width, size.height, "sidebar-open");
        await mobilePage.keyboard.press("Escape");
        await capture(mobilePage, size.width, size.height, "palette-open");
        await mobilePage.keyboard.press("Escape");
      } finally {
        await mobileContext.close();
      }
    } else {
      await capture(page, size.width, size.height, "sidebar-open");
      await page.keyboard.press("Escape");
      await capture(page, size.width, size.height, "palette-open");
      await page.keyboard.press("Escape");
    }
  }

  // Opening the phone fixture replaced the test double's active sign-in. Restore the desktop session before
  // checking its page-only font previews and wait for the signed-in core to mount on each navigation.
  expect((await page.context().request.post("/__mock/open-terminal")).ok()).toBe(true);
  await page.goto("/?mock=1&theme=ink&bg=none&ui=mono");
  await waitForAttached(page);
  await expect(page.locator("html")).toHaveAttribute("data-ui-font", "mono");
  expect(await page.evaluate(() => localStorage.getItem("tracer.ui-font"))).toBeNull();
  await page.goto("/?mock=1&theme=ink&bg=none");
  await waitForAttached(page);
  await expect(page.locator("html")).toHaveAttribute("data-ui-font", "mono");
  expect(await page.evaluate(() => localStorage.getItem("tracer.ui-font"))).toBeNull();
  await page.goto("/?mock=1&theme=ink&bg=none&ui=sans");
  await waitForAttached(page);
  await expect(page.locator("html")).toHaveAttribute("data-ui-font", "sans");
  expect(await page.evaluate(() => localStorage.getItem("tracer.ui-font"))).toBeNull();

  const storedPreferenceContext = await browser.newContext({ baseURL: new URL(page.url()).origin });
  try {
    await storedPreferenceContext.addInitScript(() => localStorage.setItem("tracer.ui-font", "sans"));
    await storedPreferenceContext.request.post("/__mock/open-terminal");
    const storedPreferencePage = await storedPreferenceContext.newPage();
    await storedPreferencePage.goto("/?mock=1&theme=ink&bg=none");
    await waitForAttached(storedPreferencePage);
    await expect(storedPreferencePage.locator("html")).toHaveAttribute("data-ui-font", "mono");
    const storedFamily = await storedPreferencePage.locator("#terminal-screen").evaluate((stage) => getComputedStyle(stage).fontFamily);
    expect(storedFamily).toContain(MONO_FAMILY);
  } finally {
    await storedPreferenceContext.close();
  }

  // Blocked storage must not stop a URL-selected face from rendering.
  const blockedStorageContext = await browser.newContext({ baseURL: new URL(page.url()).origin });
  try {
    await blockedStorageContext.addInitScript(() => {
      Object.defineProperty(window, "localStorage", {
        configurable: true,
        get: () => { throw new DOMException("Storage is disabled", "SecurityError"); },
      });
    });
    await blockedStorageContext.request.post("/__mock/open-terminal");
    const blockedStoragePage = await blockedStorageContext.newPage();
    await blockedStoragePage.goto("/?mock=1&theme=ink&bg=none&ui=mono");
    await waitForAttached(blockedStoragePage);
    await expect(blockedStoragePage.locator("html")).toHaveAttribute("data-ui-font", "mono");
    const blockedFamily = await blockedStoragePage.locator("#terminal-screen").evaluate((stage) => getComputedStyle(stage).fontFamily);
    expect(blockedFamily).toContain(MONO_FAMILY);
  } finally {
    await blockedStorageContext.close();
  }

  expect(captures.size).toBe(4);
});
