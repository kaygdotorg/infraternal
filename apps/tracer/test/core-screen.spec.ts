/** Exercises the authenticated core screen and saves the requested production-build views. */
import { tracerEvidencePath } from "./evidence-path";
import { mkdir } from "node:fs/promises";
import { DOUBLE_HOSTNAME } from "./double-hostname";
import { resolve } from "node:path";
import { expect, test, type Locator, type Page, type TestInfo } from "playwright/test";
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

test("curated overlay materials preserve foreground contrast in every theme", () => {
  for (const theme of Object.values(THEMES)) {
    const surface = overlayMaterial(theme).surface;
    expect(contrastRatio(theme.fg, surface), `${theme.name} fg on overlay`).toBeGreaterThanOrEqual(7);
    expect(contrastRatio(theme.fg2, surface), `${theme.name} fg-2 on overlay`).toBeGreaterThanOrEqual(4.5);
  }
});

/** The two themes the app shell's screenshots and materials are checked in: one light, one dark. */
const MATRIX_THEMES = ["paper", "ink"] as const;

/**
 * Opens the app shell, which every signed-in page without `?mock=1` mounts (#691), and opens the test double's session from the
 * Console list, the way a person does. Then it waits until that terminal's own connection indicator says the link is up. The shell
 * has no page-wide "connected" flag: `#terminal-screen[data-connected]` is reported only when a terminal stream attaches on the
 * single-terminal screen, while the shell reports each terminal's link on its window (`.ui-window-conn[data-state]`,
 * packages/ui/src/connection-indicator.ts). Returns the attached terminal's window.
 */
async function openShellTerminal(page: Page, theme: (typeof MATRIX_THEMES)[number], phone: boolean): Promise<Locator> {
  await page.goto(`/?theme=${theme}&bg=mesh`);
  await expect(page.locator(".sh-root")).toBeVisible({ timeout: 30_000 });
  const session = page.locator(".sh-root .sh-body").getByRole("option", { name: /^shell/ }).first();
  if (phone) await session.tap(); else await session.click();
  const window = page.locator(".ui-window[data-interactive]:visible").last();
  const link = window.locator(".ui-window-conn");
  await expect(link).toHaveAttribute("data-state", /^(connected|slow)$/, { timeout: 30_000 });
  // The round trip the single-terminal screen showed as "#rtt" is the indicator's own words here ("Connected, 295 ms").
  await expect(link).toHaveAttribute("aria-label", /\d+ ms/);
  return window;
}

/** Picks `theme` through the palette's own row (desktop: the shortcut; phone: the dock's Search), as D352 wants a real action. */
async function pickTheme(page: Page, theme: (typeof MATRIX_THEMES)[number], phone: boolean): Promise<void> {
  if (phone) await page.locator(".sh-dock").getByRole("button", { name: "Search" }).tap();
  else await page.keyboard.press("Control+Shift+K");
  await expect(page.getByRole("dialog", { name: "Go to anything" })).toBeVisible();
  await page.locator("#palette-input").fill(THEMES[theme]!.name);
  // The first search loads the search worker on demand, so the row is waited for, not read at once.
  const row = page.locator(`#palette-results [data-action="theme:${theme}"]`);
  if (phone) await row.tap(); else await row.click();
  await expect(page.locator("#terminal-screen")).toHaveAttribute("data-theme", theme);
  await expect(page.getByRole("dialog", { name: "Go to anything" })).toBeHidden();
}

/**
 * The colour a person sees where `colors` are painted, in order, over an opaque `under`, as `#rrggbb`. Computed styles keep each
 * colour in its own space (`oklab(...)`, `color(srgb ...)`, `rgba(...)`), so a 1 px canvas composites them into one comparable value.
 * A colour the canvas does not parse would leave the previous fill and compare equal by accident, so that throws instead.
 */
async function flatColors(page: Page, under: string, colors: string[]): Promise<string> {
  return page.evaluate(({ under, colors }) => {
    const context = Object.assign(document.createElement("canvas"), { width: 1, height: 1 }).getContext("2d", { willReadFrequently: true })!;
    for (const color of [under, ...colors]) {
      context.fillStyle = "#010203";
      context.fillStyle = color;
      if (context.fillStyle === "#010203" && color !== "#010203") throw new Error(`the canvas did not parse ${color}`);
      context.fillRect(0, 0, 1, 1);
    }
    const [r, g, b] = context.getImageData(0, 0, 1, 1).data;
    return `#${[r!, g!, b!].map((channel) => channel.toString(16).padStart(2, "0")).join("")}`;
  }, { under, colors });
}

/** The fill, line and shadow of the first visible match of each selector, and the `--overlay` tint it reads. */
async function materials(page: Page, selectors: string[]): Promise<{ selector: string; background: string; line: string; shadow: string; overlay: string }[]> {
  return page.evaluate((selectors) => selectors.map((selector) => {
    const element = [...document.querySelectorAll<HTMLElement>(selector)].find((candidate) => candidate.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && candidate.getBoundingClientRect().width > 0);
    if (!element) throw new Error(`no visible ${selector}`);
    const style = getComputedStyle(element);
    // Custom properties keep their color-mix expressions; resolve the tint in the element's own colour context.
    const probe = document.createElement("div");
    probe.style.background = style.getPropertyValue("--overlay");
    element.append(probe);
    const overlay = getComputedStyle(probe).backgroundColor;
    probe.remove();
    return { selector, background: style.backgroundColor, line: style.borderTopColor, shadow: style.boxShadow, overlay };
  }), selectors);
}

/** Reads the palette's fill with the tint its own `--overlay` resolves to, in one go (see the settle note where it is used). */
function readPalette(page: Page): Promise<{ background: string; line: string; shadow: string; fill: string }> {
  return page.locator("#palette").evaluate((element) => {
    const style = getComputedStyle(element);
    const probe = document.createElement("div");
    // The palette uses its own solved shared fill. Resolve the token inside the palette so the browser reads the same
    // adaptive tint that its background uses, including any fallback for text on the terminal below it.
    probe.style.background = style.getPropertyValue("--overlay");
    element.append(probe);
    const fill = getComputedStyle(probe).backgroundColor;
    probe.remove();
    return { background: style.backgroundColor, line: style.borderTopColor, shadow: style.boxShadow, fill };
  });
}

/**
 * Opens the palette and checks it is the large floating surface: its fill is exactly its own tint, at least as opaque as the small
 * controls' tint, with the shared overlay line and a shadow of its own (never a small control's). Saves its screenshot.
 */
async function checkPalette(page: Page, testInfo: TestInfo, prefix: string, phone: boolean, small: { overlay: string; shadow: string }, line: string): Promise<string> {
  if (phone) await page.locator(".sh-dock").getByRole("button", { name: "Search" }).tap();
  else await page.keyboard.press("Control+Shift+K");
  await expect(page.getByRole("dialog", { name: "Go to anything" })).toBeVisible();
  // The shell's palette lists its rows once its search has answered (it shows "Searching…" until then), so the capture shows them.
  await expect(page.locator("#palette-results [role=\"option\"]").first()).toBeVisible({ timeout: 15_000 });
  // The glass answers some tens of milliseconds after the palette opens (the floor first, then what it read under the card)
  // and cross-fades to it for 160 ms, during which the painted fill is not the tint. Wait for it to settle; under load it can
  // still answer a little after that, so the pair is read again until it matches (#567). A fill that never matches still fails.
  await settled(page, "#palette");
  await expect.poll(async () => { const read = await readPalette(page); return cssChannels(read.background).join() === cssChannels(read.fill).join(); }, { timeout: 5_000 }).toBe(true);
  const palette = await readPalette(page);
  expect(cssChannels(palette.background)[3]).toBeGreaterThanOrEqual(cssChannels(small.overlay)[3]);
  expect(cssChannels(palette.line)).toEqual(cssChannels(line));
  expect(palette.shadow).not.toBe("none");
  expect(palette.shadow).not.toBe(small.shadow);
  const box = (await page.locator("#palette").boundingBox())!;
  const viewport = page.viewportSize()!;
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(viewport.width);
  const path = await saveScreenshot(page, testInfo, `${prefix}-palette-open`);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Go to anything" })).toBeHidden();
  return path;
}

/** Checks that the active theme's text reads on a floating surface: 7:1 for body text and 4.5:1 for secondary text. */
async function checkContrast(page: Page, theme: (typeof MATRIX_THEMES)[number], label: string, fill: string): Promise<void> {
  const active = THEMES[theme]!;
  const surface = await flatColors(page, active.bg, [fill]);
  expect(contrastRatio(active.fg, surface), `${active.name} fg on ${label}`).toBeGreaterThanOrEqual(7);
  expect(contrastRatio(active.fg2, surface), `${active.name} fg-2 on ${label}`).toBeGreaterThanOrEqual(4.5);
}

/**
 * The desktop app shell (1440 x 900) in the paper and ink themes, with a terminal attached: the small floating controls share one
 * material, the sidebar takes the windows' solved tint (D365, #323), the palette is the large floating surface, and the sidebar
 * hides and comes back. Saves three screenshots per theme and returns their paths.
 */
async function desktopMatrix(page: Page, testInfo: TestInfo): Promise<string[]> {
  const paths: string[] = [];
  await page.setViewportSize({ width: 1440, height: 900 });
  for (const theme of MATRIX_THEMES) {
    const window = await openShellTerminal(page, theme, false);
    await pickTheme(page, theme, false);
    await page.mouse.move(720, 450);
    // D322's theme background can use a CSS gradient directly; a raster worker URL is an implementation detail.
    await expect.poll(() => page.evaluate(() => getComputedStyle(document.querySelector(".backdrop")!).backgroundImage)).toMatch(/gradient\(|url\(/);

    // The small floating controls (the sidebar's account and Search pills, and the window's action group) are one material:
    // the shared `--overlay` tint and the shared overlay line. The two pills float over the page and share one shadow; the
    // action group sits inside its window's head, so it casts none.
    const [user, search, actions] = await materials(page, [".ui-sidebar-user", ".ui-sidebar-settings", ".sh-column > .ui-window[data-interactive] .ui-window-actions:not(:empty)"]);
    const rootLine = await page.evaluate(() => {
      const probe = document.createElement("div");
      probe.style.background = getComputedStyle(document.documentElement).getPropertyValue("--overlay-line");
      document.body.append(probe);
      const line = getComputedStyle(probe).backgroundColor;
      probe.remove();
      return line;
    });
    for (const layer of [user!, search!, actions!]) {
      expect(cssChannels(layer.background), `${theme} ${layer.selector} surface`).toEqual(cssChannels(user!.overlay));
      expect(cssChannels(layer.line), `${theme} ${layer.selector} line`).toEqual(cssChannels(rootLine));
    }
    expect(search!.shadow, `${theme} the floating pills share one shadow`).toBe(user!.shadow);
    expect(user!.shadow).not.toBe("none");
    await checkContrast(page, theme, "the floating pills", user!.overlay);

    // The sidebar is filled with the windows' solved tint, so its text takes the windows' solved colours (D365, #323).
    const surfaces = await page.evaluate(() => {
      const sidebar = getComputedStyle(document.querySelector(".sh-sidebar")!);
      const window = getComputedStyle(document.querySelector(".sh-column > .ui-window[data-interactive]")!);
      return { sidebar: sidebar.backgroundColor, sidebarFg: sidebar.getPropertyValue("--fg").trim(), window: window.backgroundColor, windowFg: window.getPropertyValue("--fg").trim() };
    });
    // Over black and over white, so both the colour and its opacity count (over the page colour a tint of `--bg` always reads as `--bg`).
    for (const under of ["#000000", "#ffffff"]) {
      expect(await flatColors(page, under, [surfaces.sidebar]), `${theme} sidebar tint over ${under}`).toBe(await flatColors(page, under, [surfaces.window]));
    }
    expect(surfaces.sidebarFg).toBe(surfaces.windowFg);
    await expect(window.locator(".terminal-host canvas").first()).toBeVisible();
    const hideStroke = await page.locator(".sh-sidebar-close svg").evaluate((svg) => getComputedStyle(svg).stroke);
    expect(hideStroke).not.toBe("none");

    const prefix = `tracer-shell-1440x900-${theme}`;
    paths.push(await saveScreenshot(page, testInfo, `${prefix}-sidebar-open`));
    await page.locator(".sh-sidebar-close").click();
    await expect(page.locator(".sh-root[data-sidebar-closed]")).toHaveCount(1);
    paths.push(await saveScreenshot(page, testInfo, `${prefix}-sidebar-closed`));
    await page.locator(".sh-sidebar-open").click();
    await expect(page.locator(".sh-root[data-sidebar-closed]")).toHaveCount(0);
    paths.push(await checkPalette(page, testInfo, prefix, false, { overlay: user!.overlay, shadow: user!.shadow }, rootLine));
  }
  return paths;
}

/** The phone's hit-testable controls in `scope`: their label and box, for the 44 px tap target rule. */
async function tapTargets(page: Page, scope: string): Promise<{ label: string; width: number; height: number }[]> {
  return page.evaluate((scope) => [...document.querySelectorAll<HTMLElement>(`${scope} button, ${scope} [role="option"]`)]
    .filter((element) => {
      const rect = element.getBoundingClientRect();
      if (rect.width === 0 || !element.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
      // Only what a finger reaches: the topmost thing at the control's centre is the control or inside it.
      const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
      return hit !== null && element.contains(hit);
    })
    .map((element) => {
      const rect = element.getBoundingClientRect();
      return { label: element.getAttribute("aria-label") ?? element.textContent?.trim() ?? "", width: Math.round(rect.width), height: Math.round(rect.height) };
    }), scope);
}

/**
 * The app shell on an iPhone-sized screen (390 x 844, touch) in the paper and ink themes, with a terminal attached. It keeps the
 * intent of the old phone tray checks on the shell's own controls (docs/design/taste/phone.md): the dock's floating controls share
 * one material, every control a finger can reach is at least 44 px, nothing overflows sideways, the window's desktop-only actions
 * are not on the phone, a tap gives the terminal input focus, and the sidebar slides over with the page's own colour. Saves three
 * screenshots per theme and returns their paths.
 */
async function phoneMatrix(page: Page, testInfo: TestInfo): Promise<string[]> {
  const paths: string[] = [];
  for (const theme of MATRIX_THEMES) {
    const window = await openShellTerminal(page, theme, true);
    await pickTheme(page, theme, true);

    const dock = await materials(page, [".sh-dock .sh-section-button", ".sh-dock .sh-accessory", ".sh-dock .sh-search-button"]);
    for (const layer of dock) {
      expect(layer.background, `${theme} ${layer.selector} surface`).toBe(dock[0]!.background);
      expect(layer.line, `${theme} ${layer.selector} line`).toBe(dock[0]!.line);
      expect(layer.shadow, `${theme} ${layer.selector} shadow`).toBe(dock[0]!.shadow);
    }
    await checkContrast(page, theme, "the dock", dock[0]!.background);
    const layout = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      dock: [...document.querySelectorAll<HTMLElement>(".sh-dock .sh-float")].map((element) => {
        const rect = element.getBoundingClientRect();
        return { left: rect.left, right: rect.right };
      }),
    }));
    expect(layout.scrollWidth, "nothing overflows sideways").toBeLessThanOrEqual(390);
    expect(layout.dock.length).toBe(3);
    expect(layout.dock.every((rect) => rect.left >= 0 && rect.right <= 390)).toBe(true);
    const targets = await tapTargets(page, ".sh-root");
    expect(targets.length).toBeGreaterThan(0);
    for (const target of targets) {
      expect(target.width, `${target.label} is a 44 px tap target`).toBeGreaterThanOrEqual(44);
      expect(target.height, `${target.label} is a 44 px tap target`).toBeGreaterThanOrEqual(44);
    }
    // A phone window has no head: its desktop actions are not on the phone (only ways to move are in the strip, phone.md).
    for (const desktopOnly of ["Split down", "Maximise"]) await expect(page.getByRole("button", { name: desktopOnly, exact: true }).filter({ visible: true })).toHaveCount(0);
    // The key row exists only while a terminal has input focus (phone.md), so a tap on the terminal must give it that focus.
    await window.locator(".terminal-host").first().tap();
    await expect.poll(() => page.evaluate(() => {
      const focused = document.activeElement;
      return focused instanceof HTMLTextAreaElement && focused.closest(".ui-window[data-interactive]") !== null;
    })).toBe(true);

    const prefix = `tracer-shell-390x844-${theme}`;
    paths.push(await saveScreenshot(page, testInfo, `${prefix}-sidebar-closed`));
    await page.locator(".sh-dock").getByRole("button", { name: "Show sidebar" }).tap();
    await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
    // The slide-over is done when the page has moved 73 % aside (D487); its slide has no completion event.
    await expect.poll(() => page.locator(".sh-main").evaluate((element) => Math.round(element.getBoundingClientRect().left))).toBe(Math.round(390 * 0.73));
    // The drawer is drawn on the page's own colour, solid (shell.css), not on a tint over the backdrop.
    const drawer = await page.locator(".sh-sidebar").evaluate((element) => getComputedStyle(element).backgroundColor);
    // Solid: it reads as the page colour over black and over white alike.
    for (const under of ["#000000", "#ffffff"]) expect(await flatColors(page, under, [drawer]), `${theme} drawer colour over ${under}`).toBe(THEMES[theme]!.bg.toLowerCase());
    for (const target of await tapTargets(page, ".sh-sidebar")) {
      expect(target.height, `${target.label} is a 44 px tap target`).toBeGreaterThanOrEqual(44);
    }
    paths.push(await saveScreenshot(page, testInfo, `${prefix}-sidebar-open`));
    await page.locator(".sh-sidebar").getByRole("button", { name: "Hide sidebar" }).tap();
    await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(0);
    const [search] = await materials(page, [".sh-dock .sh-search-button"]);
    const rootLine = await page.evaluate(() => {
      const probe = document.createElement("div");
      probe.style.background = getComputedStyle(document.documentElement).getPropertyValue("--overlay-line");
      document.body.append(probe);
      const line = getComputedStyle(probe).backgroundColor;
      probe.remove();
      return line;
    });
    const [pill] = await materials(page, [".ui-sidebar-user"]).catch(() => [undefined]);
    paths.push(await checkPalette(page, testInfo, prefix, true, { overlay: pill?.overlay ?? search!.overlay, shadow: search!.shadow }, rootLine));
  }
  return paths;
}

/**
 * On the phone, the shell's way to a new terminal is the Console list's "New terminal" row (the window bar's + is only for pages
 * whose add action is a login or a vault, phone.md). From an open terminal it is one step back in the strip; the row must be whole,
 * a 44 px target above the dock, and a tap must open a terminal whose link comes up.
 */
async function phoneNewTerminal(page: Page): Promise<void> {
  await page.locator(".sh-dock").getByRole("button", { name: "Previous window" }).tap();
  const add = page.locator(".sh-root .sh-body").getByRole("option", { name: "New terminal", exact: true }).filter({ visible: true }).first();
  await expect(page.locator(".sh-dock-pill")).toHaveAttribute("aria-label", /^Console,/);
  // The strip scrolls to the window it steps to; the row is reachable once it is wholly on screen.
  await expect(add).toBeInViewport({ ratio: 1 });
  const box = (await add.boundingBox())!;
  const dockTop = await page.locator(".sh-dock").evaluate((element) => element.getBoundingClientRect().top);
  expect(box.height).toBeGreaterThanOrEqual(44);
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(390);
  expect(box.y + box.height, "the row is above the dock").toBeLessThanOrEqual(dockTop);
  const before = await page.locator(".ui-window[data-interactive]").count();
  await add.tap();
  await expect(page.locator(".ui-window[data-interactive]")).toHaveCount(before + 1);
  await expect(page.locator(".ui-window[data-interactive]:visible").last().locator(".ui-window-conn")).toHaveAttribute("data-state", /^(connected|slow)$/, { timeout: 30_000 });
}

test("core screen themes, tree, RTT, mobile tray, and screenshots", async ({ browser, page }, testInfo) => {
  // This production matrix captures twelve views on two screens and can outlast Playwright's 30 s default under load.
  test.setTimeout(240_000);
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

  const screenshotPaths = await desktopMatrix(page, testInfo);
  const mobileContext = await browser.newContext({
    baseURL: new URL(page.url()).origin,
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 1,
    isMobile: true,
    hasTouch: true,
  });
  try {
    await mobileContext.request.post("/__mock/open-terminal");
    const mobilePage = await mobileContext.newPage();
    screenshotPaths.push(...await phoneMatrix(mobilePage, testInfo));
    await phoneNewTerminal(mobilePage);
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
