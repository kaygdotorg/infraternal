// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The figures of the user docs (#302): which screen of the product each picture shows, how to get the product there, and which
 * part of the screen is the picture. `capture.ts` runs every entry, in ink and paper, at the desktop and the phone size, against a
 * production build of the mock world with the demo dataset (docs-dataset.ts); the files it writes are what the pages show.
 *
 * Adding a figure: add an entry here, then write `![alt](figure:name "caption")` in a page. Nothing else. Changing the product's
 * look: run `bun run docs:figures` again, and the pictures follow.
 *
 * Every entry reaches its state through the product's own UI (clicks, keys), the way a person would. A state that cannot be reached
 * that way does not belong in a figure.
 */
import { expect, type Locator, type Page } from "playwright/test";
import { docsShellHosts } from "../test/docs-fixtures";

/** The colour scheme of a picture: dark ("ink") or light ("paper"). */
export type Scheme = "ink" | "paper";
/** The screen size of a picture: a wide window or a phone. */
export type SizeName = "desktop" | "phone";

/** A capture size: the browser window, and how sharp the pictures are (desktop 2x, phone 3x). */
export interface CaptureSize { width: number; height: number; scale: number; touch: boolean }
/** The capture settings for each size name. */
export const SIZES: Record<SizeName, CaptureSize> = {
  desktop: { width: 1440, height: 900, scale: 2, touch: false },
  phone: { width: 393, height: 852, scale: 3, touch: true },
};

/** What a figure shows of the screen: the whole window, or the box of an element with some air around it (CSS px). */
export type Crop = { whole: true } | { around: (page: Page) => Locator; air: number; minWidth?: number };

/** The steps of a clip: what a person does from the prepared state, each followed by a pause long enough to read the result. */
export type Flow = (page: Page, pause: (ms: number) => Promise<void>) => Promise<void>;

/** One figure: its `name` (used in `figure:<name>` in a page), how to open and prepare the product, what part of the screen to keep, and optionally a clip. */
export interface Figure {
  name: string;
  /** The page to open (the same address the product's own mockups use, plus the scheme). */
  address(scheme: Scheme, size: SizeName): string;
  /** Requests the startup-switch fixture before opening the shell. */
  startupDemo?: boolean;
  /** The window size for this figure at this size name; a clip's window is its picture, so a clip figure sets its own. */
  viewport?: Partial<Record<SizeName, { width: number; height: number }>>;
  /** Gets the product into the state the picture shows. */
  prepare(page: Page, size: SizeName): Promise<void>;
  crop: Partial<Record<SizeName, Crop>> | Crop;
  /** When present the figure also has a clip: this flow is played from the prepared state and recorded. */
  clip?: Flow;
}

/** The text of the startup question the multiplexer figure waits for. */
const QUESTION = "tmux started automatically. Would you like to switch to the Infraternal Multiplexer instead?";
/** The answer button named `name` in the startup question toast. */
const choice = (page: Page, name: string): Locator => page.locator(".ui-toast-icons").getByRole("button", { name, exact: true });
/** Opens Console over the signed-in docs test double. */
const consoleAddress = (scheme: Scheme): string => `/?mock=1&proto=product&fresh=1&theme=${scheme}#/console`;

/** The inventory group for one of the example machines. */
const host = (page: Page, name: string): Locator => page.getByRole("group", { name, exact: true });

/** Opens a live terminal from Console and waits for the shell to adopt its session address. */
async function openTerminal(page: Page, name: string): Promise<void> {
  await host(page, name).getByRole("option", { name: "New terminal", exact: true }).click();
  await expect(page).toHaveURL(/#\/console\/terminal\//);
  await expect(page.locator(".sh-root [data-interactive][aria-current] .terminal-host")).toBeVisible();
}

/** Opens Add hosts from the product command palette. */
async function openAddHosts(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Search", exact: true }).filter({ visible: true }).first().click();
  await page.getByRole("searchbox").fill("Add hosts");
  await page.getByRole("option", { name: "Add hosts", exact: true }).click();
}

/** The wizard controls and terminal windows are reached through the shell on both sizes. */
export const FIGURES: Figure[] = [
  {
    name: "multiplexer-switch",
    address: consoleAddress,
    startupDemo: true,
    viewport: { desktop: { width: 900, height: 520 } },
    async prepare(page) {
      await openTerminal(page, "home-server");
      await expect(page.locator(".ui-toast-message")).toHaveText(QUESTION, { timeout: 20_000 });
    },
    crop: { whole: true },
    async clip(page, pause) {
      await pause(1600);
      await choice(page, "Switch to the Infraternal Multiplexer").click();
      await expect(page.locator(".ui-confirm-tip")).toBeVisible();
      await pause(2400);
      await page.locator(".ui-confirm-yes").click();
      await expect(page.locator(".ui-toast-message")).toContainText("Switched.");
      await pause(2200);
      await page.getByRole("button", { name: "Restore .zshrc", exact: true }).click();
      await expect(page.locator(".ui-toast-message")).toContainText("restored");
      await pause(1800);
    },
  },
  {
    name: "sessions-windows",
    address: consoleAddress,
    async prepare(page, size) {
      await expect(await page.request.post("/__mock/remote-hosts", { data: { hosts: docsShellHosts } })).toBeOK();
      await expect(host(page, "home-server")).toBeVisible();
      await expect(host(page, "raspberry-pi")).toBeVisible();
      // A phone shows one window at a time. Keep the inventory visible so it shows the machine choices.
      if (size === "phone") return;
      for (const name of ["home-server", "media-server", "raspberry-pi"]) await openTerminal(page, name);
      await expect(page.locator(".sh-root .sh-column .terminal-host")).toHaveCount(3);
    },
    crop: { whole: true },
  },
  {
    name: "account-card",
    address: (scheme) => `/?mock=1&proto=product&fresh=1&theme=${scheme}#/settings/you/passkeys`,
    async prepare(page) {
      const settings = page.locator(".sh-root");
      await expect(settings.getByRole("heading", { name: "Passkeys", exact: true })).toBeVisible();
      await expect(settings.getByText("2 set up", { exact: true })).toBeVisible();
    },
    crop: { around: (page) => page.locator(".sh-root [aria-current][data-window-id]"), air: 12 },
  },
  {
    name: "add-machine",
    address: consoleAddress,
    viewport: { desktop: { width: 900, height: 700 } },
    async prepare(page) {
      await openAddHosts(page);
      await expect(page.locator(".ah-page[data-page='discovery']")).toBeVisible();
      await expect(page.locator(".ah-row[data-host='raspberry-pi']")).toBeVisible();
    },
    crop: { whole: true },
    async clip(page, pause) {
      await pause(1400);
      await page.locator(".ah-row[data-host='raspberry-pi']").click();
      await pause(1200);
      await page.getByRole("button", { name: "Continue", exact: true }).click();
      await page.getByRole("button", { name: "Install as user", exact: true }).click();
      await expect(page.locator(".ah-stage-row").first()).toBeVisible({ timeout: 40_000 });
      await expect(page.locator(".sh-root [data-interactive][aria-current] .terminal-host")).toBeVisible({ timeout: 40_000 });
      await pause(1800);
    },
  },
];
