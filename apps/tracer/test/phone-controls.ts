// SPDX-License-Identifier: AGPL-3.0-only
/** Lets browser checks use the same product actions in the phone card and the desktop header. */
import type { Locator, Page } from "playwright/test";

/** The selected window's actual machine pill is relocated into the phone card. */
export const machinePill = (page: Page, window: Locator): Locator =>
  window.locator(".ui-window-pill").or(page.locator('[data-context-action="host"]')).filter({ visible: true }).first();

/** Opens the Hosts sidebar from the phone Canvas or the desktop header. */
export async function showHosts(page: Page): Promise<void> {
  const toggle = page.locator("#sidebar-toggle");
  if (await toggle.getAttribute("aria-expanded") === "true") return;
  const canvas = page.locator('[data-context-action="console"]');
  const hosts = page.locator('[data-context-action="hosts"]');
  if (await canvas.isVisible()) {
    if (!(await hosts.isVisible())) await canvas.click();
    await hosts.click();
  } else await toggle.click();
}
