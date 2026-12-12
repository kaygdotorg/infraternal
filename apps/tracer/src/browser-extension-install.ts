// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Where a person gets the browser extension (#952, #931 Q10): the one place in the web app that names those addresses.
 *
 * The extension is installed only from the browser stores and from infraternal.com (owner, 2026-12-13), never from
 * the server a page came from. A server's admin could swap a package the server hands out for a fake one, and the same
 * goes for the server's own copy of the install steps (`/docs/...` on the instance), which could point anywhere. So
 * every install prompt links to an address outside the server: the store listing for this browser when there is one,
 * otherwise the install steps on infraternal.com.
 *
 * Use `extensionInstallUrl(browserFamily(navigator.userAgent))` for the link a prompt opens. Nothing else in the app
 * should write one of these addresses.
 */

/** The public site. Its docs are the official copy of the pages each instance serves under `/docs/` (docs-build.ts). */
export const SITE_ORIGIN = "https://infraternal.com";

/**
 * The install steps page, as the docs build names it. Kept as a whole quoted `/docs/` address so the docs anchor
 * check (docs-anchors.ts) fails the build if the page is ever renamed.
 */
export const INSTALL_STEPS_PATH = "/docs/you/browser-extension/";

/** The install steps on infraternal.com: the fallback for every browser with no store listing. */
export const INSTALL_STEPS_URL = `${SITE_ORIGIN}${INSTALL_STEPS_PATH}`;

/** The browser families the extension is built for, plus everything else (Safari, an unknown browser). */
export type BrowserFamily = "chromium" | "firefox" | "other";

/**
 * The store listing for each family, or `undefined` while there is none.
 *
 * TODO(kayg, #952): fill in the final store listing URLs once the extension is published. Until then every family
 * falls back to `INSTALL_STEPS_URL`. Only an `https://` address on the store's own host may go here; the unit test
 * refuses anything else.
 */
export const STORE_LISTINGS: Readonly<Record<Exclude<BrowserFamily, "other">, string | undefined>> = {
  chromium: undefined,
  firefox: undefined,
};

/**
 * The family of the browser a user-agent string belongs to. Firefox says `Firefox/`; every Chromium-based desktop
 * browser says `Chrome/` or `Chromium/`. Safari, the iPhone builds of the others (which name themselves differently
 * and cannot load the extension) and the rest are `other`.
 */
export function browserFamily(agent: string): BrowserFamily {
  if (/\bFirefox\//.test(agent)) return "firefox";
  if (/\b(Chrome|Chromium)\//.test(agent)) return "chromium";
  return "other";
}

/** The address an install prompt opens for `family`: its store listing, or the install steps on infraternal.com. */
export function extensionInstallUrl(family: BrowserFamily, listings: typeof STORE_LISTINGS = STORE_LISTINGS): string {
  return (family === "other" ? undefined : listings[family]) ?? INSTALL_STEPS_URL;
}
