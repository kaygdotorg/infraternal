// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The light or dark scheme of the extension's own pages, set before the first paint.
 *
 * The pages use the product's sign-in card styles (apps/tracer/auth.css), which are dark unless the root carries
 * `data-auth-scheme="light"`. The product sets it from the system or the saved theme; the extension has no saved
 * theme, so it follows the system, and follows it live when the system changes. Loaded as a plain script in the
 * page head so the page never paints in the wrong scheme first.
 */

/** The system's "light" preference, live. */
const light = matchMedia("(prefers-color-scheme: light)");
/** Puts the system's scheme on the root. */
const apply = (): void => {
  if (light.matches) document.documentElement.dataset.authScheme = "light";
  else delete document.documentElement.dataset.authScheme;
};
apply();
light.addEventListener("change", apply);
