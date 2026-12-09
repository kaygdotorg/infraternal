// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The light or dark scheme of the extension's own pages, set before the first paint.
 *
 * The pages are the product's sign-in card, which is dark unless the root says `data-auth-scheme="light"`. The
 * product's shared scheme (`createAuthScheme`, packages/ui) writes it; the extension has no saved theme, so the
 * system decides. Loaded as a plain script in the page head so the page never paints in the wrong scheme first;
 * it only paints (`apply`), and setup.ts installs the page's one listener for later changes of the system (`use`).
 */
import { createAuthScheme } from "../../../packages/ui/src/auth-scheme";

createAuthScheme().apply();
