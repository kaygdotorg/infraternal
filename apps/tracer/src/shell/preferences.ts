// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Test-double switch for the signed-in frame (#691). The product always shows the app shell; in the test double
 * (`?mock=1`) a spec that sets this key to "on" gets the shell and any other spec still gets the old canvas, until the canvas is removed.
 */
import { readLocal } from "../../../../packages/ui/src/local-pref";

/** The key a test double reads to choose the frame. */
export const APP_SHELL_KEY = "tracer.app-shell";

/** True when a test double spec asked for the app shell. */
export const appShellEnabled = (): boolean => readLocal(APP_SHELL_KEY) === "on";
