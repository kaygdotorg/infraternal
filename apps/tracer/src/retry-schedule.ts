// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How long the app waits before asking a device again after a failed ask (TASTE: things stay current by themselves, and
 * a device that keeps failing is asked less and less often).
 *
 * One schedule for everything that polls or reconnects to a device: the screen-sharing picker's inventory asks and a
 * terminal window's private connection (#893). It starts at 2 s and doubles per failure up to 30 s (2, 4, 8, 16, 30,
 * 30, …). Callers ask at once, outside the schedule, when something says the answer may have changed: the page is
 * shown, the browser is back online, the device list says the device came back, or the person presses "Try again".
 */

/** The first wait after one failure. */
export const RETRY_FIRST_MS = 2000;
/** The longest wait between two asks of a device that keeps failing. */
export const RETRY_MAX_MS = 30_000;
/**
 * The wait between asks while a device has said it cannot open private terminals yet (`no_private_route`). The
 * answer changes only when the device is updated, so asking often would only cost wakeups.
 */
export const NOT_YET_RETRY_MS = 5 * 60_000;

/**
 * The wait before the next ask after `failures` failed asks in a row: nothing after an answer, then 2 s, doubling with
 * each failure up to {@link RETRY_MAX_MS} (2, 4, 8, 16, 30 s).
 */
export function retryAfter(failures: number): number {
  return failures <= 0 ? 0 : Math.min(RETRY_MAX_MS, RETRY_FIRST_MS * 2 ** (failures - 1));
}
