/**
 * Why the real-server terminal specs are known-red after #893 S7 (D422, D491), and the one call that marks them.
 *
 * Every web terminal now opens only over the private path, with the device's key taken from the passkey-signed roster
 * this browser trusts. A browser gets its first roster anchor only once #897 lands, so against a real server every
 * terminal window shows "can't open terminals in this browser yet", and the server refuses a terminal on `/v1/ws` (Close
 * 4409, "no private path"). The probe screen (`?probe=1`) still opens its terminal on `/v1/ws`, so its specs stay red
 * until it moves to the private path too.
 *
 * The specs stay in the tree, marked fixme with this reason, so they come back the day the first anchor exists. A file
 * whose every test needs a terminal calls {@link knownRedUntilFirstAnchor}; a file with other tests marks only those
 * with `test.fixme(title, { annotation: { type: "fixme", description: NO_FIRST_ANCHOR_YET } }, body)`, which runs no
 * fixture. Remove the mark from a spec when it passes again.
 */
import { test } from "playwright/test";

/** The reason every known-red spec gives; it names the issue that turns them green. */
export const NO_FIRST_ANCHOR_YET =
  "known-red until #897: S7 (#893, D422) opens terminals only over the private path, and a browser has no first roster anchor yet";

/** Mark every test in the calling file (or `describe` group) as fixme for {@link NO_FIRST_ANCHOR_YET}. */
export function knownRedUntilFirstAnchor(): void {
  test.fixme(() => true, NO_FIRST_ANCHOR_YET);
}
