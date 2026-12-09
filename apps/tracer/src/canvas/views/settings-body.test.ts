/** Tests for the words of the switches the Settings bodies draw (#580). */
import { expect, test } from "bun:test";
/** The real pointer query, put back after the import: the module's DOM helpers read the pointer kind at load. */
const previous = globalThis.matchMedia;
globalThis.matchMedia = (() => ({ matches: false })) as unknown as typeof matchMedia;
const { APP_WINDOWS_SWITCH } = await import("./settings-body.on-demand");
if (previous) globalThis.matchMedia = previous;
else Reflect.deleteProperty(globalThis, "matchMedia");

test("the per-browser Screen sharing switch says it only hides the feature in this browser", () => {
  expect(APP_WINDOWS_SWITCH.label).toBe("Show Screen sharing");
  expect(APP_WINDOWS_SWITCH.hint).toBe("Off hides it in this browser.");
  expect(`${APP_WINDOWS_SWITCH.label} ${APP_WINDOWS_SWITCH.hint}`).not.toMatch(/stream|everyone/i);
});
