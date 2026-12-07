// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shell's side of the Add to Home Screen nudge (packages/ui/src/home-screen-nudge.ts): when to show it and how it sits on screen.
 *
 * The nudge appears in an iPhone Safari tab only, from the second visit on, at a calm moment: 20 seconds after the page opened, and
 * only while nothing else is open (a sheet, a menu, the search). If something is open it waits and tries again (three times, then gives
 * up for this visit). "Don't show again" ends it for good. Settings → This device shows the same guide at any time, and the address
 * `#install` opens it at once. `?nudge=1` makes it appear after a moment on any device, for review links and checks.
 *
 * It is a module of its own, loaded when the shell is idle, so the first screen does not pay for it (the transfer budget, chunk-classes.ts).
 */
import { openBottomSheet, type BottomSheet } from "../../../../packages/ui/src/bottom-sheet";
import { homeScreenGuide, nudgeDue } from "../../../../packages/ui/src/home-screen-nudge";

/** The guide on screen, if any (one at a time). */
let open: BottomSheet | undefined;

/** Opens the guide as a bottom sheet over `stage`. `reminder` is true for the nudge (with "Don't show again"), false when asked for in Settings or by `#install` (only "Done"). */
export function showHomeScreenGuide(stage: HTMLElement, reminder: boolean): void {
  if (open) return;
  const root = stage.querySelector<HTMLElement>(".sh-root") ?? stage;
  const opener = document.activeElement instanceof HTMLElement ? document.activeElement : root;
  open = openBottomSheet({
    stage: root, label: "Add infraternal to your Home Screen", opener, source: "pointer",
    content: homeScreenGuide({ reminder, close: () => open?.close("pointer") }),
    onClosed: () => { open = undefined; },
  });
}

/** True while something else is open that the nudge must not cover. */
const busy = (): boolean => document.querySelector(".ui-sheet, .ui-anchored-popover, .palette:not([hidden]), .ui-follow-root[data-open='true']") !== null;

/**
 * Starts the waiting for a calm moment and the listening for `#install`; returns the way to stop both.
 * `linked` says the page was opened at `#install`: the caller reads it before the shell rewrites the address to the page it shows.
 */
export function startHomeNudge(stage: HTMLElement, force: boolean, linked: boolean): () => void {
  // The address `#install` opens the guide on any device and at any time, so the page can be linked to (owner, 2026-12-06: "Make it deep-linkable").
  const onHash = (): void => { if (location.hash === "#install") showHomeScreenGuide(stage, false); };
  window.addEventListener("hashchange", onHash);
  const linkTimer = linked ? window.setTimeout(() => showHomeScreenGuide(stage, false), 400) : 0;
  const stopLink = (): void => { window.removeEventListener("hashchange", onHash); window.clearTimeout(linkTimer); };
  if (!nudgeDue(force)) return stopLink;
  let timer = 0;
  // One look after the delay. A sheet or menu that is open then means the person is busy: the nudge gives up for this visit instead of
  // polling on a timer (battery: nothing wakes up for it, J1954).
  const attempt = (): void => {
    timer = 0;
    if (!busy()) showHomeScreenGuide(stage, true);
  };
  timer = window.setTimeout(attempt, force ? 800 : 20000);
  return () => { window.clearTimeout(timer); stopLink(); };
}
