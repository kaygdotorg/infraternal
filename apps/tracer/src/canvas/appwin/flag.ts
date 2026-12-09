/**
 * The switch for app windows and whole-screen windows (D200, D207, D208). Everything else of the feature loads on
 * demand (`appwin.on-demand.ts`); this file is the only part on the first-screen path, and it is a few lines.
 *
 * The feature is on by default (#580, JSCREEN-FIX): a person who never visits Settings still finds the Screen sharing
 * section in the sidebar. It is wanted unless the person turned off "Show Screen sharing" in Settings, Hosts, on this
 * browser; a preview build opened with `?appwin=1` (the testing door; production builds ignore the parameter) always
 * wants it. That row is shown only when the server says it can stream (the desktop video bit of its Hello), so a server
 * without the feature never offers a switch that does nothing.
 *
 * Default-on costs nothing at load: the sidebar entry is one registry row, and the inventory, decoder and the dedicated
 * desktop connection still load only when a Screen sharing view is opened (`shell/sections/desktop-windows.ts`).
 *
 * Wanting is not enough: the feature is live only when the server also reports the capability, which `MuxConnection`
 * learns from its Hello. Only the dedicated desktop connection advertises the capability, and it opens on first use, so a
 * person who never opens a Screen sharing view never opens a desktop stream.
 */
import { readLocal, writeLocal } from "../../../../../packages/ui/src/local-pref";

declare const __CLUSTERS_PREVIEW__: boolean;

/** The local-storage key of the Settings switch. */
const PREF = "infraternal.app-windows";
/** Dispatched on `window` when the preference changes, so Settings and the canvas follow it live. */
export const APPWIN_EVENT = "infraternal:app-windows";

/** True for a preview build opened with `?appwin=1`. Production builds compile this to false. */
export function appwinPreviewFlag(): boolean {
  if (typeof __CLUSTERS_PREVIEW__ === "undefined" || !__CLUSTERS_PREVIEW__) return false;
  try { return new URLSearchParams(location.search).get("appwin") === "1"; } catch { return false; }
}

/** Whether this browser wants app windows (the preview door or the Settings switch). */
export function appWindowsWanted(): boolean { return appwinPreviewFlag() || readAppWindowsPref(); }

/** The Settings switch alone, without the preview door. On unless this browser stored "0" (nothing stored means on). */
export function readAppWindowsPref(): boolean { return readLocal(PREF) !== "0"; }

/** Remembers the Settings switch on this browser ("1" or "0") and fires `APPWIN_EVENT` so listeners can follow at once. */
export function writeAppWindowsPref(on: boolean): void {
  writeLocal(PREF, on ? "1" : "0");
  window.dispatchEvent(new Event(APPWIN_EVENT));
}
