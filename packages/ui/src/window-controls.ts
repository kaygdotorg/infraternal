// SPDX-License-Identifier: AGPL-3.0-only
/**
 * One rule for which window controls show (owner, 2026-12-04: "why do we have the maximise button visible when the window is already
 * maximised or there is only one window?"). A control that cannot change anything is not drawn: it teaches the person nothing and
 * invites a press that does nothing. The rule is written once, here, as a table from a control to the situation in which it has an
 * effect. The window card applies it to every control it draws and to the same actions in its overflow menu, and the shell's window
 * menu asks the same table. Nothing else decides this.
 *
 * A maximised window among others keeps the control, drawn as Restore, because pressing it gives the others back their place.
 *
 * To add a control: give it an entry in `EFFECT`. A control with no entry always shows.
 */

/** What decides whether a control would do anything. The shell measures it; this module never reads the page. */
export interface ControlContext {
  /** How many windows are in the arrangement. */
  windows: number;
  /** This window is the maximised one. */
  maximised: boolean;
  /** Half this window's drawn width would still be at least the least width of a window of its kind. */
  roomRight: boolean;
  /** Half this window's drawn height would still be at least the least height of a window. */
  roomDown: boolean;
  /** Closing this window is allowed (a page that must stay open says no). */
  closable: boolean;
  /** The windows sit on one phone screen: splits and maximising are the phone's own, not the header's. */
  phone: boolean;
}

/** For each control, the situation in which pressing it changes something. */
const EFFECT: Record<string, (c: ControlContext) => boolean> = {
  // The only window already fills the app. A maximised one among others is put back by the same control, drawn as Restore.
  maximise: (c) => c.windows > 1 && !c.phone,
  "split-right": (c) => c.roomRight && !c.phone,
  "split-down": (c) => c.roomDown && !c.phone,
  close: (c) => c.closable,
};

/** True when the control `id` would do something in this situation (an unknown control always would). */
export function controlHasEffect(id: string, context: ControlContext): boolean {
  return EFFECT[id]?.(context) ?? true;
}
