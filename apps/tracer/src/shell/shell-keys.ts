// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shell's keys, through the shared registry (D206, D222): `?` lists them and a person can bind them again. They act
 * on the window with the keys. A window that takes every key keeps them all but the one that gives them back.
 */
import { bindCombo, bindShortcut, platformCombo, registerShortcuts, type Combo } from "../../../../packages/ui/src/shortcuts";
import { isKeyboardLocked } from "../../../../packages/ui/src/keyboard-lock";

/** A direction between windows. */
export type Direction = "left" | "right" | "up" | "down";

/** What the keys do. The composition root owns the windows. */
export interface ShellKeyHost {
  /** True while a window takes every key. */
  captured(): boolean;
  /** Gives every key to the window with the keys, or takes them back. Returns whether that window can take them. */
  toggleCapture(): boolean;
  split(direction: "right" | "down"): void;
  maximise(): void;
  close(): void;
  step(forward: boolean): void;
  go(direction: Direction): void;
  move(direction: Direction): void;
  toggleSidebar(): void;
}

/** Every direction, in the order the list shows them. */
const DIRECTIONS: readonly Direction[] = ["left", "right", "up", "down"];
/** How a direction reads after "the window". */
const PLACE: Record<Direction, string> = { left: "on the left", right: "on the right", up: "above", down: "below" };
/** The chord that takes or returns every key. It is bound by itself too, because it must work while the keys are taken. */
const CAPTURE: Combo = { code: "KeyL", key: "l", mod: true, shift: true };

/** Registers and binds the keys. Returns a function that removes them. */
export function bindShellKeys(host: ShellKeyHost): () => void {
  const arrow = (direction: Direction): string => `Arrow${direction[0]!.toUpperCase()}${direction.slice(1)}`;
  const offs = [registerShortcuts({ id: "shell", title: "Windows", area: "terminal", shortcuts: [
    { id: "input-lock", label: "Send all keys to the window", keys: "", combo: CAPTURE },
    { id: "maximise-window", label: "Maximise or restore the window", keys: "", combo: platformCombo({ code: "KeyF", mod: true, alt: true }, { code: "KeyF", key: "f", mod: true, shift: true, alt: true }) },
    { id: "split-right", label: "Split right", keys: "", combo: platformCombo({ code: "KeyD", key: "d", mod: true, shift: false }, { code: "KeyD", key: "d", mod: true, shift: true }) },
    { id: "split-down", label: "Split down", keys: "", combo: platformCombo({ code: "KeyD", key: "d", mod: true, shift: true }, { code: "KeyE", key: "e", mod: true, shift: true }) },
    { id: "close-window", label: "Close window", keys: "", combo: platformCombo({ code: "KeyW", mod: true, alt: true }, { code: "KeyX", key: "x", mod: true, shift: true }) },
    { id: "next-window", label: "Next window", keys: "", combo: platformCombo({ code: "BracketRight", key: "]", mod: true, shift: false }, { code: "BracketRight", key: "]", mod: true, shift: true }) },
    { id: "previous-window", label: "Previous window", keys: "", combo: platformCombo({ code: "BracketLeft", key: "[", mod: true, shift: false }, { code: "BracketLeft", key: "[", mod: true, shift: true }) },
    ...DIRECTIONS.map((d) => ({ id: `move-${d}`, label: `Go to the window ${PLACE[d]}`, keys: "", combo: platformCombo({ code: arrow(d), mod: true, alt: true }, { code: arrow(d), mod: true, shift: true }) })),
    ...DIRECTIONS.map((d) => ({ id: `shift-${d}`, label: `Move the window ${d}`, keys: "", combo: platformCombo({ code: arrow(d), mod: true, alt: true, shift: true }, { code: arrow(d), mod: true, shift: true, alt: true }) })),
    { id: "toggle-sidebar", label: "Show or hide the sidebar", keys: "", combo: platformCombo({ code: "Backslash", key: "\\", mod: true, shift: false }, { code: "Backslash", key: "|", mod: true, shift: true }) },
  ] })];
  // A panel or a menu that is open has the keys.
  const free = (): boolean => !host.captured() && !document.querySelector("#palette:not([hidden]), .ui-anchored-popover");
  /** Acts once for each press: a held key never floods. */
  const once = (id: string, run: () => void): void => { offs.push(bindShortcut(id, (event) => { if (!event.repeat) run(); }, free)); };
  once("input-lock", () => { host.toggleCapture(); });
  offs.push(bindCombo(CAPTURE, (event) => { if (!event.repeat) host.toggleCapture(); }, (event) => !event.defaultPrevented && host.captured()));
  once("maximise-window", () => host.maximise());
  once("split-right", () => host.split("right"));
  once("split-down", () => host.split("down"));
  once("close-window", () => host.close());
  // ⌘W belongs to the browser unless the person locked the keyboard to the app.
  offs.push(bindCombo({ code: "KeyW", mod: true }, () => host.close(), (event) => !event.repeat && free() && isKeyboardLocked()));
  offs.push(bindShortcut("next-window", () => host.step(true), free), bindShortcut("previous-window", () => host.step(false), free));
  for (const d of DIRECTIONS) offs.push(bindShortcut(`move-${d}`, () => host.go(d), free));
  for (const d of DIRECTIONS) once(`shift-${d}`, () => host.move(d));
  once("toggle-sidebar", () => host.toggleSidebar());
  return () => { for (const off of offs) off(); };
}
