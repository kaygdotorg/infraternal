// SPDX-License-Identifier: AGPL-3.0-only
/** The contract between the shell frame and each section's live views. */

import type { CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import type { WindowStatus } from "../../../../packages/ui/src/window-card";

/** Identifies which part of the app owns a window. */
export type SectionId = string;

/** A stable content identity, independent of the layout's window ID. */
export interface WindowTarget {
  readonly section: SectionId;
  readonly kind: string;
  readonly ref: string;
}

/** Where to place a target opened from a view or palette. `follow` shows a list's choice in the one window beside the list. */
export type WindowPlacement = "current" | "beside" | "below" | "split-right" | "split-down" | "follow";

/** Maps a reference to the unescaped route suffix in its section. */
export interface WindowRoute {
  format(ref: string): readonly string[];
  parse(parts: readonly string[]): string | undefined;
}

/** The shell supplies the body and keeps its mount stable across layout changes. */
export interface ViewContext {
  readonly id: string;
  readonly target: WindowTarget;
  readonly body: HTMLElement;
  readonly stage: HTMLElement;
  readonly pill: HTMLButtonElement;
  readonly signal: AbortSignal;
  /** Names the window. `parent` is a dimmed breadcrumb before the name and `session` a dimmed part after it. */
  setTitle(title: string, parent?: string, session?: string): void;
  /** Gives the page its own H1. Without this, the H1 is the window's name. */
  setPageHeading(heading: string): void;
  setIcon(icon: string): void;
  setStatus(status: WindowStatus): void;
  setActions(actions: readonly CapsuleAction[]): void;
  focus(): void;
  /**
   * Closes this window. A close the person asked for adds a history entry, so Back reopens the place they left. With
   * `replace` the address takes the place of the current entry instead: for a close the app makes on its own (a Secrets
   * window whose source became unavailable, #830), which Back must not undo.
   */
  close(replace?: boolean): void;
  replaceTarget(target: WindowTarget): void;
  open(target: WindowTarget, where?: WindowPlacement): void;
  link(target: WindowTarget): string | undefined;
  setCapture(active: boolean): void;
}

/** A live view receives presentation changes and releases its own resources when removed. */
export interface MountedView {
  setActive?(active: boolean): void;
  setCapture?(active: boolean): void;
  setVisible?(visible: boolean): void;
  /**
   * For a list: its choice, the page of one of its rows. `open` is true while that page shows in a window beside the list; false
   * when it is only the last one shown (closed, or left with Back on a phone), or `target` is undefined when there has been none.
   * The shell calls it once the view is mounted and again whenever that changes. A list fills the row only while `open`, so it
   * never marks a row whose page is gone, and keeps the keys on the row either way, so Tab and the arrows go on from there.
   */
  setChosen?(target: WindowTarget | undefined, open: boolean): void;
  focus?(): void;
  dispose(): void;
}

/** Supplies trusted frame metadata and the factory for a content kind. */
export interface WindowDefinition {
  readonly section: SectionId;
  readonly kind: string;
  readonly title: string;
  readonly icon: string;
  readonly route?: WindowRoute;
  /** A route whose authority stays in this mount must never be offered as a shareable link. */
  readonly shareable?: false;
  /** Places this page among the others of its section in the sidebar: lower first, 50 when left out. */
  readonly order?: number;
  /** The list whose choice this shows: its row opens the list as well, with this beside it. */
  readonly list?: string;
  /**
   * The reference of that list for a choice `ref`, when the list itself is one of several (a vault's items list belongs to one
   * vault, so the item `personal/mail` shows beside the list `personal`). Without it the list is the section's only one (ref "").
   */
  listRef?(ref: string): string;
  /** The page a wide screen opens for the section's own name. Without one, the section's root page opens. */
  readonly landing?: boolean;
  /** A page that only a phone offers (its tab bar's own choices). */
  readonly phoneOnly?: boolean;
  readonly persist?: boolean;
  /**
   * A terminal or remote desktop fills the body and owns its own scroll surface. It is the only kind of page without a visible
   * heading (D424: "in consoles/terminal style things it doesn't make sense"); its H1 is for assistive technology alone.
   */
  readonly interactive?: boolean;
  /**
   * The view is a document that draws its own H1 from its text (Docs), so the frame shows none. Nothing else sets this: every
   * other page, lists included, gets the frame's one heading (TASTE "One page shell", owner 2026-12-09: "there is no console
   * heading here?"). There is deliberately no flag that hides the heading of a list page; `page-rules.test.ts` guards that.
   */
  readonly ownHeading?: boolean;
  /** What a split of this window opens. Without this, the split shows the same target again. */
  readonly splitTarget?: (ref: string) => WindowTarget;
  /** Supplies a navigation entry for a supported live target. */
  readonly navigation?: () => string | undefined;
  mount(context: ViewContext): MountedView | Promise<MountedView>;
}

/** Index of window kinds with lookup by layout reference and by section. */
export interface WindowRegistry {
  register(definition: WindowDefinition): void;
  get(target: WindowTarget): WindowDefinition | undefined;
  inSection(section: SectionId): readonly WindowDefinition[];
  sections(): readonly SectionId[];
}

/** Indexes each definition once so callers share the same mount and route. */
export function createWindowRegistry(): WindowRegistry {
  const sections = new Map<SectionId, Map<string, WindowDefinition>>();
  return {
    register(definition) {
      let kinds = sections.get(definition.section);
      if (!kinds) sections.set(definition.section, kinds = new Map());
      if (kinds.has(definition.kind)) throw new Error(`Duplicate window kind: ${definition.section}/${definition.kind}`);
      kinds.set(definition.kind, definition);
    },
    get: ({ section, kind }) => sections.get(section)?.get(kind),
    inSection: (section) => [...(sections.get(section)?.values() ?? [])],
    sections: () => [...sections.keys()],
  };
}
