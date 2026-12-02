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

/** Where to place a target opened from a view or palette. */
export type WindowPlacement = "current" | "beside";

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
  setTitle(title: string, parent?: string): void;
  setHeading(heading?: string): void;
  setIcon(icon: string): void;
  setStatus(status: WindowStatus): void;
  setActions(actions: readonly CapsuleAction[]): void;
  focus(): void;
  close(): void;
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
  readonly persist?: boolean;
  /** A terminal or remote desktop fills the body and owns its own scroll surface. */
  readonly interactive?: boolean;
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
