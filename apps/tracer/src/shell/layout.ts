/** Coordinates browser window edits and keeps provisional mounts out of the saved layout. */
import type { WindowTarget } from "./registry";
import { applyEdit, emptyArrangement, locate, sameTarget, type Insertion, type Replacement } from "./layout-model";

/** A durable reference resolved by the owning section's window registry. */
export type ShellTarget = WindowTarget;

/** The address of a built-in section or a named workspace. */
export type ShellPlace = { readonly section: string } | { readonly workspace: string };

/** A slot whose identity survives moves, resize and in-place session creation. */
export interface ShellWindow {
  readonly id: string;
  readonly target: ShellTarget;
  readonly share: number;
  readonly provisional?: true;
}

/** One vertical stack, with a width relative to the available strip. */
export interface ShellColumn { readonly id: string; readonly width: number; readonly windows: readonly ShellWindow[] }

/** The committed placement and navigation state for a single place. */
export interface ShellArrangement {
  readonly columns: readonly ShellColumn[];
  readonly focus: string | null;
  readonly maximised: string | null;
  readonly scroll: string | null;
}

/** A private named collection of windows drawn from any registered section. */
export interface ShellWorkspace { readonly name: string; readonly layout: ShellArrangement }

/** The shell state; only `saved()` is suitable for encryption and storage. */
export interface ShellView {
  readonly current: ShellPlace;
  readonly sections: Readonly<Record<string, ShellArrangement>>;
  readonly workspaces: Readonly<Record<string, ShellWorkspace>>;
}

/** An insertion or drop addressed to the slot that the person saw. */
export type ShellDestination =
  | { readonly type: "end" }
  | { readonly type: "before" | "after" | "above" | "below" | "centre"; readonly anchor: string };

/** The adjacent sides of a divider at the start of a resize. */
export type ShellDivider =
  | { readonly type: "column"; readonly first: string }
  | { readonly type: "columns" | "stack"; readonly first: string; readonly second: string };

/** One committed edit addressed to the arrangement where the input began. */
export type LayoutOperation =
  | Insertion
  | Replacement
  | { readonly type: "move"; readonly id: string; readonly column: string; readonly to: ShellDestination }
  | { readonly type: "focus" | "close" | "maximise" | "scroll"; readonly id: string }
  | { readonly type: "restore" }
  | { readonly type: "resize"; readonly divider: ShellDivider; readonly first: number; readonly second?: number };

/** The edits that can be replayed on a saved view. */
export type LayoutEdit =
  | { readonly type: "open"; readonly place: ShellPlace }
  | { readonly type: "create" | "rename"; readonly id: string; readonly name: string }
  | { readonly type: "remove"; readonly id: string }
  | { readonly type: "arrange"; readonly place: ShellPlace; readonly operation: LayoutOperation };

/** Only explicit local Close carries a reference for the session close policy. */
export interface LayoutChange { readonly changed: boolean; readonly closed?: ShellTarget }

/** The window presentation intended when a live view is opened. */
export type OpenWindowWhere = "current" | "beside" | "below" | "split-right" | "split-down";

/** A draft insertion tied to the place and stable anchors at the start of a flow. */
interface Draft {
  readonly place: ShellPlace;
  readonly insertion: Insertion | Replacement;
  readonly preview: Insertion | Replacement;
  readonly pending: boolean;
}

/** Check if two places refer to the same saved arrangement. */
export function samePlace(left: ShellPlace, right: ShellPlace): boolean {
  return "section" in left
    ? "section" in right && left.section === right.section
    : "workspace" in right && left.workspace === right.workspace;
}

/** Resolve an arrangement without creating it. */
export function arrangement(view: ShellView, place = view.current): ShellArrangement {
  const table = "section" in place ? view.sections : view.workspaces;
  const key = "section" in place ? place.section : place.workspace;
  if (!Object.hasOwn(table, key)) return emptyArrangement;
  return ("section" in place ? view.sections[key] : view.workspaces[key]?.layout) ?? emptyArrangement;
}

/** Returns window IDs in the order used by the phone window picker and swipes. */
export function windowOrder(layout: ShellArrangement): readonly ShellWindow[] {
  return layout.columns.flatMap((column) => column.windows);
}

/** Use an opaque slot ID and bind every action to the place and slot it was opened from. */
function insertion(layout: ShellArrangement, target: ShellTarget, where: OpenWindowWhere): Insertion {
  const ids = { id: crypto.randomUUID(), column: crypto.randomUUID(), target };
  const anchor = layout.focus;
  if (where === "current") return { ...ids, type: "jump", anchor };
  if (anchor && (where === "split-right" || where === "split-down")) {
    return { ...ids, type: "split", anchor, side: where === "split-right" ? "right" : "down" };
  }
  const at = anchor && locate(layout, anchor);
  if (at && anchor && where === "below") return { ...ids, type: "insert", to: { type: "below", anchor } };
  return { ...ids, type: "insert", to: at ? { type: "after", anchor: layout.columns[at.column]!.id } : { type: "end" } };
}

/** Browser layout API consumed by the composition root, window strip and save transport. */
export interface ShellLayout {
  current(): ShellView;
  saved(): ShellView;
  active(): ShellArrangement;
  subscribe(listener: () => void): () => void;
  onCommit(listener: (edits: readonly LayoutEdit[]) => void): () => void;
  commit(edit: LayoutEdit): LayoutChange;
  commitAll(edits: readonly LayoutEdit[]): LayoutChange;
  restore(view: ShellView): void;
  open(target: ShellTarget, where?: OpenWindowWhere, options?: { persist?: boolean }): LayoutChange;
  provisional(target: ShellTarget, where?: OpenWindowWhere): string | undefined;
  /** Commit the result of a local-only flow at its original stable anchor, with its existing window ID. */
  promote(id: string, target: ShellTarget): LayoutChange;
  /** Change the target in place, publishing only targets that can be saved. */
  replaceTarget(id: string, target: ShellTarget, persist: boolean): LayoutChange;
  cancelProvisional(id: string): void;
  /** Shows a place, and a target in it, without saving it. Returns the window that shows the target. */
  preview(place: ShellPlace, target?: ShellTarget): string | null;
  /** True while a preview is on screen. */
  previewing(): boolean;
  /** Saves what a preview shows, with the same window, or drops it. */
  endPreview(keep: boolean): void;
  step(forward: boolean): boolean;
}

/** Create the per-account browser layout. Listeners run only for edits or an accepted remote snapshot. */
export function createShellLayout(): ShellLayout {
  let saved: ShellView = { current: { section: "console" }, sections: {}, workspaces: {} };
  let visible = saved;
  let draftFocus: string | undefined;
  const drafts = new Map<string, Draft>();
  /** What the sidebar points at: edits shown over the saved view, and never sent to the store. */
  let shownEdits: readonly LayoutEdit[] = [];
  const listeners = new Set<() => void>();
  const commits = new Set<(edits: readonly LayoutEdit[]) => void>();

  /** Reapply open drafts over the latest saved state without writing any draft IDs to the store. */
  function paint(): void {
    visible = saved;
    for (const [id, draft] of drafts) {
      // Leaving an arrangement disposes the creating view. Reopening must not replay that request.
      if (draft.pending && !samePlace(draft.place, saved.current)) {
        drafts.delete(id);
        if (draftFocus === id) draftFocus = undefined;
        continue;
      }
      const next = applyEdit(visible, { type: "arrange", place: draft.place, operation: draft.preview }, draft.pending);
      if (next) {
        const focus = arrangement(visible, draft.place).focus;
        const keepFocus = draftFocus !== id && focus !== null
          ? applyEdit(next.view, { type: "arrange", place: draft.place, operation: { type: "focus", id: focus } })
          : undefined;
        visible = keepFocus?.view ?? next.view;
      }
      else {
        drafts.delete(id);
        if (draftFocus === id) draftFocus = undefined;
      }
    }
    for (const edit of shownEdits) visible = applyEdit(visible, edit)?.view ?? visible;
    for (const listener of listeners) listener();
  }

  /** Commit a group once so a named workspace and its first window arrive together. */
  function commitAll(edits: readonly LayoutEdit[]): LayoutChange {
    // An edit made while something is only previewed keeps what is on screen: the person acted on it.
    if (shownEdits.length) { edits = [...shownEdits, ...edits]; shownEdits = []; }
    const applied: LayoutEdit[] = [];
    let closed: ShellTarget | undefined;
    for (const edit of edits) {
      const next = applyEdit(saved, edit);
      if (!next) continue;
      saved = next.view;
      closed = next.closed ?? closed;
      applied.push(edit);
    }
    if (!applied.length) return { changed: false };
    for (const listener of commits) listener(applied);
    paint();
    return closed ? { changed: true, closed } : { changed: true };
  }

  /** Commit one edit, with a local cancellation for a window still being created. */
  function commit(edit: LayoutEdit): LayoutChange {
    if (edit.type === "arrange") {
      const operation = edit.operation;
      // The row may scroll to show a preview; that is not the person keeping it.
      if (operation.type === "scroll" && shownEdits.length) return { changed: false };
      if (operation.type === "close") {
        const draft = drafts.get(operation.id);
        if (draft && samePlace(draft.place, edit.place)) {
          drafts.delete(operation.id);
          if (draftFocus === operation.id) draftFocus = undefined;
          paint();
          return draft.pending ? { changed: true } : { changed: true, closed: draft.insertion.target };
        }
      }
      if (operation.type === "focus") {
        const draft = drafts.get(operation.id);
        if (draft && samePlace(draft.place, edit.place)) {
          if (draftFocus === operation.id) return { changed: false };
          draftFocus = operation.id;
          paint();
          return { changed: true };
        }
        const focusedDraft = draftFocus ? drafts.get(draftFocus) : undefined;
        if (focusedDraft && samePlace(focusedDraft.place, edit.place) && locate(arrangement(saved, edit.place), operation.id)) {
          draftFocus = undefined;
          const change = commitAll([edit]);
          if (!change.changed) paint();
          return { changed: true };
        }
      }
    }
    return commitAll([edit]);
  }

  /** Open a live-only slot, or a slot awaiting a durable resource ID. */
  function addDraft(target: ShellTarget, where: OpenWindowWhere, pending: boolean): string | undefined {
    const place = saved.current;
    const operation = insertion(arrangement(saved), target, where);
    if (pending && [...drafts.values()].some((draft) => draft.pending && samePlace(draft.place, place))) return undefined;
    // Keep the current durable mount alive while a session is being created. A routeable flow uses the selected slot.
    const preview = pending && operation.type === "jump" ? { ...operation, type: "insert" as const, to: { type: "end" as const } } : operation;
    const previous = draftFocus ? drafts.get(draftFocus) : undefined;
    if (!pending && where === "current" && previous && !previous.pending && samePlace(previous.place, place)) {
      drafts.delete(previous.insertion.id);
    }
    drafts.set(operation.id, { place, insertion: operation, preview, pending });
    draftFocus = operation.id;
    paint();
    return drafts.has(operation.id) ? operation.id : undefined;
  }

  /** A completed flow commits at its anchor. Its transient steps only update the projected draft. */
  function replaceTarget(id: string, target: ShellTarget, persist: boolean): LayoutChange {
    const place = saved.current;
    const draft = drafts.get(id);
    if (draft && !samePlace(draft.place, place)) return { changed: false };
    const original = windowOrder(arrangement(visible)).find((item) => item.id === id);
    if (!original || sameTarget(original.target, target)) return { changed: false };
    const operation: Replacement = { type: "replace", id, target, from: original.target };
    const insertion = draft ? { ...draft.insertion, target } : operation;
    if (!persist) {
      drafts.set(id, { place, insertion, preview: draft ? { ...draft.preview, target } : operation, pending: false });
      if (arrangement(visible).focus === id) draftFocus = id;
      paint();
      return { changed: drafts.has(id) };
    }
    drafts.delete(id);
    if (draftFocus === id) draftFocus = undefined;
    const result = commit({ type: "arrange", place, operation: insertion });
    if (!result.changed && draft) {
      paint();
      return { changed: true };
    }
    return result;
  }

  return {
    current: () => visible,
    saved: () => saved,
    active: () => arrangement(visible),
    subscribe(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    onCommit(listener) { commits.add(listener); return () => { commits.delete(listener); }; },
    commit,
    commitAll,
    restore(view) { saved = view; paint(); },
    open(target, where = "current", options) {
      if (options?.persist === false) {
        const existing = where === "current" && windowOrder(arrangement(visible)).find(({ target: item }) => sameTarget(target, item));
        if (existing) return commit({ type: "arrange", place: saved.current, operation: { type: "focus", id: existing.id } });
        return { changed: addDraft(target, where, false) !== undefined };
      }
      const focused = draftFocus ? drafts.get(draftFocus) : undefined;
      if (focused && samePlace(focused.place, saved.current) && !focused.pending && where === "current") {
        drafts.delete(focused.insertion.id);
        draftFocus = undefined;
      }
      const edit = commit({ type: "arrange", place: saved.current, operation: insertion(arrangement(saved), target, where) });
      if (!edit.changed && focused && !draftFocus) paint();
      return edit;
    },
    provisional: (target, where = "current") => addDraft(target, where, true),
    promote: (id, target) => drafts.has(id) ? replaceTarget(id, target, true) : { changed: false },
    replaceTarget,
    cancelProvisional(id) {
      if (!drafts.delete(id)) return;
      if (draftFocus === id) draftFocus = undefined;
      paint();
    },
    preview(place, target) {
      shownEdits = [{ type: "open", place }];
      const there = arrangement(applyEdit(saved, shownEdits[0]!)?.view ?? saved, place);
      const open = target && windowOrder(there).find((item) => sameTarget(item.target, target));
      if (open) shownEdits = [...shownEdits, { type: "arrange", place, operation: { type: "focus", id: open.id } }];
      else if (target) shownEdits = [...shownEdits, { type: "arrange", place, operation: insertion(there, target, "current") }];
      paint();
      return arrangement(visible).focus;
    },
    previewing: () => shownEdits.length > 0,
    endPreview(keep) {
      if (!shownEdits.length) return;
      if (keep) { commitAll([]); return; }
      shownEdits = [];
      paint();
    },
    step(forward) {
      const active = arrangement(visible);
      const order = windowOrder(active);
      const at = order.findIndex(({ id }) => id === active.focus);
      const to = at < 0 ? undefined : order[at + (forward ? 1 : -1)];
      return to ? commit({ type: "arrange", place: visible.current, operation: { type: "focus", id: to.id } }).changed : false;
    },
  };
}

export { mountShellStrip, type ShellStrip, type StripHost } from "./window-strip.on-demand";
