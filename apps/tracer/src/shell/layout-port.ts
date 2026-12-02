// SPDX-License-Identifier: AGPL-3.0-only
/** The frame's read and edit surface for the shared layout adapter. */
import type { WindowTarget } from "./registry";

/** A built-in page or a named workspace. */
export type ShellPlace = { section: string } | { workspace: string };

/** One instance with a stable identity while its provisional content is promoted. */
export interface FrameWindow {
  readonly id: string;
  readonly target: WindowTarget;
  readonly share: number;
  readonly provisional?: true;
}

/** The retained windows of one column. */
export interface FrameColumn {
  readonly id: string;
  readonly width: number;
  readonly windows: readonly FrameWindow[];
}

/** The arrangement currently in the frame. */
export interface FrameArrangement {
  readonly columns: readonly FrameColumn[];
  readonly focus: string | null;
  readonly maximised: string | null;
  readonly scroll: string | null;
}

/** Information the sidebar and launch restore take from the shared view. */
export interface FrameView {
  readonly current: ShellPlace;
  readonly workspaces: Readonly<Record<string, { readonly name: string }>>;
}

/** User operations that the frame sends to the layout owner. */
export type FrameEdit =
  | { type: "open"; place: ShellPlace }
  | { type: "arrange"; place: ShellPlace; operation: { type: "focus" | "close" | "maximise" | "scroll"; id: string } | { type: "restore" } };

/** The frame only reads snapshots and commits intent. Geometry and saving live with the adapter. */
export interface ShellLayoutPort {
  current(): FrameView;
  active(): FrameArrangement;
  subscribe(listener: () => void): () => void;
  commit(edit: FrameEdit): { changed: boolean };
  open(target: WindowTarget, where: "current" | "beside", options?: { persist?: boolean }): unknown;
  provisional(target: WindowTarget, where: "current" | "beside"): string | undefined;
  promote(id: string, target: WindowTarget): { changed: boolean };
  step(forward: boolean): unknown;
}
