// SPDX-License-Identifier: AGPL-3.0-only
/** @file Requests and replies exchanged with the dedicated catalogue worker. */
import type { SearchRow } from "./search-contract";

/** Appends and counts yield after a fixed bounded slice. */
export const SEARCH_COUNTS = 4096;

/** One operation in the worker mailbox. */
export type SearchCommand =
  | { kind: "begin" | "abort" | "commit" }
  | { kind: "append"; rows: readonly SearchRow[] }
  | { kind: "window"; text: string; ranked: boolean; offset: number; limit: number }
  | { kind: "count"; offset: number };

/** The IDs and overflow bit returned from one worker query. */
export interface WireWindow {
  /** Stable row IDs in display order. */
  ids: number[];
  /** Another window exists. */
  more: boolean;
}

/** A command returns a count, window, acknowledgement or an error message. */
export type SearchReply =
  | { ok: true; value?: number | WireWindow }
  | { ok: false; error: string };
