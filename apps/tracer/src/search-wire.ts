// SPDX-License-Identifier: AGPL-3.0-only
/** @file Requests and replies exchanged with the dedicated catalogue worker. */

/** Generated asset paths relative to the worker and the distribution root. */
export const SEARCH_LOADER_PATH = "search/infraternal_search.js";
/** The compiled Rust module the generated loader opens. */
export const SEARCH_WASM_PATH = "search/infraternal_search_bg.wasm";
/** Stable lazy module-worker entry emitted by the Tracer build. */
export const SEARCH_WORKER_PATH = "search.worker.on-demand.js";

/** An encoded batch is bounded before it crosses into the worker. */
export const SEARCH_BATCH_BYTES = 256 * 1024;

/** One operation in the worker mailbox. */
export type SearchCommand =
  | { kind: "begin" | "commit" | "step" }
  | { kind: "append"; json: string }
  | { kind: "window"; text: string; ranked: boolean; offset: number; limit: number }
  | { kind: "count"; offset: number };

/** The IDs and overflow bit returned from one worker query. */
export interface WireWindow {
  /** Stable row IDs in display order. */
  ids: number[];
  /** Another window exists. */
  more: boolean;
  /** Exact count from a complete pass, when one was required. */
  total?: number;
}

/** The actual range consumed by a count command. */
export interface WireCount {
  /** Matches added in this slice. */
  matches: number;
  /** Next source offset, which can be less than a fixed row block for long text. */
  next: number;
}

/** A command returns a count, window, acknowledgement or an error message. */
export type SearchReply =
  | { ok: true; value?: number | WireWindow | WireCount }
  | { ok: false; error: string };
