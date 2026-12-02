// SPDX-License-Identifier: AGPL-3.0-only
/** @file Requests and replies exchanged with the dedicated catalogue worker. */

/** Generated asset paths relative to the worker and the distribution root. */
export const SEARCH_LOADER_PATH = "search/infraternal_search.js";
/** The compiled Rust module the generated loader opens. */
export const SEARCH_WASM_PATH = "search/infraternal_search_bg.wasm";
/** Stable lazy module-worker entry emitted by the Tracer build. */
export const SEARCH_WORKER_PATH = "search.worker.on-demand.js";

/** Count offsets advance by this many source rows. */
export const SEARCH_COUNTS = 128;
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

/** A command returns a count, window, acknowledgement or an error message. */
export type SearchReply =
  | { ok: true; value?: number | WireWindow }
  | { ok: false; error: string };
