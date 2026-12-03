// SPDX-License-Identifier: AGPL-3.0-only
/** @file D425 catalogue interface shared by the palette and list filters. */

/** One catalogue row. The caller owns its label, selection and action. */
export interface SearchRow {
  /** A unique unsigned 32-bit ID, stable for the life of the catalogue row. */
  readonly id: number;
  /** Text to match, including any aliases, group names or descriptions. */
  readonly text: string;
  /** Title used for ranking and matching. Rows without a title can still match by text. */
  readonly title?: string;
  /** Rows sharing a group take the best rank of any matching title in that group. */
  readonly group?: string;
  /** Omit the row until the query contains a word. */
  readonly queryOnly?: boolean;
}

/** Controls the visible window of matching IDs. */
export interface SearchOptions {
  /** Ranked results or input order. Lists that have their own sort use input order. Defaults to ranked. */
  readonly order?: "ranked" | "source";
  /** Position of the first requested match. Defaults to zero. */
  readonly offset?: number;
  /** Maximum number of returned IDs. Defaults to 24 and is capped at 256. */
  readonly limit?: number;
}

/** A bounded window from the requested order and catalogue version. */
export interface SearchWindow {
  /** Stable row IDs in result order. */
  readonly ids: readonly number[];
  /** True if a following window is available. */
  readonly more: boolean;
  /** Compute the exact count on demand. A newer query or catalogue cancels it. */
  count(): Promise<number | undefined>;
}

/** One independently owned catalogue. Tracer's createSearchIndex factory opens it on demand. */
export interface SearchIndex {
  /** Replace the catalogue in source order. An invalid replacement leaves the prior catalogue intact. */
  replace(rows: readonly SearchRow[]): Promise<void>;
  /** Return the requested window. Superseded queries resolve to undefined. */
  search(query: string, options?: SearchOptions): Promise<SearchWindow | undefined>;
  /** Cancel the current search and any open count without discarding the catalogue. */
  cancel(): void;
  /** Cancel pending work and release the worker and catalogue. */
  close(): void;
}
