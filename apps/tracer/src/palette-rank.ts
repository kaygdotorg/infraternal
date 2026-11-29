// SPDX-License-Identifier: AGPL-3.0-only
/** The command palette's title ranking rule (#442): exact and prefix title matches lead, then other word matches. */
import { paletteSearchDocument, paletteSearchMatches, paletteSearchMatchesExactly, paletteSearchWords } from "./palette-search";

/** A palette row as far as ranking is concerned: the group it is listed under and, optionally, its own title. */
export interface Rankable {
  group: string;
  /** The row's own name when `label` is a longer trail ("Terminal › The Infraternal Multiplexer" has the title "The Infraternal Multiplexer"). */
  title?: string | undefined;
}

/** A leading article does not change the words a person uses to find a title. */
const LEADING_ARTICLE = /^(?:the|a|an) /;

/**
 * True when every query word appears in the title, in any order and with the palette's punctuation and typo rules.
 */
export function titleMatches(title: string, needle: string): boolean {
  const words = paletteSearchWords(needle);
  return words.length > 0 && paletteSearchMatches(paletteSearchDocument(title), words);
}

/**
 * Moves groups with an exact title match first, prefix matches second, and other word matches third. Rows in a group stay
 * together, and every tie keeps its original order. With no title match, it returns the same array without copying it.
 */
export function rankByTitle<T extends Rankable>(rows: T[], needle: string): T[] {
  const words = paletteSearchWords(needle);
  if (!words.length) return rows;
  let ranks: Map<string, number> | undefined;
  for (const row of rows) {
    if (row.title === undefined) continue;
    const rank = titleRank(row.title, words);
    if (rank === undefined) continue;
    const groupRanks = ranks ??= new Map();
    const current = groupRanks.get(row.group);
    if (current === undefined || rank < current) groupRanks.set(row.group, rank);
  }
  if (!ranks) return rows;
  const exact: T[] = [], prefix: T[] = [], wordsMatch: T[] = [], typo: T[] = [], rest: T[] = [];
  for (const row of rows) {
    const rank = ranks.get(row.group);
    if (rank === 0) exact.push(row);
    else if (rank === 1) prefix.push(row);
    else if (rank === 2) wordsMatch.push(row);
    else if (rank === 3) typo.push(row);
    else rest.push(row);
  }
  return [...exact, ...prefix, ...wordsMatch, ...typo, ...rest];
}

/** Exact and prefix titles outrank unordered matches, which outrank a one-letter typo. */
function titleRank(title: string, words: readonly string[]): number | undefined {
  const document = paletteSearchDocument(title);
  const phrase = words.join(" ");
  const full = document.text;
  const withoutArticle = full.replace(LEADING_ARTICLE, "");
  if (full === phrase || withoutArticle === phrase) return 0;
  if (full.startsWith(phrase) || withoutArticle.startsWith(phrase)) return 1;
  if (paletteSearchMatchesExactly(document, words)) return 2;
  if (paletteSearchMatches(document, words)) return 3;
  return undefined;
}
