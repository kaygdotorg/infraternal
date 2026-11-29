// SPDX-License-Identifier: AGPL-3.0-only
/** The command palette's indexed text and word matcher. It runs once per query and row, so indexing stays cheap while typing. */

/** Text kept for one palette row: searchable words in display order, plus the words used for typo checks. */
export interface PaletteSearchDocument {
  /** Lowercase words separated by one space. Punctuation has no search meaning. */
  text: string;
  /** The same words as `text`, kept so typo checks do not split a row on every key press. */
  words: string[];
}

/** Words are Unicode letters or numbers; punctuation and whitespace split words. */
const WORD = /[\p{L}\p{N}]+/gu;

/** Builds a row's search document once, when the palette indexes the row. */
export function paletteSearchDocument(value: string): PaletteSearchDocument {
  const words = value.toLowerCase().match(WORD) ?? [];
  return { text: words.join(" "), words };
}

/** Turns user input into unique lowercase words; their order does not affect a match. */
export function paletteSearchWords(query: string): string[] {
  const words = query.toLowerCase().match(WORD) ?? [];
  return [...new Set(words)];
}

/** True when every query word appears as a substring of a row word, without typo tolerance. */
export function paletteSearchMatchesExactly(document: PaletteSearchDocument, queryWords: readonly string[]): boolean {
  return queryWords.every((word) => document.text.includes(word));
}

/** True when every query word appears in any order, with one spelling error allowed. */
export function paletteSearchMatches(document: PaletteSearchDocument, queryWords: readonly string[]): boolean {
  return queryWords.every((wanted) => document.text.includes(wanted)
    || document.words.some((word) => oneEditAway(wanted, word)));
}

/** True when `wanted` and `word` differ by one insertion, deletion, replacement or adjacent letter swap. */
function oneEditAway(wanted: string, word: string): boolean {
  if (Math.abs(wanted.length - word.length) > 1) return false;
  let left = 0, right = 0, edits = 0;
  while (left < wanted.length && right < word.length) {
    if (wanted[left] === word[right]) { left++; right++; continue; }
    if (++edits > 1) return false;
    if (wanted.length === word.length && wanted[left + 1] === word[right] && wanted[left] === word[right + 1]) {
      // One adjacent swap counts as one typo, like the other single-letter edits.
      left += 2; right += 2;
    } else if (wanted.length > word.length) left++;
    else if (wanted.length < word.length) right++;
    else { left++; right++; }
  }
  if (left < wanted.length || right < word.length) edits++;
  return edits === 1;
}
