// packages/core/src/engine/secrets/tokens.ts
//
// Tokens: the words of a line, as the masking reads them.

import { scanWords, scanWordsOpeningEveryQuote, type Word } from '../../parser/lexLine';

/**
 * A word of a line, as `tokenize` splits it.
 * @internal
 */
export interface Token {
  /** Offset of the token's first character in the line. */
  start: number;
  /** Offset after the token's last character. */
  end: number;
  /** Lower-cased word without quotes and without a trailing `;` or `{` (for comparing only: its length may differ). */
  word: string;
  /** The token starts with a quote. */
  quoted: boolean;
}

/**
 * Lower case with offsets kept: `toLowerCase` keeps the length of every
 * character but U+0130 (dotted capital I), which is lowered as ASCII only.
 */
export const asciiLower = (s: string): string => (s.includes('\u0130') ? s.replace(/[A-Z]+/g, (m) => m.toLowerCase()) : s.toLowerCase());

/**
 * A word's comparison form: lower case, no quote character, no trailing run
 * of `;` and `{`. A word the lexer removed quotes from is lowered as written,
 * quotes included, and the quotes removed after: a quote changes how
 * `toLowerCase` reads its neighbours (a capital sigma before it is final; lone
 * surrogates on its two sides are not one character).
 */
const tokenWord = (line: string, w: Word): string => {
  // `text` is shorter than the word's span exactly when quotes were removed
  let word = (w.text.length === w.end - w.start ? w.text : line.slice(w.start, w.end)).toLowerCase();
  if (word.includes('"') || word.includes("'")) word = word.replace(/["']/g, '');
  // cut by index: a `[;{]+$` pattern backtracks on a long run (quadratic)
  let cut = word.length;
  while (cut > 0 && (word.charCodeAt(cut - 1) === 59 || word.charCodeAt(cut - 1) === 123)) cut--;
  return cut === word.length ? word : word.slice(0, cut);
};

/**
 * The words of a line as the line lexer's `scanWords` reads them: space,
 * tab, line feed, vertical tab, form feed and carriage return separate words,
 * a quote (`"` or `'`) at the start of a word or after punctuation groups
 * words up to the same quote, with no escapes, and a quote right after a
 * letter or digit (`l'admin`) is a character of the word. Each token keeps
 * its offsets in the line.
 * @internal
 */
export const tokenize = (line: string): Token[] =>
  scanWords(line).map((w) => ({ start: w.start, end: w.end, word: tokenWord(line, w), quoted: w.quoted }));

/** A way to split a line into tokens: `tokenize`, or `tokenizeOpeningEveryQuote`. @internal */
export type Tokenizer = (line: string) => Token[];

/**
 * The words of a line with every quote outside a quoted string opening one
 * (`scanWordsOpeningEveryQuote`): the other reading of a quote inside a word.
 * @internal
 */
export const tokenizeOpeningEveryQuote = (line: string): Token[] =>
  scanWordsOpeningEveryQuote(line).map((w) => ({ start: w.start, end: w.end, word: tokenWord(line, w), quoted: w.quoted }));

/**
 * Whether `line` holds a quote that `tokenize` keeps as a character of a
 * word (`l'admin`, `19"`). Such a quote is ambiguous: it may have been meant
 * to open a quoted string. Secrets are looked for in both readings of the
 * line, and what either finds is masked, so reading the quote as a
 * character never shows what reading it as a string start masked.
 * @internal
 */
export const hasQuoteInWord = (line: string): boolean =>
  (line.includes("'") || line.includes('"')) && scanWords(line).some((w) => w.text.includes("'") || w.text.includes('"'));
