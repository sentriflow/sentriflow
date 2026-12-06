// packages/core/test/helpers/quote-in-word.ts
//
// An oracle for the line lexer's quote rule, built on the 0.16.0 scanners
// (./scanners-0.16.0.ts), which open a quoted string at every `"` and `'`
// outside one. The lexer does not open one at a quote right after a letter, a
// combining mark, a digit, a backslash or another such quote (`l'admin`, `19"`):
// that quote is a character of its word. Here such a quote is hidden from the
// 0.16.0 scanner behind a private-use character and put back in its answer, so
// the scanner's word boundaries and grouping are reused as they were.

import * as old from './scanners-0.16.0';

const NAME_CHAR = /[\p{L}\p{M}\p{N}]/u;

/** Two private-use characters that `line` does not hold, standing in for `"` and `'`. */
const marksFor = (line: string): [string, string] => {
  const marks: string[] = [];
  for (let c = 0xe000; marks.length < 2; c++) {
    const ch = String.fromCharCode(c);
    if (!line.includes(ch)) marks.push(ch);
  }
  return [marks[0] ?? '\uE000', marks[1] ?? '\uE001'];
};

export interface HiddenQuotes {
  /** The line with each quote that is a character of its word replaced by a mark. */
  line: string;
  /** Whether any quote was replaced. */
  hidden: boolean;
  /** `text` with the marks turned back into the quotes they stand for. */
  restore: (text: string) => string;
}

/** Separators of `scanWords` (space, tab, line feed, vertical tab, form feed, carriage return). */
const PLAIN_SEPARATOR = /[ \t\n\v\f\r]/;
/** Separators of `parseParameters`: JavaScript whitespace but U+1680, U+2028, U+2029 and U+FEFF. */
const PARAMS_SEPARATOR = /[^\S\u1680\u2028\u2029\uFEFF]/;

/**
 * Hides the quotes of `line` that the lexer reads as characters of a word: a quote right after a
 * letter, combining mark, digit, backslash or such a quote, and every later quote of a word that holds
 * one. `separator` ends a word.
 */
export const hideQuotesInWords = (line: string, separator: RegExp = PLAIN_SEPARATOR): HiddenQuotes => {
  const [double, single] = marksFor(line);
  let out = '';
  let quote = '';
  let hidden = false;
  /** The current word holds a hidden quote. */
  let wordHides = false;
  /** What the character before this one was, outside a quoted string. */
  let before: 'closing' | 'in-word' | 'other' = 'other';
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] ?? '';
    if (quote) {
      out += ch;
      if (ch === quote) {
        quote = '';
        before = 'closing';
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      // the code point before the quote: a surrogate pair is one letter
      const low = line.charCodeAt(i - 1);
      const high = line.charCodeAt(i - 2);
      const pair = low >= 0xdc00 && low <= 0xdfff && high >= 0xd800 && high <= 0xdbff;
      const prev = pair ? line.slice(i - 2, i) : (line[i - 1] ?? '');
      const inWord =
        i > 0 && !separator.test(prev) && before !== 'closing' && (wordHides || before === 'in-word' || prev === '\\' || NAME_CHAR.test(prev));
      if (inWord) {
        out += ch === '"' ? double : single;
        hidden = true;
        wordHides = true;
        before = 'in-word';
        continue;
      }
      quote = ch;
      out += ch;
      before = 'other';
      continue;
    }
    if (separator.test(ch)) wordHides = false;
    out += ch;
    before = 'other';
  }
  return {
    line: out,
    hidden,
    restore: (text) => text.split(double).join('"').split(single).join("'"),
  };
};

/** `parseParameters` of 0.16.0 with the lexer's quote rule. */
export const parseParameters = (line: string): string[] => {
  const h = hideQuotesInWords(line, PARAMS_SEPARATOR);
  return old.parseParameters(h.line).map(h.restore);
};

/** `collapseStatementSpacing` of 0.16.0 with the lexer's quote rule. */
export const collapseStatementSpacing = (line: string): string => {
  const h = hideQuotesInWords(line);
  return h.restore(old.collapseStatementSpacing(h.line));
};

/** `quotedParams` of 0.16.0 with the lexer's quote rule. */
export const quotedParams = (text: string): boolean[] => old.quotedParams(hideQuotesInWords(text, PARAMS_SEPARATOR).line);

/**
 * `tokenize` of 0.16.0 with the lexer's quote rule: its word boundaries and
 * `quoted` flags on the line with the in-word quotes hidden, and each word
 * made from the line as written, as 0.16.0 made it (lower case of the slice,
 * quotes removed, a trailing run of `;` and `{` cut).
 */
export const tokenize = (line: string): old.Token[] => {
  const hidden = hideQuotesInWords(line);
  if (!hidden.hidden) return old.tokenize(line);
  return old.tokenize(hidden.line).map((t) => {
    let word = line.slice(t.start, t.end).toLowerCase().replace(/["']/g, '');
    let cut = word.length;
    while (cut > 0 && (word.charCodeAt(cut - 1) === 59 || word.charCodeAt(cut - 1) === 123)) cut--;
    word = word.slice(0, cut);
    return { start: t.start, end: t.end, word, quoted: t.quoted };
  });
};
