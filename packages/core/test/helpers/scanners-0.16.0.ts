// packages/core/test/helpers/scanners-0.16.0.ts
//
// The four line scanners as released in 0.16.0, kept unchanged as oracles for
// the line lexer (packages/core/src/parser/lexLine.ts) for one release:
// - `collapseStatementSpacing` and `parseParameters` from
//   packages/core/src/parser/Sanitizer.ts,
// - `tokenize` (with its `Token` type) from packages/core/src/engine/secrets/tokens.ts,
// - `quotedParams` from packages/rules-default/src/common/secret-storage.ts.
// The function bodies are verbatim; only the imports and the `@internal` tags differ.

import { MAX_LINE_LENGTH } from '../../src/constants';

/**
 * A statement's id: its sanitized text with each run of spaces and tabs
 * outside quoted strings replaced by one space, so `snmp-server  community`
 * and `snmp-server\tcommunity` are the same statement as
 * `snmp-server community`. Quoted strings are kept as written, and a quote
 * opens and closes as in {@link parseParameters} (a `"` or `'` anywhere
 * outside a quoted string opens one, up to the same character; an unclosed
 * quote runs to the end of the line). Text without a tab or two spaces in a
 * row is returned unchanged.
 *
 * @param line The sanitized line (no leading or trailing whitespace).
 */
export function collapseStatementSpacing(line: string): string {
    if (!line.includes('\t') && !line.includes('  ')) return line;
    let out = '';
    let quote = '';
    let space = false;
    for (const char of line) {
        if (quote) {
            out += char;
            if (char === quote) quote = '';
            continue;
        }
        if (char === ' ' || char === '\t') {
            space = true;
            continue;
        }
        if (space) {
            out += ' ';
            space = false;
        }
        if (char === '"' || char === "'") quote = char;
        out += char;
    }
    return space ? `${out} ` : out;
}

/**
 * Parses a line into parameters, handling quoted strings properly.
 * This addresses M-3 where simple split(/\s+/) breaks on quoted passwords/descriptions.
 *
 * SEC-006: Added explicit length check to prevent DoS via very long strings.
 * While upstream MAX_LINE_LENGTH provides protection, direct calls could bypass it.
 *
 * @param line The sanitized line to parse into parameters.
 * @returns An array of parameter strings.
 */
export function parseParameters(line: string): string[] {
    // SEC-006: Explicit length check to prevent DoS on direct calls
    // that might bypass upstream line length validation
    if (line.length > MAX_LINE_LENGTH) {
        // Return truncated line as single parameter rather than processing
        return [line.slice(0, MAX_LINE_LENGTH)];
    }

    const params: string[] = [];
    let current = '';
    let inQuote = false;
    let quoteChar = '';

    for (let i = 0; i < line.length; i++) {
        const char = line[i];
        if (!char) continue;

        if (!inQuote && (char === '"' || char === "'")) {
            // Start of quoted string
            inQuote = true;
            quoteChar = char;
        } else if (inQuote && char === quoteChar) {
            // End of quoted string
            inQuote = false;
            quoteChar = '';
        } else if (!inQuote && /\s/.test(char)) {
            // Whitespace outside quotes - end of parameter
            if (current.length > 0) {
                params.push(current);
                current = '';
            }
        } else {
            // Regular character - add to current parameter
            current += char;
        }
    }

    // Don't forget the last parameter
    if (current.length > 0) {
        params.push(current);
    }

    return params;
}

/**
 * A word of a line, as `tokenize` splits it.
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
 * Splits a line like the parser's `parseParameters`: whitespace separates
 * words, a quote (`"` or `'`) groups words up to the same quote, with no
 * escapes. Each token keeps its offsets in the line.
 */
export const tokenize = (line: string): Token[] => {
  const tokens: Token[] = [];
  let start = -1;
  let quote = 0;
  let quoted = false;
  const push = (end: number): void => {
    let word = line.slice(start, end).toLowerCase();
    if (quoted || word.includes('"') || word.includes("'")) word = word.replace(/["']/g, '');
    const last = word.charCodeAt(word.length - 1);
    if (last === 59 || last === 123) {
      // trailing `;` or `{`, cut by index: a `[;{]+$` pattern backtracks on a long run (quadratic)
      let cut = word.length - 1;
      while (cut > 0 && (word.charCodeAt(cut - 1) === 59 || word.charCodeAt(cut - 1) === 123)) cut--;
      word = word.slice(0, cut);
    }
    tokens.push({ start, end, word, quoted });
    start = -1;
  };
  for (let i = 0; i < line.length; i++) {
    const c = line.charCodeAt(i);
    if (quote !== 0) {
      if (c === quote) quote = 0;
      continue;
    }
    // space, tab, line feed, vertical tab, form feed, carriage return
    if (c === 32 || (c >= 9 && c <= 13)) {
      if (start >= 0) push(i);
      continue;
    }
    const isQuote = c === 34 || c === 39; // `"` or `'`
    if (start < 0) {
      start = i;
      quoted = isQuote;
    }
    if (isQuote) quote = c;
  }
  if (start >= 0) push(line.length);
  return tokens;
};

/**
 * For each parameter of `text`, whether it starts with a quote. Splits the
 * text as the parser's `parseParameters` does (quotes group words, no
 * escapes), so index `i` matches `node.params[i]`.
 */
export const quotedParams = (text: string): boolean[] => {
  const out: boolean[] = [];
  let length = 0;
  let quotedStart = false;
  let quote = '';
  for (const ch of text) {
    if (quote === '' && (ch === '"' || ch === "'")) {
      if (length === 0) quotedStart = true;
      quote = ch;
    } else if (quote !== '' && ch === quote) {
      quote = '';
    } else if (quote === '' && /\s/.test(ch)) {
      if (length > 0) out.push(quotedStart);
      length = 0;
      quotedStart = false;
    } else {
      length++;
    }
  }
  if (length > 0) out.push(quotedStart);
  return out;
};
