// packages/core/src/parser/lexLine.ts

// Sanitizer.ts imports `scanParameters` back; neither module calls the other at load time.
import { isControlChar } from './controlChars';
import { sanitizeText } from './Sanitizer';

/**
 * A word of a line.
 *
 * A `"` or `'` at the start of a word, or after punctuation (`name="a b"`),
 * opens a quoted string, up to the same character, with no escapes; an
 * unclosed quote runs to the end of the line. A quote right after a letter
 * or a digit (`l'admin`, `19"`) is a character of the word. Separators outside
 * quoted strings end a word.
 */
export interface Word {
    /**
     * The word with its quote characters removed, case kept. Under
     * {@link lexLine} it reads as in the sanitized line: control characters
     * are removed, and a Unicode space inside quotes is a space.
     */
    text: string;
    /** Offset of the word's first character in the scanned string (a quote included). */
    start: number;
    /** Offset after the word's last character in the scanned string (a quote included). */
    end: number;
    /** The word starts with a quote. */
    quoted: boolean;
}

/** One line, lexed once: the views the parser and the rules read. */
export interface LexedLine {
    /** `sanitizeText(raw)`. */
    sanitized: string;
    /** `sanitized` with each run of spaces and tabs outside quoted strings replaced by one space. */
    id: string;
    /** The words of the line; offsets index the raw line. */
    words: Word[];
}

const SPACE = 32;
const TAB = 9;
const DOUBLE_QUOTE = 34;
const SINGLE_QUOTE = 39;
const BACKSLASH = 92;

/** Letters, combining marks and digits beyond ASCII. */
const NAME_CHAR = /[\p{L}\p{M}\p{N}]/u;

/** A letter, combining mark or digit (`c` a code point). */
const isNameChar = (c: number): boolean =>
    (c >= 48 && c <= 57) || ((c | 32) >= 97 && (c | 32) <= 122) || (c >= 128 && NAME_CHAR.test(String.fromCodePoint(c)));

/**
 * The code point that ends at offset `at` of `text`: a surrogate pair is read
 * whole. `before`: offset of the character read before `at` (by default
 * `at - 1`; further back when the characters between are skipped), or -1.
 */
const codePointEndingAt = (text: string, at: number, before = at - 1): number => {
    const c = text.charCodeAt(at);
    if (c >= 0xdc00 && c <= 0xdfff && before >= 0) {
        const high = text.charCodeAt(before);
        if (high >= 0xd800 && high <= 0xdbff) return (high - 0xd800) * 0x400 + (c - 0xdc00) + 0x10000;
    }
    return c;
};

/**
 * The one rule for where a quoted string starts, read outside one: whether
 * the quote character `c` (`"` or `'`) opens one. `atWordStart`: nothing of
 * its word comes before it. `prev`: the character (code point) before it in
 * its word, or -1 right after a closing quote. `afterQuoteInWord`: an earlier
 * quote of the word is a character of it.
 *
 * A quote opens a quoted string at the start of a word, and after
 * punctuation where a value starts (`name="a b"`, `["a"]`, `{"k":"v"}`). A
 * quote right after a letter, a digit, a backslash or a quote that is itself
 * a character of the word is a character of the word: an apostrophe
 * (`l'admin`) or an inch mark (`19"`) never swallows the rest of the line.
 * Once a word holds such a quote, every later quote of the word is one too
 * (`a'=b='c` is one word).
 */
const opensQuote = (c: number, atWordStart: boolean, prev: number, afterQuoteInWord: boolean): boolean =>
    (c === DOUBLE_QUOTE || c === SINGLE_QUOTE) &&
    (atWordStart ||
        (!afterQuoteInWord && !(prev === SINGLE_QUOTE || prev === DOUBLE_QUOTE || prev === BACKSLASH || isNameChar(prev))));

/** Space, tab, line feed, vertical tab, form feed and carriage return. */
const isAsciiSeparator = (c: number): boolean => c === SPACE || (c >= 9 && c <= 13);

/** Control characters `sanitizeText` removes: all of C0 but tab, line feed and carriage return, and DEL. */
const isControl = isControlChar;

/** Unicode spaces `sanitizeText` replaces with a space. */
const isUnicodeSpace = (c: number): boolean =>
    c === 0xa0 || (c >= 0x2000 && c <= 0x200a) || c === 0x202f || c === 0x205f || c === 0x3000;

/**
 * How {@link scan} reads characters:
 * - `PLAIN`: separators are space, tab, line feed, vertical tab, form feed and carriage return;
 * - `PARAMS`: those and the Unicode spaces (JavaScript `\s` but U+1680, U+2028, U+2029, U+FEFF);
 * - `SANITIZE`: as `sanitizeText` leaves the text: control characters skipped, Unicode spaces
 *   separate words (and read as a space inside quotes).
 */
type Mode = 0 | 1 | 2;
const PLAIN: Mode = 0;
const PARAMS: Mode = 1;
const SANITIZE: Mode = 2;

/** Separators of a sanitized line: space, tab, line feed, carriage return and the Unicode spaces. */
const isSanitizedSeparator = (c: number): boolean =>
    c === SPACE || c === 9 || c === 10 || c === 13 || isUnicodeSpace(c);

/** Whether `c` separates words outside quotes in `mode`. */
const isSeparator = (c: number, mode: Mode): boolean =>
    mode === SANITIZE
        ? isSanitizedSeparator(c)
        : isAsciiSeparator(c) || (mode === PARAMS && isUnicodeSpace(c));

/** Characters `String.prototype.trim` removes (ECMAScript WhiteSpace and LineTerminator). */
const isTrimmed = (c: number): boolean =>
    isAsciiSeparator(c) ||
    isUnicodeSpace(c) ||
    c === 0x1680 ||
    c === 0x2028 ||
    c === 0x2029 ||
    c === 0xfeff;

/**
 * The one word scanner. Reads `text` from `from` to `to`; `mode` sets the
 * separators and, for `SANITIZE`, reads the text as `sanitizeText`
 * leaves it. `everyQuote`: every quote outside a quoted string opens one,
 * also one that {@link opensQuote} keeps as a character of its word.
 * `strings`: receives the offsets of each closed quoted string, its quotes
 * included (start, then end).
 */
const scan = (text: string, from: number, to: number, mode: Mode, everyQuote = false, strings?: number[]): Word[] => {
    const sanitize = mode === SANITIZE;
    const words: Word[] = [];
    let start = -1; // start of the current word, or -1
    let end = -1; // offset after the word's last character that is not skipped
    let kept = -1; // offset of the word's character before the one at `end - 1` (skipped characters left out), or -1
    let quoted = false;
    let quote = 0;
    let closed = -1; // offset of the last closing quote
    let opened = -1; // offset of the quote that opened the current quoted string
    let quoteInWord = false; // the current word holds a quote that is a character of it
    let out = ''; // the word's text up to `seg`
    let seg = -1; // start of the pending run of text characters, or -1
    for (let i = from; i < to; i++) {
        const c = text.charCodeAt(i);
        if (sanitize && isControl(c)) {
            if (seg >= 0) {
                out += text.slice(seg, i);
                seg = -1;
            }
            continue;
        }
        if (quote === 0 && isSeparator(c, mode)) {
            if (start >= 0) {
                if (seg >= 0) out += text.slice(seg, end);
                words.push({ text: out, start, end, quoted });
                start = -1;
                seg = -1;
                out = '';
            }
            continue;
        }
        const atWordStart = start < 0;
        // offset of the word's character before `c` (skipped characters left out)
        const last = end - 1;
        const beforeLast = kept;
        if (atWordStart) {
            start = i;
            quoted = opensQuote(c, true, -1, false);
            quoteInWord = false;
        }
        kept = atWordStart ? -1 : last;
        end = i + 1;
        const isQuote = c === DOUBLE_QUOTE || c === SINGLE_QUOTE;
        if (
            quote === 0
                ? isQuote &&
                  opensQuote(
                      c,
                      atWordStart || everyQuote,
                      atWordStart || last === closed ? -1 : codePointEndingAt(text, last, beforeLast),
                      quoteInWord
                  )
                : c === quote
        ) {
            // an opening or closing quote: not part of the text
            if (seg >= 0) {
                out += text.slice(seg, i);
                seg = -1;
            }
            if (quote !== 0) {
                closed = i;
                strings?.push(opened, i + 1);
            } else {
                opened = i;
            }
            quote = quote === 0 ? c : 0;
        } else if (quote === 0 && isQuote) {
            // a quote that is a character of its word
            quoteInWord = true;
            if (seg < 0) seg = i;
        } else if (sanitize && quote !== 0 && isUnicodeSpace(c)) {
            if (seg >= 0) out += text.slice(seg, i);
            out += ' ';
            seg = -1;
        } else if (seg < 0) {
            seg = i;
        }
    }
    if (start >= 0) {
        if (seg >= 0) out += text.slice(seg, end);
        words.push({ text: out, start, end, quoted });
    }
    return words;
};

/**
 * Splits `text` into words. Separators are space, tab, line feed, vertical
 * tab, form feed and carriage return. A `"` or `'` at the start of a word or
 * after punctuation opens a quoted string, up to the same character, with no
 * escapes; an unclosed quote runs to the end. A quote right after a letter
 * or a digit (`l'admin`, `19"`) is a character of the word. A word of only
 * quotes (`""`) is a word with empty `text`. Offsets index `text`.
 */
export function scanWords(text: string): Word[] {
    return scan(text, 0, text.length, PLAIN);
}

/**
 * The words of `text` as {@link scanWords} splits them, but with every `"`
 * or `'` outside a quoted string opening one, also a quote right after a
 * letter or digit. Such a quote is ambiguous: secret masking reads a line
 * both ways and masks what either reading finds; the secret storage rules
 * read their quote flags both ways too.
 */
export function scanWordsOpeningEveryQuote(text: string): Word[] {
    return scan(text, 0, text.length, PLAIN, true);
}

/**
 * The quoted strings of `text` that close, as {@link scanWords} reads them:
 * offsets of the opening quote and after the closing one. A quote that
 * stays a character of its word (`l'admin`) opens none.
 * @internal
 */
export function quotedStrings(text: string): { start: number; end: number }[] {
    const offsets: number[] = [];
    scan(text, 0, text.length, PLAIN, false, offsets);
    const out: { start: number; end: number }[] = [];
    for (let k = 0; k + 1 < offsets.length; k += 2) out.push({ start: offsets[k] ?? 0, end: offsets[k + 1] ?? 0 });
    return out;
}

/**
 * The words of `line` as given (nothing removed or trimmed), separated by
 * JavaScript whitespace other than U+1680, U+2028, U+2029 and U+FEFF: the
 * words behind `parseParameters`.
 * @internal
 */
export function scanParameters(line: string): Word[] {
    return scan(line, 0, line.length, PARAMS);
}

/**
 * `line` with each run of spaces and tabs outside quoted strings replaced by
 * one space. Quoted strings start where {@link opensQuote} says, as in the
 * words of the line. For a sanitized line (the parser's `id`).
 * @internal
 */
export const collapseSpacing = (line: string): string => {
    if (!line.includes('\t') && !line.includes('  ')) return line;
    let out = '';
    let seg = 0; // start of the text not yet copied to `out`
    let quote = 0;
    let closed = -1; // offset of the last closing quote
    let quoteInWord = false; // the current word holds a quote that is a character of it
    let run = -1; // start of the current run of spaces and tabs, or -1
    for (let i = 0; i < line.length; i++) {
        const c = line.charCodeAt(i);
        if (quote !== 0) {
            if (c === quote) {
                quote = 0;
                closed = i;
            }
            continue;
        }
        if (c === SPACE || c === TAB) {
            if (run < 0) run = i;
            continue;
        }
        if (run >= 0) {
            if (i - run > 1 || line.charCodeAt(run) === TAB) {
                out += `${line.slice(seg, run)} `;
                seg = i;
            }
            run = -1;
        }
        const before = i === 0 ? SPACE : codePointEndingAt(line, i - 1);
        const atWordStart = isSeparator(before, PARAMS);
        if (atWordStart) quoteInWord = false;
        if (opensQuote(c, atWordStart, i - 1 === closed ? -1 : before, quoteInWord)) quote = c;
        else if (c === DOUBLE_QUOTE || c === SINGLE_QUOTE) quoteInWord = true;
    }
    // a run at the end (not in a trimmed line) becomes one space
    if (run >= 0 && (line.length - run > 1 || line.charCodeAt(run) === TAB)) return `${out}${line.slice(seg, run)} `;
    return out + line.slice(seg);
};

/**
 * Lexes one line of a configuration.
 *
 * - `sanitized` is `sanitizeText(raw)`.
 * - `id` is `sanitized` with each run of spaces and tabs outside quoted
 *   strings replaced by one space.
 * - `words` are the words of the sanitized line, as {@link scanWords} splits
 *   them, with offsets into `raw`: control characters are skipped, the
 *   Unicode spaces `sanitizeText` replaces separate words (and read as a space
 *   inside quotes), and what the trim removes from the ends is not read.
 */
export function lexLine(raw: string): LexedLine {
    const sanitized = sanitizeText(raw);
    let from = 0;
    let to = raw.length;
    while (from < to) {
        const c = raw.charCodeAt(from);
        if (!isControl(c) && !isTrimmed(c)) break;
        from++;
    }
    while (to > from) {
        const c = raw.charCodeAt(to - 1);
        if (!isControl(c) && !isTrimmed(c)) break;
        to--;
    }
    return { sanitized, id: collapseSpacing(sanitized), words: scan(raw, from, to, SANITIZE) };
}

/** The `text` of every word whose `text` is not empty: a statement's parameters. */
export function paramsOf(words: readonly Word[]): string[] {
    const params: string[] = [];
    for (const word of words) {
        if (word.text !== '') params.push(word.text);
    }
    return params;
}
