// packages/core/src/parser/lexLine.ts

// Sanitizer.ts imports `scanParameters` back; neither module calls the other at load time.
import { sanitizeText } from './Sanitizer';

/**
 * A word of a line.
 *
 * A `"` or `'` outside a quoted string opens one, up to the same character,
 * with no escapes; an unclosed quote runs to the end of the line. Separators
 * outside quoted strings end a word.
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

/** Space, tab, line feed, vertical tab, form feed and carriage return. */
const isAsciiSeparator = (c: number): boolean => c === SPACE || (c >= 9 && c <= 13);

/** Control characters `sanitizeText` removes: all of C0 but tab, line feed and carriage return, and DEL. */
const isControl = (c: number): boolean =>
    (c <= 31 && c !== 9 && c !== 10 && c !== 13) || c === 127;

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
 * leaves it.
 */
const scan = (text: string, from: number, to: number, mode: Mode): Word[] => {
    const sanitize = mode === SANITIZE;
    const words: Word[] = [];
    let start = -1; // start of the current word, or -1
    let end = -1; // offset after the word's last character that is not skipped
    let quoted = false;
    let quote = 0;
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
        if (start < 0) {
            start = i;
            quoted = c === DOUBLE_QUOTE || c === SINGLE_QUOTE;
        }
        end = i + 1;
        if (quote === 0 ? c === DOUBLE_QUOTE || c === SINGLE_QUOTE : c === quote) {
            // an opening or closing quote: not part of the text
            if (seg >= 0) {
                out += text.slice(seg, i);
                seg = -1;
            }
            quote = quote === 0 ? c : 0;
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
 * tab, form feed and carriage return. A `"` or `'` outside a quoted string
 * opens one, up to the same character, with no escapes; an unclosed quote
 * runs to the end. A word of only quotes (`""`) is a word with empty `text`.
 * Offsets index `text`.
 */
export function scanWords(text: string): Word[] {
    return scan(text, 0, text.length, PLAIN);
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

/** `line` with each run of spaces and tabs outside quoted strings replaced by one space. */
const collapseSpacing = (line: string): string => {
    if (!line.includes('\t') && !line.includes('  ')) return line;
    let out = '';
    let seg = 0; // start of the text not yet copied to `out`
    let quote = 0;
    let run = -1; // start of the current run of spaces and tabs, or -1
    for (let i = 0; i < line.length; i++) {
        const c = line.charCodeAt(i);
        if (quote !== 0) {
            if (c === quote) quote = 0;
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
        if (c === DOUBLE_QUOTE || c === SINGLE_QUOTE) quote = c;
    }
    // `line` is trimmed, so it never ends in a run of spaces or tabs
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
