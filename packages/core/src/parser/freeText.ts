// packages/core/src/parser/freeText.ts
// The one reader of free-text syntax: banners and certificates, which hold text that is not
// configuration. The parser finds each block here while it builds the hierarchy and records it on the
// statement that opens it (`ConfigNode.block`); the config sanitiser reads a banner's own line with the
// same delimiter rule and the same end search.

import { tokenize, type Tokenizer } from '../engine/secrets/tokens';
import type { ConfigNode } from '../types/ConfigNode';
import { sanitizeText } from './Sanitizer';
import { isControlChar } from './controlChars';
import type { LineSearch } from './lineSearch';
import type { VendorSchema } from './VendorSchema';

/**
 * A free-text block (a banner, a certificate), as recorded on the statement that opens it. The text
 * is the end of the statement's first line (`head`), the lines after it up to `loc.endLine`, and the
 * start of the last line (`tailEnd`); `freeTextOf` assembles it.
 */
export interface FreeTextBlock {
  /**
   * How the block ends, from the vendor's definition: `delimiter` (the next occurrence of the
   * delimiter, IOS `banner motd ^C ... ^C`), `delimiter-line` (a line holding only the delimiter,
   * AOS-CX), `terminator` (a line of its own, Arista `EOF`, certificate `quit`). A value quoted over
   * several lines in the set or XML layouts is not a block: its reader joins it into one statement,
   * whose `loc` is its first line.
   */
  end: 'delimiter' | 'delimiter-line' | 'terminator';
  /** `hex` for a certificate body, `text` for anything else. */
  content: 'text' | 'hex';
  /**
   * The delimiter (`^C` also when the file holds a raw Ctrl-C), or the terminator line trimmed (`EOF`,
   * `quit`); `''` when there is none: a one-line text (ASA `banner motd Authorized access only`), an
   * empty banner, a terminator never found, a certificate body ended by its indentation.
   */
  delimiter: string;
  /** Whether the end was found. A block that was not ends on its first line, unless it is `guessed`. */
  terminated: boolean;
  /**
   * No end was found and the first line holds only the delimiter: the text is guessed to run to
   * `loc.endLine`, and the lines it covers are also parsed as statements.
   */
  guessed: boolean;
  /**
   * The free text on the first line: offsets in that line (as `rawText` holds it). Empty for a block
   * closed by a terminator line: its first line is all statement (a certificate's serial is not text).
   */
  head: { start: number; end: number };
  /** Where the text stops on the last line, before the delimiter or the terminator line (0); absent when the block has one line or its last line is all text. */
  tailEnd?: number;
}

/** What the reader found at a line: the block, and the index of its last line. */
export interface FreeTextRead {
  block: FreeTextBlock;
  endIndex: number;
}

// ---------------------------------------------------------------------------
// The delimiter rule after a statement, and the end search

/** JavaScript whitespace, as `trimStart` reads it: where the parser's statement ends. */
const isSpace = (c: string | undefined): boolean => c !== undefined && /\s/.test(c);
/** A space, a tab, or a line break. */
const isBlank = (code: number): boolean => code === 32 || (code >= 9 && code <= 13);
const isAlnum = (code: number): boolean => (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);

/** The first offset at or after `from` that is not JavaScript whitespace. */
const skipSpace = (text: string, from: number): number => {
  let at = from;
  while (at < text.length && isSpace(text[at])) at++;
  return at;
};

/**
 * The delimiter that opens free text at `at`, the first character after a statement and its spaces:
 * `''` when nothing follows or a word starts there (an ASCII letter or digit with more text right after
 * it, no space between, is one line of text, not a delimiter); `^C` as one delimiter (IOS shows Ctrl-C
 * as `^C`); any other character. `space` says what separates words in `text`: any whitespace on the
 * parser's sanitised line, which has read a raw Ctrl-C as `^C`; a space, tab or line break on the
 * sanitiser's line as written.
 */
const openingDelimiter = (text: string, at: number, space: (c: string) => boolean): string => {
  const first = text[at];
  const second = text[at + 1];
  if (first === undefined || (isAlnum(text.charCodeAt(at)) && second !== undefined && !space(second))) return '';
  return text.startsWith('^C', at) ? '^C' : first;
};

/**
 * The offset of `delimiter` at or after `from`, or -1: the end search of a banner's text. `escape` is
 * a character that escapes the one after it, itself included (AOS-Switch `\"`); `''` for none. Without
 * `escape`, a backslash escapes a `"` delimiter and nothing else. A `^C` delimiter is also found as a
 * raw Ctrl-C when the line holds no `^C`.
 */
export const delimiterAt = (text: string, delimiter: string, from: number, escape?: string): number => {
  if (delimiter === '') return -1;
  const esc = escape ?? (delimiter === '"' ? '\\' : '');
  if (esc !== '') {
    for (let i = from; i < text.length; i++) {
      if (text[i] === esc) i++;
      else if (text.startsWith(delimiter, i)) return i;
    }
    return -1;
  }
  const at = text.indexOf(delimiter, from);
  return at < 0 && delimiter === '^C' ? text.indexOf('\u0003', from) : at;
};

/** The first `"` at or after `from` that no backslash escapes, read from inside a quoted value; -1 if none. */
export const closingQuoteAt = (text: string, from: number): number => delimiterAt(text, '"', from);

/** The body of a double-quoted brace statement with a known raw keyword end and statement end. */
export const braceBannerBody = (line: string, keywordEnd: number, statementEnd: number): { start: number; end: number } | undefined => {
  const quote = skipSpace(line, keywordEnd);
  const end = statementEnd - 1;
  if (quote >= end || line[quote] !== '"' || line[end] !== '"') return undefined;
  let escape = end;
  while (escape > quote && line[escape - 1] === '\\') escape--;
  if ((end - escape) % 2 !== 0) return undefined;
  const after = skipSpace(line, statementEnd);
  if (after !== line.length && line[after] !== ';' && line[after] !== '}') return undefined;
  return { start: quote + 1, end };
};

/** A VyOS brace banner left open here and closed by a semicolon on the next line, past paired inner quotes. */
export const braceBannerContinuation = (line: string, keywordEnd: number, next: string): { open: number; close: number } | undefined => {
  const open = skipSpace(line, keywordEnd);
  if (line[open] !== '"' || closingQuoteAt(line, open + 1) >= 0) return undefined;
  let close = next.trimEnd().length - 1;
  if (next[close] !== ';') return undefined;
  close--;
  while (close > 0 && isSpace(next[close])) close--;
  if (next[close] !== '"') return undefined;
  let inner = 0;
  for (let quote = closingQuoteAt(next, 0); quote >= 0 && quote <= close; quote = closingQuoteAt(next, quote + 1)) {
    if (quote === close) return inner > 0 && inner % 2 === 0 ? { open, close } : undefined;
    const after = next[skipSpace(next, quote + 1)];
    if (after === ';' || after === '}') return undefined;
    inner++;
  }
  return undefined;
};

/** Replaces raw Ctrl-C characters with `^C`, the way IOS displays them. */
const withCaretC = (line: string): string => (line.includes('\u0003') ? line.replaceAll('\u0003', '^C') : line);

/** The offset in `raw` of offset `at` of `withCaretC(raw)`. */
const caretOffset = (raw: string, at: number): number => {
  let i = 0;
  for (let shown = 0; i < raw.length && shown < at; i++) shown += raw.charCodeAt(i) === 3 ? 2 : 1;
  return i;
};

/**
 * The offset in `raw` of character `k` of `sanitizeText(withCaretC(raw))` (the end of that text for its
 * length): a raw Ctrl-C stands for both characters of its `^C`, control characters are removed,
 * Unicode spaces are replaced one for one and the ends are trimmed.
 */
const rawOffset = (raw: string, k: number): number => {
  let shown = 0;
  let end = 0;
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if ((c !== 3 && isControlChar(c)) || (end === 0 && isSpace(raw[i]))) continue;
    shown += c === 3 ? 2 : 1;
    if (shown > k) return i;
    end = i + 1;
  }
  return end;
};

/**
 * The codes of the UTF-16 code units of `text` where the end search looks for a delimiter: those no
 * `escape` character escapes.
 */
const unescaped = (text: string, escape: string): Set<number> => {
  const units = new Set<number>();
  for (let i = 0; i < text.length; i++) {
    if (text[i] === escape) i++;
    else units.add(text.charCodeAt(i));
  }
  return units;
};

// ---------------------------------------------------------------------------
// The parser's reader

/**
 * Reads the free-text block that the vendor's definitions (`VendorSchema.opaqueBlocks`) start at line
 * `start` of `lines` (the lines as written), and finds where it ends. Undefined when no definition
 * matches the line. `indent`: the line's indentation. `search` finds the end over the lines of the
 * parse. `endsText`: where the guessed text of a banner without an end stops (see
 * `FreeTextBlock.guessed`); no guess is made without it. A block that is not terminated ends on its
 * first line, unless it is guessed.
 *
 * - `delimiter`: the first character after the statement is the delimiter (`openingDelimiter`), and
 *   the block ends on the line holding its next occurrence, which may be the first line. A `^C` that
 *   never closes is tried again as a `^` delimiter (`^Text^`). When no line closes the block and the
 *   first line holds nothing after its delimiter (`banner login ^C`), the lines after it are guessed
 *   to be its text up to the first line for which `endsText` is true.
 * - `delimiter-line`: only a lone character after the statement is a delimiter, and the block ends at
 *   the next line holding only it (AOS-CX `banner motd !`), so the text may hold the delimiter.
 * - a terminator: the block ends with the next line that matches it (Arista `EOF`). With
 *   `indentedBody` (a certificate's `quit`) the text is the following lines indented deeper than the
 *   first, and the block also ends, without a terminator, before the first line that is not.
 */
export function readFreeTextBlock(
  vendor: VendorSchema,
  lines: readonly string[],
  start: number,
  indent: number,
  search: LineSearch,
  endsText?: (index: number) => boolean
): FreeTextRead | undefined {
  const defs = vendor.opaqueBlocks;
  if (!defs) return undefined;
  const raw = lines[start] ?? '';
  const text = sanitizeText(withCaretC(raw));
  for (const def of defs) {
    const match = def.pattern.exec(text);
    if (!match) continue;
    const end = def.end;
    const block: FreeTextBlock = {
      end: end instanceof RegExp ? 'terminator' : end,
      content: /^certificate\s/i.test(text) ? 'hex' : 'text',
      delimiter: '',
      terminated: true,
      guessed: false,
      head: { start: 0, end: 0 },
    };
    const at = end instanceof RegExp ? text.length : skipSpace(text, match.index + match[0].length);
    let from = at;
    let to = text.length;
    let endIndex = start;
    let tail: number | undefined;
    if (end === 'delimiter') {
      const escape = def.escape ?? '';
      const opener = openingDelimiter(text, at, isSpace);
      const candidates = opener === '' ? [] : opener === '^C' ? ['^C', '^'] : [opener];
      let found = false;
      for (const delimiter of candidates) {
        from = at + delimiter.length;
        const close = delimiterAt(text, delimiter, from, escape);
        if (close >= 0) {
          to = close;
          endIndex = start;
        } else {
          endIndex = search.next(
            `delimiter:${delimiter}:${escape}`,
            start + 1,
            (line) => delimiterAt(withCaretC(line), delimiter, 0, escape) >= 0,
            { kind: `delimiter:${escape}`, unit: delimiter.charCodeAt(0), units: (line) => unescaped(withCaretC(line), escape) }
          );
          if (endIndex < 0) continue;
          const last = lines[endIndex] ?? '';
          tail = caretOffset(last, delimiterAt(withCaretC(last), delimiter, 0, escape));
        }
        block.delimiter = delimiter;
        found = true;
        break;
      }
      if (!found && opener !== '') {
        block.delimiter = candidates[0] ?? opener;
        from = at + block.delimiter.length;
        block.terminated = false;
        endIndex = start;
        if (endsText && text.slice(from).trim() === '') {
          block.guessed = true;
          endIndex = start + 1;
          while (endIndex < lines.length && !endsText(endIndex)) endIndex++;
          endIndex--;
        }
      }
    } else if (end === 'delimiter-line') {
      const rest = text.slice(at).trim();
      const delimiter = rest[0];
      if (delimiter !== undefined && rest.length === 1) {
        from = at + 1;
        block.delimiter = delimiter;
        endIndex = search.next(`delimiter-line:${delimiter}`, start + 1, (line) => sanitizeText(line).trim() === delimiter, {
          kind: 'delimiter-line',
          unit: delimiter.charCodeAt(0),
          units: (line) => {
            const shown = sanitizeText(line);
            return shown.length === 1 ? [shown.charCodeAt(0)] : [];
          },
        });
        if (endIndex >= 0) tail = 0;
        else {
          block.terminated = false;
          endIndex = start;
        }
      }
    } else if (!def.indentedBody) {
      // a terminator line ends the text; the first line holds none
      endIndex = search.next(`terminator:${end.source}/${end.flags}`, start + 1, (line) => end.test(sanitizeText(line)));
      if (endIndex >= 0) {
        block.delimiter = sanitizeText(lines[endIndex] ?? '');
        tail = 0;
      } else {
        block.terminated = false;
        endIndex = start;
      }
    } else {
      for (let j = start + 1; j < lines.length; j++) {
        const line = lines[j] ?? '';
        const sanitized = sanitizeText(line);
        if (sanitized.length === 0) continue;
        if (end.test(sanitized)) {
          block.delimiter = sanitized;
          tail = 0;
          endIndex = j;
          break;
        }
        if (line.search(/\S|$/) <= indent) break;
        endIndex = j;
      }
    }
    block.head = { start: rawOffset(raw, from), end: rawOffset(raw, to) };
    if (tail !== undefined) block.tailEnd = tail;
    return { block, endIndex };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// The text of a block

/**
 * The text between a free-text block's delimiters, from the node's `rawText` and `block`: the head of
 * the first line, the lines after it, and the last line up to `tailEnd`, joined by `\n` (a line's
 * `\r` dropped). A first or last part of whitespace only, the rest of a line that holds a delimiter
 * alone, is not part of the text. `''` for an empty banner; a guessed banner's guessed text.
 * Undefined for a node without `block`.
 */
export function freeTextOf(node: ConfigNode): string | undefined {
  const block = node.block;
  if (!block) return undefined;
  const lines = node.rawText.split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  const firstLine = lines[0] ?? '';
  const head = firstLine.slice(block.head.start, Math.max(block.head.start, block.head.end));
  if (lines.length === 1) return head;
  const parts = lines.slice(1);
  const lastIndex = parts.length - 1;
  if (block.tailEnd !== undefined) parts[lastIndex] = (parts[lastIndex] ?? '').slice(0, block.tailEnd);
  if (head.trim() !== '') parts.unshift(head);
  if ((parts[parts.length - 1] ?? '').trim() === '') parts.pop();
  return parts.join('\n');
}

// ---------------------------------------------------------------------------
// The sanitiser's reading of a banner's own line

/** Words after `banner` (or Huawei `header`) that name which banner it is, not its text. */
const BANNER_TYPES: ReadonlySet<string> = new Set(['motd', 'login', 'exec', 'incoming', 'slip-ppp', 'prompt-timeout', 'config-save', 'pre-login', 'post-login', 'shell']);
/** Words that open a banner's quoted text in the brace form: VyOS `pre-login "..."`, Junos `message "..."`, SR OS `pre-login-message "..."`. */
const BRACE_BANNERS: ReadonlySet<string> = new Set(['pre-login', 'post-login', 'message', 'announcement', 'pre-login-message']);
/** Words of a set line that name a banner: PAN-OS `login-banner`, Junos `message` and `announcement`, FortiOS `buffer`. */
const SET_BANNERS: ReadonlySet<string> = new Set(['banner', 'login-banner', 'message', 'announcement', 'buffer']);
const XML_BANNER = '<login-banner>';

/** The free text of a banner statement's own line, and the delimiter that ends the banner ('' when it has none). */
export interface BannerText {
  start: number;
  end: number;
  delimiter: string;
}

/**
 * Reads `banner <type> <delimiter>text<delimiter>` with the parser's delimiter rule: the first
 * character after the statement is the delimiter (`^C` counts as one), unless a word starts there
 * (ASA `banner motd Authorized access only`), which is one line of text. The line is read as written:
 * a raw Ctrl-C is its own delimiter here, which the parser names `^C`. Also Huawei `header login
 * information "..."` and SR OS `motd text "..."`; the set forms (`set system login banner pre-login
 * "..."`, Junos `set system login message "..."`, PAN-OS `set deviceconfig system login-banner "..."`,
 * FortiOS `set buffer "..."`); the PAN-OS element `<login-banner>...</login-banner>`; and the brace
 * forms (VyOS `pre-login "..."`, Junos `message "...";`), whose text runs to the last quote of the line,
 * past any quote inside it. Undefined when the line is not a banner statement. `words` splits the line
 * (one reading of a quote inside a word, `tokenize` by default).
 */
export const bannerText = (line: string, words: Tokenizer = tokenize, scoped = false): BannerText | undefined => {
  const xml = line.indexOf(XML_BANNER);
  if (xml >= 0) {
    const close = line.indexOf('</login-banner>', xml);
    return { start: xml + XML_BANNER.length, end: close < 0 ? line.length : close, delimiter: '' };
  }
  const tokens = words(line);
  const first = tokens[0];
  if (!first || first.quoted) return undefined;
  // the brace form: the type word opens the statement, and a quote opens its text
  const open = skipSpace(line, first.end);
  // An MD-CLI block with a bounded text field is already read in its scope.
  if (scoped && first.word === 'motd' && line[open] === '{') return undefined;
  if (BRACE_BANNERS.has(first.word) && line[open] === '"') {
    const close = line.lastIndexOf('"');
    return { start: open + 1, end: close > open ? close : line.length, delimiter: '"' };
  }
  let at = first.word === 'banner' || first.word === 'header' || first.word === 'motd' ? 0 : -1;
  if (at < 0 && first.word === 'set') {
    for (let k = 1; k <= 4; k++) {
      const t = tokens[k];
      if (!t || t.quoted) break;
      if (SET_BANNERS.has(t.word)) {
        at = k;
        break;
      }
    }
  }
  let last = tokens[at];
  if (!last) return undefined;
  let next = tokens[at + 1];
  if (next && !next.quoted && BANNER_TYPES.has(next.word)) {
    last = next;
    next = tokens[at + 2];
  }
  if (next && !next.quoted && (next.word === 'information' || next.word === 'text')) last = next;
  let start = last.end;
  while (start < line.length && isBlank(line.charCodeAt(start))) start++;
  if (start >= line.length) return { start, end: start, delimiter: '' };
  const delimiter = openingDelimiter(line, start, (c) => isBlank(c.charCodeAt(0)));
  // a word is one line of text, not a delimiter
  if (delimiter === '') return { start, end: line.length, delimiter };
  const from = start + delimiter.length;
  const close = delimiterAt(line, delimiter, from);
  return { start: from, end: close < 0 ? line.length : close, delimiter };
};
