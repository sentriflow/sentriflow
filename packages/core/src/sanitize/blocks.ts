// Line shapes the config sanitiser reads without the parser:
// PEM armour, hex dumps, banner statements and values quoted over several lines. Every test walks
// the line once; the two patterns are static and anchored.

import { tokenize, type Tokenizer } from '../engine/secretMask';
import { isHexCode } from './chars';

export const PEM_BEGIN = '-----BEGIN ';
export const PEM_END = '-----END ';
const PEM_DASHES = '-----';

const isBlank = (code: number): boolean => code === 32 || (code >= 9 && code <= 13);
const isAlnum = (code: number): boolean => (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);

/** The offset after the armour line that starts at `at` (`-----BEGIN X-----`), or the end of the line. */
export const armourEnd = (text: string, at: number, opener: string): number => {
  const close = text.indexOf(PEM_DASHES, at + opener.length);
  return close < 0 ? text.length : close + PEM_DASHES.length;
};

/** An RFC 1421 header inside the armour (`Proc-Type: 4,ENCRYPTED`). */
const PEM_HEADER = /^[A-Za-z][A-Za-z0-9-]{0,40}: \S/;

/** A line between PEM armour lines: blank, base64, or a header. Anything else ends a block that has no END line. */
export const isPemBody = (text: string): boolean => {
  const body = text.trim();
  if (PEM_HEADER.test(body)) return true;
  for (let i = 0; i < body.length; i++) {
    const c = body.charCodeAt(i);
    if (!isAlnum(c) && c !== 43 && c !== 47 && c !== 61) return false;
  }
  return true;
};

/** A line made only of four or more groups of 8 hex digits (D3 rule 1). */
export const isHexDump = (text: string): boolean => {
  let groups = 0;
  let digits = 0;
  for (let i = 0; i <= text.length; i++) {
    const c = i < text.length ? text.charCodeAt(i) : 32;
    if (isBlank(c)) {
      if (digits === 0) continue;
      if (digits !== 8) return false;
      groups++;
      digits = 0;
    } else if (isHexCode(c)) {
      digits++;
    } else {
      return false;
    }
  }
  return groups >= 4;
};

/** The first `"` at or after `from` that no backslash escapes, read from inside a quoted value; -1 if none. */
export const closingQuoteAt = (text: string, from: number): number => {
  for (let i = from; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 92) i++;
    else if (c === 34) return i;
  }
  return -1;
};

/**
 * The offset of a `"` that opens a value the line does not close, or -1. A quote opens a value only
 * at the start of a word or after `=` (an inch mark in `19" rack` does not).
 */
export const openQuoteAt = (text: string): number => {
  let open = -1;
  let wordStart = true;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (open >= 0) {
      if (c === 92) i++;
      else if (c === 34) open = -1;
      wordStart = false;
      continue;
    }
    if (c === 34 && wordStart) open = i;
    wordStart = isBlank(c) || c === 61;
  }
  return open;
};

/** Words after `banner` that name which banner it is, not its text. */
const BANNER_TYPES: ReadonlySet<string> = new Set(['motd', 'login', 'exec', 'incoming', 'slip-ppp', 'prompt-timeout', 'config-save', 'pre-login', 'post-login']);

/** The free text of a banner statement's own line, and the delimiter that ends the banner ('' when it has none). */
export interface BannerText {
  start: number;
  end: number;
  delimiter: string;
}

/** The offset of `delimiter` at or after `from`; a `"` delimiter may be escaped (AOS-Switch `\"`). */
export const delimiterAt = (text: string, delimiter: string, from: number): number => {
  if (delimiter === '') return -1;
  if (delimiter === '"') return closingQuoteAt(text, from);
  const at = text.indexOf(delimiter, from);
  // IOS shows Ctrl-C as `^C`; a file may hold the raw character
  return at < 0 && delimiter === '^C' ? text.indexOf('\u0003', from) : at;
};

/**
 * Reads `banner <type> <delimiter>text<delimiter>` as the parser's free-text blocks do: the first
 * character after the statement is the delimiter (`^C` counts as one), unless a word starts there
 * (ASA `banner motd Authorized access only`), which is one line of text. Also the set form
 * (`set system login banner pre-login "..."`). Undefined when the line is not a banner statement.
 * `words` splits the line (one reading of a quote inside a word, `tokenize` by default).
 */
export const bannerText = (line: string, words: Tokenizer = tokenize): BannerText | undefined => {
  const tokens = words(line);
  let at = tokens[0]?.word === 'banner' ? 0 : -1;
  if (at < 0 && tokens[0]?.word === 'set') {
    for (let k = 1; k <= 4; k++) {
      const t = tokens[k];
      if (!t || t.quoted) break;
      if (t.word === 'banner') {
        at = k;
        break;
      }
    }
  }
  const banner = tokens[at];
  if (!banner) return undefined;
  const type = tokens[at + 1];
  let start = type && !type.quoted && BANNER_TYPES.has(type.word) ? type.end : banner.end;
  while (start < line.length && isBlank(line.charCodeAt(start))) start++;
  if (start >= line.length) return { start, end: start, delimiter: '' };
  // a word is one line of text, not a delimiter
  if (isAlnum(line.charCodeAt(start)) && start + 1 < line.length && !isBlank(line.charCodeAt(start + 1))) {
    return { start, end: line.length, delimiter: '' };
  }
  const delimiter = line.startsWith('^C', start) ? '^C' : (line[start] ?? '');
  const from = start + delimiter.length;
  const close = delimiterAt(line, delimiter, from);
  return { start: from, end: close < 0 ? line.length : close, delimiter };
};
