// Line shapes the config sanitiser reads without the parser:
// PEM armour, hex dumps and values quoted over several lines (banner statements are read by
// parser/freeText.ts). Every test walks the line once; the two patterns are static and anchored.

import { isBase64Code, isBlankCode, isHexCode } from './chars';

export const PEM_BEGIN = '-----BEGIN ';
export const PEM_END = '-----END ';
const PEM_DASHES = '-----';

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
    if (!isBase64Code(c)) return false;
  }
  return true;
};

/** A line made only of four or more groups of 8 hex digits (D3 rule 1). */
export const isHexDump = (text: string): boolean => {
  let groups = 0;
  let digits = 0;
  for (let i = 0; i <= text.length; i++) {
    const c = i < text.length ? text.charCodeAt(i) : 32;
    if (isBlankCode(c)) {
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
    wordStart = isBlankCode(c) || c === 61;
  }
  return open;
};
