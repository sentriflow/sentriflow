// Unknown secret tokens of the config sanitiser: a long random-looking
// token that no keyword names. Linear in the token length; nothing here builds a RegExp from input.

import { isDigitCode, isHexCode, isLowerCode, isUpperCode } from './chars';

/** Shortest token judged by its entropy (Task 5 may tune it while its recall test passes). */
export const TOKEN_MIN_LENGTH = 24;
/** Lowest Shannon entropy, in bits per character, of a token judged random. */
export const TOKEN_MIN_ENTROPY = 3.5;
/** Shortest run of hex digits that is a token whatever its entropy. */
const HEX_MIN_LENGTH = 32;
/**
 * A `-` or `_` joins the words of a name (`MLAG_PEER_DC9-LEAF8A_Po5`, `RoutesOutExt-default-DCX1`).
 * A token with one of them per this many characters, or more, often names a device or policy: random base64 has
 * none, and base64url one per 32 characters on average.
 */
const DENSE_SEPARATOR_SPAN = 14;
/** At one separator per seven characters, even long interface names can exceed 4.75 bits. */
const NAME_SEPARATOR_SPAN = 7;
/** Require stronger evidence of randomness for strings shaped like compound names. */
const DENSE_TOKEN_MIN_ENTROPY = 4.75;

/** `+`, `/`, `=`, `_`, `-`: the rest of the base64 and base64url alphabets. */
const isTokenPunct = (c: number): boolean => c === 43 || c === 47 || c === 61 || c === 95 || c === 45;

/** Shannon entropy of `s` in bits per character. */
const entropy = (s: string): number => {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
};

/**
 * True for a token of at least TOKEN_MIN_LENGTH characters over `[A-Za-z0-9+/=_-]` that has a digit,
 * an upper-case and a lower-case letter and an entropy of at least TOKEN_MIN_ENTROPY, or for a token
 * of at least 32 hex digits.
 *
 * Words followed only by numbers are treated as names (`TenGigabitEthernet1/1/21`).
 * Strings with frequent hyphens or underscores need at least 4.75 bits per
 * character. The hexadecimal rule takes precedence over both shape checks.
 */
export const isUnknownSecretToken = (token: string): boolean => {
  if (token.length < TOKEN_MIN_LENGTH) return false;
  let digit = false;
  let upper = false;
  let lower = false;
  let allHex = true;
  let separators = 0;
  /** A letter stands after the first digit. */
  let letterAfterDigit = false;
  for (let i = 0; i < token.length; i++) {
    const c = token.charCodeAt(i);
    if (isDigitCode(c)) digit = true;
    else if (isUpperCode(c) || isLowerCode(c)) {
      if (isUpperCode(c)) upper = true;
      else lower = true;
      if (digit) letterAfterDigit = true;
    } else if (!isTokenPunct(c)) return false;
    else if (c === 45 || c === 95) separators++;
    if (!isHexCode(c)) allHex = false;
  }
  if (allHex && token.length >= HEX_MIN_LENGTH) return true;
  if (!digit || !upper || !lower || !letterAfterDigit) return false;
  if (separators * NAME_SEPARATOR_SPAN >= token.length) return false;
  const dense = separators * DENSE_SEPARATOR_SPAN >= token.length;
  return entropy(token) >= (dense ? DENSE_TOKEN_MIN_ENTROPY : TOKEN_MIN_ENTROPY);
};
