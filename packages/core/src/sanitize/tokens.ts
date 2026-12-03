// Unknown secret tokens of the config sanitiser (gecko#60, design D3 rule 7): a long random-looking
// token that no keyword names. Linear in the token length; nothing here builds a RegExp from input.

/** Shortest token judged by its entropy (Task 5 may tune it while its recall test passes). */
export const TOKEN_MIN_LENGTH = 24;
/** Lowest Shannon entropy, in bits per character, of a token judged random. */
export const TOKEN_MIN_ENTROPY = 3.5;
/** Shortest run of hex digits that is a token whatever its entropy. */
const HEX_MIN_LENGTH = 32;

const isDigit = (c: number): boolean => c >= 48 && c <= 57;
const isUpper = (c: number): boolean => c >= 65 && c <= 90;
const isLower = (c: number): boolean => c >= 97 && c <= 122;
const isHex = (c: number): boolean => isDigit(c) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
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
 */
export const isUnknownSecretToken = (token: string): boolean => {
  if (token.length < TOKEN_MIN_LENGTH) return false;
  let digit = false;
  let upper = false;
  let lower = false;
  let allHex = true;
  for (let i = 0; i < token.length; i++) {
    const c = token.charCodeAt(i);
    if (isDigit(c)) digit = true;
    else if (isUpper(c)) upper = true;
    else if (isLower(c)) lower = true;
    else if (!isTokenPunct(c)) return false;
    if (!isHex(c)) allHex = false;
  }
  if (allHex && token.length >= HEX_MIN_LENGTH) return true;
  return digit && upper && lower && entropy(token) >= TOKEN_MIN_ENTROPY;
};
