// Character tests shared by the config sanitiser modules (gecko#60).

/** True for the UTF-16 code of `0`-`9`, `A`-`F` or `a`-`f`. */
export const isHexCode = (code: number): boolean =>
  (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
