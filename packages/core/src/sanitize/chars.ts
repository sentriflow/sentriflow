// Character tests shared by the config sanitiser modules.

export const isBlankCode = (code: number): boolean => code === 32 || (code >= 9 && code <= 13);
export const isDigitCode = (code: number): boolean => code >= 48 && code <= 57;
export const isUpperCode = (code: number): boolean => code >= 65 && code <= 90;
export const isLowerCode = (code: number): boolean => code >= 97 && code <= 122;
export const isAlnumCode = (code: number): boolean => isDigitCode(code) || isUpperCode(code) || isLowerCode(code);

/** True for the UTF-16 code of `0`-`9`, `A`-`F` or `a`-`f`. */
export const isHexCode = (code: number): boolean =>
  isDigitCode(code) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);

export const isBase64Code = (code: number): boolean => isAlnumCode(code) || code === 43 || code === 47 || code === 61;

/** A nonempty string of ASCII digits. */
export const allDigits = (text: string): boolean => {
  for (let i = 0; i < text.length; i++) if (!isDigitCode(text.charCodeAt(i))) return false;
  return text !== '';
};
