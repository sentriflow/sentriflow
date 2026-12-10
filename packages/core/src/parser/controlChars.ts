// packages/core/src/parser/controlChars.ts

/**
 * The control characters `sanitizeText` removes (M-3 fix: insufficient input
 * sanitization): C0 but tab, line feed and carriage return, and DEL. The one
 * definition of the set: the sanitizer, the lexer and the parser import it.
 */
export const isControlChar = (c: number): boolean =>
  (c <= 0x1f && c !== 0x09 && c !== 0x0a && c !== 0x0d) || c === 0x7f;

/** The control characters {@link isControlChar} names, as a character class. */
const CONTROL_CLASS = `[${String.fromCharCode(...Array.from({ length: 128 }, (_, c) => c).filter(isControlChar))}]`;

/** Every control character, for `replace`. */
export const CONTROL_CHARS = new RegExp(CONTROL_CLASS, 'g');

const CONTROL_CHAR = new RegExp(CONTROL_CLASS);

/** Whether `text` holds a control character. */
export const hasControlChar = (text: string): boolean => CONTROL_CHAR.test(text);

/** Space, tab, line feed, vertical tab, form feed, and carriage return. */
export const isAsciiSpace = (c: number): boolean => c === 32 || (c >= 9 && c <= 13);
