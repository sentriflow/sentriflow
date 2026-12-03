// Small readers of a line's text for the config sanitiser (gecko#60): the word before a value, a
// storage word, XML element names, a token without its quotes. Each walks the text by character;
// nothing here builds a RegExp.

import { isHexCode } from './chars';

export const isBlankAt = (text: string, i: number): boolean => {
  const c = text.charCodeAt(i);
  return c === 32 || (c >= 9 && c <= 13);
};

/** The range of the word that names the value at `start`: the token before it, or the name of its `name=value` setting. */
export const wordBefore = (text: string, start: number): [number, number] => {
  let end = start;
  if (end > 0 && (text[end - 1] === '"' || text[end - 1] === "'")) end--;
  if (end > 0 && text[end - 1] === '=') end--;
  else while (end > 0 && isBlankAt(text, end - 1)) end--;
  let from = end;
  while (from > 0 && !isBlankAt(text, from - 1) && text[from - 1] !== '=') from--;
  return [from, end];
};

/** The offset where a structured secret starts with its storage word (`7 <hex>`, `ENC <base64>`), else `start`. */
export const withStorageWord = (text: string, start: number, end: number): number => {
  let word = start;
  while (word > 0 && (text[word - 1] === ' ' || text[word - 1] === '\t')) word--;
  if (word === start || word === 0) return start;
  const bodyIs = (accept: (code: number) => boolean): boolean => {
    for (let i = start; i < end; i++) if (!accept(text.charCodeAt(i))) return false;
    return true;
  };
  if (text[word - 1] === '7' && (word === 1 || isBlankAt(text, word - 2))) return bodyIs(isHexCode) ? word - 1 : start;
  if (word >= 3 && text.startsWith('ENC', word - 3) && (word === 3 || isBlankAt(text, word - 4))) {
    const isBase64 = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 43 || c === 47 || c === 61;
    return bodyIs(isBase64) ? word - 3 : start;
  }
  return start;
};

const CDATA = '<![CDATA[';

/** The lower-case name of the XML element whose text starts at `start` ('' when it is not element text). */
export const xmlNameBefore = (text: string, start: number): string => {
  let at = start;
  while (at > 0 && isBlankAt(text, at - 1)) at--;
  if (text.startsWith(CDATA, at - CDATA.length)) at -= CDATA.length;
  while (at > 0 && isBlankAt(text, at - 1)) at--;
  if (at < 2 || text[at - 1] !== '>') return '';
  const open = text.lastIndexOf('<', at - 1);
  if (open < 0) return '';
  let end = open + 1;
  while (end < at - 1 && !isBlankAt(text, end)) end++;
  return text.slice(open + 1, end).toLowerCase();
};

/**
 * An opening XML tag that ends the line with text after it (`<login-banner>Property of ...`): its name
 * and the offset of the text. Undefined for a closed element, a self-closing tag or a tag alone.
 */
export const openXmlText = (line: string): { name: string; at: number } | undefined => {
  const open = line.lastIndexOf('<');
  const close = open < 0 ? -1 : line.indexOf('>', open);
  if (close < 0 || line[close - 1] === '/' || line.slice(close + 1).trim() === '') return undefined;
  let end = open + 1;
  while (end < close && !isBlankAt(line, end)) end++;
  const name = line.slice(open + 1, end);
  const first = name.charCodeAt(0);
  if (!((first >= 65 && first <= 90) || (first >= 97 && first <= 122)) || name.length > 63) return undefined;
  for (let i = 1; i < name.length; i++) {
    const c = name.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 46 || c === 95;
    if (!ok) return undefined;
  }
  return { name, at: close + 1 };
};

/** The range of a token without its quotes, `;` and braces; undefined when nothing else is left. */
export const tokenValue = (text: string, start: number, end: number): [number, number] | undefined => {
  let s = start;
  let e = end;
  const isEdge = (c: string | undefined): boolean => c === '"' || c === "'" || c === ';' || c === '{' || c === '}';
  while (e > s && isEdge(text[e - 1])) e--;
  while (s < e && (text[s] === '"' || text[s] === "'")) s++;
  return s < e ? [s, e] : undefined;
};
