// Values of an XML line that holds several elements (gecko#60, design D8, PAN-OS): a one-line
// document, or a line such as `<users><entry name="a">...</entry><entry name="b">`. One walk over the
// tags of the line, with the enclosing elements kept on a stack; nothing here builds a RegExp.

import type { FoundKind, FoundValue } from './found';
import { value } from './found';

/** Elements whose text is free text wherever they stand. */
const TEXT_ELEMENTS: ReadonlySet<string> = new Set(['description', 'comment', 'login-banner']);

const isBlank = (c: number): boolean => c === 32 || (c >= 9 && c <= 13);

/** What the text of element `name` is, given the elements around it. */
const kindOf = (name: string, stack: readonly string[]): FoundKind | undefined => {
  if (TEXT_ELEMENTS.has(name)) return 'text';
  if (name === 'hostname') return 'host';
  if ((name === 'contact' || name === 'location') && stack[stack.length - 1] === 'snmp-system') return 'text';
  return undefined;
};

/**
 * Identity and free-text values of every element on an XML line. `parents` are the ids of the
 * enclosing statements, outermost first.
 */
export const xmlLineValues = (line: string, parents: readonly string[]): FoundValue[] => {
  const found: FoundValue[] = [];
  const stack = parents.map((p) => p.toLowerCase());
  let at = line.indexOf('<');
  while (at >= 0) {
    const close = line.indexOf('>', at);
    if (close < 0) break;
    const next = line.indexOf('<', close);
    if (line[at + 1] === '/') {
      stack.pop();
    } else if (line[at + 1] !== '!' && line[at + 1] !== '?') {
      let end = at + 1;
      while (end < close && !isBlank(line.charCodeAt(end)) && line[end] !== '/') end++;
      const name = line.slice(at + 1, end).toLowerCase();
      // `<users><entry name="u">`: a local account
      if (name === 'entry' && stack[stack.length - 1] === 'users') {
        const attribute = line.indexOf('name=', end);
        const quote = attribute < 0 || attribute > close ? '' : (line[attribute + 5] ?? '');
        const last = quote === '"' || quote === "'" ? line.indexOf(quote, attribute + 6) : -1;
        if (last > 0 && last < close) found.push(value({ start: attribute + 6, end: last }, 'user'));
      }
      const kind = kindOf(name, stack);
      // text up to the element's own closing tag on this line
      if (kind && next > close + 1 && line.startsWith(`</${name}>`, next)) found.push(value({ start: close + 1, end: next }, kind));
      if (line[close - 1] !== '/') stack.push(name);
    }
    at = next;
  }
  return found;
};
