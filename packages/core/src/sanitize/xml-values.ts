// Values of an XML line that holds several elements: a one-line
// document, or a line such as `<users><entry name="a">...</entry><entry name="b">`. One walk over the
// tags of the line, with the enclosing elements kept on a stack; nothing here builds a RegExp.

import type { FoundKind, FoundValue } from './found';
import { value } from './found';

/** Elements whose text is free text wherever they stand. */
const TEXT_ELEMENTS: ReadonlySet<string> = new Set(['description', 'comment', 'login-banner']);

const isBlank = (c: number): boolean => c === 32 || (c >= 9 && c <= 13);

const closesElement = (line: string, at: number, name: string): boolean => {
  const end = at + 2 + name.length;
  return line.startsWith(`</${name}`, at) && (line[end] === '>' || isBlank(line.charCodeAt(end)));
};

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
  // For banners, the parsed ancestors start at the first statement on the line.
  // The line can begin with closing tags for siblings that already ended there.
  const bannerParents = line.includes('<message') || line.includes('<banner-header') ? [...parents] : undefined;
  let opaqueEnd = 0;
  let at = line.indexOf('<');
  while (at >= 0) {
    const close = line.indexOf('>', at);
    if (close < 0) break;
    const next = line.indexOf('<', close);
    if (bannerParents && at >= opaqueEnd) {
      const marker = line.startsWith('<!--', at) ? '-->' : line.startsWith('<![CDATA[', at) ? ']]>' : line.startsWith('<?', at) ? '?>' : '';
      if (marker) {
        const offset = line.indexOf(marker, at + 2);
        opaqueEnd = offset < 0 ? line.length : offset + marker.length;
      }
    }
    const scoped = at >= opaqueEnd ? bannerParents : undefined;
    if (line[at + 1] === '/') {
      stack.pop();
      const parent = scoped?.at(-1);
      if (parent && closesElement(line, at, parent)) scoped?.pop();
    } else if (line[at + 1] !== '!' && line[at + 1] !== '?') {
      let end = at + 1;
      while (end < close && !isBlank(line.charCodeAt(end)) && line[end] !== '/') end++;
      const tag = line.slice(at + 1, end);
      const name = tag.toLowerCase();
      // `<users><entry name="u">`: a local account
      if (name === 'entry' && stack[stack.length - 1] === 'users') {
        const attribute = line.indexOf('name=', end);
        const quote = attribute < 0 || attribute > close ? '' : (line[attribute + 5] ?? '');
        const last = quote === '"' || quote === "'" ? line.indexOf(quote, attribute + 6) : -1;
        if (last > 0 && last < close) found.push(value({ start: attribute + 6, end: last }, 'user'));
      }
      const banner =
        (tag === 'message' || tag === 'banner-header') &&
        scoped?.at(-1) === 'motd-and-banner' &&
        line.slice(end, close).trim() === '';
      const kind = banner ? 'banner' : kindOf(name, stack);
      // Text up to the element's own closing tag on this line.
      if (kind && next > close + 1 && (banner ? closesElement(line, next, tag) : line.startsWith(`</${name}>`, next))) {
        found.push(value({ start: close + 1, end: next }, kind));
      }
      if (line[close - 1] !== '/') {
        stack.push(name);
        scoped?.push(tag);
      }
    }
    at = next;
  }
  return found;
};
