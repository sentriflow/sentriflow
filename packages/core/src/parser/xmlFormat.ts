// packages/core/src/parser/xmlFormat.ts

/**
 * XML configuration support (PAN-OS `running-config.xml`, `show config
 * running` with `set cli config-output-format xml`, XML API `<response>`).
 *
 * The XML is read by a small, non-validating tokenizer written for untrusted
 * input:
 * - No DTD processing: a `<!DOCTYPE ...>` declaration is skipped whole, so
 *   entity declarations, external entities and parameter entities are never
 *   resolved (no XXE, no entity expansion). Only the five predefined entities
 *   and numeric character references are decoded; any other `&name;` is kept
 *   as written.
 * - No network or file access, no namespaces, no schema.
 * - Size is bounded by the parser's MAX_CONFIG_SIZE / MAX_LINE_COUNT checks;
 *   elements nested deeper than MAX_NESTING_DEPTH are attached to the deepest
 *   allowed element (as the brace parser does with deep blocks), so the tree
 *   it returns is never deeper than that and can be walked recursively.
 * - Malformed input is recovered from (mismatched or unclosed tags,
 *   unterminated comments) and reported, never thrown.
 *
 * The element tree is then turned into the statements the vendor's brace
 * display shows for it (see buildXmlStatements), so the XML and brace exports
 * of one configuration give the same ConfigNode tree, apart from line numbers.
 */

import type { XmlFormatHints } from './VendorSchema';
import { sanitizeText } from './Sanitizer';
import { MAX_LINE_LENGTH, MAX_NESTING_DEPTH } from '../constants';
import { quoteValue, type SetFormatStatement } from './setFormat';

/** An XML element with its source line (0-based, relative to the parsed text). */
export interface XmlElement {
  name: string;
  attributes: Map<string, string>;
  children: XmlElement[];
  /** Character data directly inside the element (entities decoded). */
  text: string;
  line: number;
  /**
   * Nested deeper than MAX_NESTING_DEPTH: its content was attached to the
   * deepest allowed element instead (see parseXml).
   */
  flattened?: boolean;
}

/** A recoverable problem found while reading the XML. */
export interface XmlProblem {
  kind: 'malformed' | 'dtd';
  message: string;
  /** Line (0-based, relative to the parsed text). */
  line: number;
}

export interface XmlDocument {
  /** Top-level elements (one for a well-formed document). */
  roots: XmlElement[];
  problems: XmlProblem[];
}

/**
 * Whether a configuration text is XML: its first non-blank character opens
 * a tag, an XML declaration, a comment or a DOCTYPE. A byte order mark is
 * ignored. Brace, set and indentation formats never start with `<`.
 */
export function looksLikeXml(text: string): boolean {
  const match = /^\uFEFF?\s*<([?!A-Za-z_:])/.exec(text.slice(0, 1024));
  return match !== null;
}

const NAME_CHAR = /[^\s/>=]/;
const WHITESPACE = /\s/;

/** Predefined XML entities. */
const ENTITIES: ReadonlyMap<string, string> = new Map([
  ['lt', '<'],
  ['gt', '>'],
  ['amp', '&'],
  ['quot', '"'],
  ['apos', "'"],
]);

/**
 * Decodes the predefined entities and numeric character references. Other
 * entity references (which only a DTD could define) are kept as written.
 */
export function decodeXmlEntities(text: string): string {
  if (!text.includes('&')) return text;
  return text.replace(/&(#x[0-9A-Fa-f]{1,6}|#[0-9]{1,7}|[A-Za-z][A-Za-z0-9._-]{0,31});/g, (whole, ref: string) => {
    if (ref.startsWith('#')) {
      const code = ref[1] === 'x' ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
      const valid =
        Number.isFinite(code) && code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff);
      return valid ? String.fromCodePoint(code) : whole;
    }
    return ENTITIES.get(ref) ?? whole;
  });
}

interface Frame {
  element: XmlElement;
  /** Element that receives the children of this one (itself unless flattened). */
  container: XmlElement;
  /** Number of enclosing elements, this one included, that hold their own children. */
  depth: number;
}

/**
 * Reads an XML document into an element tree. Never throws on malformed
 * input; see the module comment for the safety limits.
 */
export function parseXml(text: string): XmlDocument {
  const roots: XmlElement[] = [];
  const problems: XmlProblem[] = [];
  const stack: Frame[] = [];
  const n = text.length;

  // Line tracking: positions only move forward
  let lineCursor = 0;
  let line = 0;
  const lineAt = (pos: number): number => {
    const end = Math.min(pos, n);
    for (let i = lineCursor; i < end; i++) {
      if (text.charCodeAt(i) === 10) line++;
    }
    if (end > lineCursor) lineCursor = end;
    return line;
  };

  const malformed = (message: string, pos: number): void => {
    problems.push({ kind: 'malformed', message, line: lineAt(pos) });
  };

  let strayText = false;
  const addText = (value: string, pos: number): void => {
    const top = stack.at(-1);
    if (top) {
      top.element.text += value;
    } else if (!strayText && value.trim().length > 0) {
      strayText = true;
      // Leading whitespace is the same before and after entity decoding
      malformed('text outside the root element', pos + value.search(/\S/));
    }
  };

  let pos = text.charCodeAt(0) === 0xfeff ? 1 : 0;

  while (pos < n) {
    const lt = text.indexOf('<', pos);
    if (lt === -1) {
      addText(decodeXmlEntities(text.slice(pos)), pos);
      break;
    }
    if (lt > pos) addText(decodeXmlEntities(text.slice(pos, lt)), pos);

    if (text.startsWith('<!--', lt)) {
      const end = text.indexOf('-->', lt + 4);
      if (end === -1) {
        malformed('unterminated comment', lt);
        pos = n;
        break;
      }
      pos = end + 3;
      continue;
    }

    if (text.startsWith('<![CDATA[', lt)) {
      const end = text.indexOf(']]>', lt + 9);
      if (end === -1) {
        malformed('unterminated CDATA section', lt);
        addText(text.slice(lt + 9), lt);
        pos = n;
        break;
      }
      addText(text.slice(lt + 9, end), lt);
      pos = end + 3;
      continue;
    }

    if (text.startsWith('<?', lt)) {
      const end = text.indexOf('?>', lt + 2);
      if (end === -1) {
        malformed('unterminated processing instruction', lt);
        pos = n;
        break;
      }
      pos = end + 2;
      continue;
    }

    if (text.startsWith('<!', lt)) {
      // DOCTYPE (or another declaration): skipped whole, never processed
      const end = declarationEnd(text, lt + 2);
      problems.push({
        kind: 'dtd',
        message: 'DOCTYPE declaration ignored; entities it declares are not expanded',
        line: lineAt(lt),
      });
      if (end === -1) {
        malformed('unterminated declaration', lt);
        pos = n;
        break;
      }
      pos = end + 1;
      continue;
    }

    if (text.startsWith('</', lt)) {
      const end = text.indexOf('>', lt + 2);
      if (end === -1) {
        malformed('unterminated end tag', lt);
        pos = n;
        break;
      }
      const name = text.slice(lt + 2, end).trim();
      closeElement(name, lt);
      pos = end + 1;
      continue;
    }

    // Start tag
    const tag = readStartTag(text, lt);
    if (!tag) {
      // `<` that starts no tag: keep it as text
      addText('<', lt);
      pos = lt + 1;
      continue;
    }
    if (tag.error) malformed(tag.error, lt);

    const element: XmlElement = {
      name: tag.name,
      attributes: tag.attributes,
      children: [],
      text: '',
      line: lineAt(lt),
    };
    const parent = stack.at(-1);
    if (parent) {
      parent.container.children.push(element);
    } else {
      roots.push(element);
    }
    if (!tag.selfClosing) {
      const parentDepth = parent?.depth ?? 0;
      const deep = parentDepth >= MAX_NESTING_DEPTH;
      if (deep && parent) element.flattened = true;
      stack.push({
        element,
        container: deep && parent ? parent.container : element,
        depth: deep ? parentDepth : parentDepth + 1,
      });
    }
    pos = tag.end;
  }

  if (stack.length > 0) {
    const first = stack[0];
    if (first) {
      problems.push({
        kind: 'malformed',
        message: `${stack.length} element(s) not closed (<${first.element.name}> first)`,
        line: first.element.line,
      });
    }
  }

  return { roots, problems };

  function closeElement(name: string, at: number): void {
    let index = -1;
    for (let i = stack.length - 1; i >= 0; i--) {
      if (stack[i]?.element.name === name) {
        index = i;
        break;
      }
    }
    if (index === -1) {
      malformed(`end tag </${name}> matches no open element`, at);
      return;
    }
    if (index !== stack.length - 1) {
      const open = stack[stack.length - 1]?.element.name ?? '';
      malformed(`end tag </${name}> closes unclosed <${open}>`, at);
    }
    stack.length = index;
  }
}

/** Index of the `>` that ends a `<!...` declaration (skipping an internal subset and quotes), or -1. */
function declarationEnd(text: string, from: number): number {
  let bracket = 0;
  let quote: string | null = null;
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (quote !== null) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (c === '[') {
      bracket++;
    } else if (c === ']') {
      bracket = Math.max(0, bracket - 1);
    } else if (c === '>' && bracket === 0) {
      return i;
    }
  }
  return -1;
}

interface StartTag {
  name: string;
  attributes: Map<string, string>;
  selfClosing: boolean;
  /** Position after the tag. */
  end: number;
  error?: string;
}

/** Reads a start tag at `lt` (`<name attr="v" ...>` or `.../>`); null when `<` starts no tag. */
function readStartTag(text: string, lt: number): StartTag | null {
  const n = text.length;
  let i = lt + 1;
  const nameStart = i;
  while (i < n && NAME_CHAR.test(text[i] ?? '')) i++;
  const name = text.slice(nameStart, i);
  if (name.length === 0 || !/^[A-Za-z_:]/.test(name)) return null;

  const attributes = new Map<string, string>();
  for (;;) {
    while (i < n && WHITESPACE.test(text[i] ?? '')) i++;
    if (i >= n) {
      return { name, attributes, selfClosing: false, end: n, error: `unterminated start tag <${name}>` };
    }
    const c = text[i];
    if (c === '>') return { name, attributes, selfClosing: false, end: i + 1 };
    if (c === '/' && text[i + 1] === '>') return { name, attributes, selfClosing: true, end: i + 2 };

    const attrStart = i;
    while (i < n && NAME_CHAR.test(text[i] ?? '')) i++;
    const attrName = text.slice(attrStart, i);
    while (i < n && WHITESPACE.test(text[i] ?? '')) i++;
    if (attrName.length === 0 || text[i] !== '=') {
      return skipBadTag(text, i, name, attributes);
    }
    i++;
    while (i < n && WHITESPACE.test(text[i] ?? '')) i++;
    const q = text[i];
    if (q !== '"' && q !== "'") {
      return skipBadTag(text, i, name, attributes);
    }
    const valueEnd = text.indexOf(q, i + 1);
    if (valueEnd === -1) {
      return { name, attributes, selfClosing: false, end: n, error: `unterminated attribute in <${name}>` };
    }
    if (!attributes.has(attrName)) {
      attributes.set(attrName, decodeXmlEntities(text.slice(i + 1, valueEnd)));
    }
    i = valueEnd + 1;
  }
}

/** Recovers from an attribute that cannot be read: the tag ends at the next `>`. */
function skipBadTag(
  text: string,
  from: number,
  name: string,
  attributes: Map<string, string>
): StartTag {
  const end = text.indexOf('>', from);
  const error = `malformed attribute in <${name}>`;
  if (end === -1) return { name, attributes, selfClosing: false, end: text.length, error };
  return { name, attributes, selfClosing: text[end - 1] === '/', end: end + 1, error };
}

// ============================================================================
// Brace display
// ============================================================================

/** Character data as one line: line breaks (multi-line certificates, keys) become spaces. */
function normalizeText(text: string): string {
  return sanitizeText(text.replace(/\s*[\r\n]+\s*/g, ' '));
}

/** Result of converting an element tree to brace-display statements. */
export interface XmlStatements {
  statements: SetFormatStatement[];
  /** Lines (0-based) of values cut at MAX_LINE_LENGTH. */
  longLines: number[];
}

/**
 * Converts XML elements to the statements the brace display shows for them:
 *
 * - an element with child elements is a block: `network { ... }`
 * - a named entry (`<entry name="ethernet1/1">`) is a block or statement
 *   labelled with its name: `ethernet1/1 { ... }`, `10.0.0.1/24;`
 * - a member list is one statement: `from trust;`, `from [ trust dmz ];`
 * - a text element is a `keyword value` statement: `hostname fw1;`
 * - an empty element is a bare statement: `reset-both;`
 *
 * Attributes other than the entry name (`version`, `uuid`, `loc`, ...) are
 * metadata the brace display does not show; they are dropped. Character data
 * of an element that also has child elements (not used by PAN-OS) is dropped.
 */
export function buildXmlStatements(roots: readonly XmlElement[], hints: XmlFormatHints): XmlStatements {
  const longLines: number[] = [];

  const statement = (text: string, block: boolean, line: number, children: SetFormatStatement[]): SetFormatStatement => {
    let bounded = text;
    if (bounded.length > MAX_LINE_LENGTH) {
      bounded = bounded.slice(0, MAX_LINE_LENGTH);
      longLines.push(line);
    }
    return { text: bounded, block, lineIndex: line, children };
  };

  const labelOf = (element: XmlElement): string => {
    if (element.name === hints.entryElement) {
      const name = element.attributes.get(hints.entryNameAttribute);
      if (name !== undefined) return quoteValue(normalizeText(name));
    }
    return element.name;
  };

  const isMemberList = (element: XmlElement): boolean =>
    element.children.length > 0 &&
    element.children.every((child) => child.name === hints.listElement && child.children.length === 0);

  const convert = (element: XmlElement): SetFormatStatement => {
    const label = labelOf(element);

    if (element.children.length === 0) {
      const value = normalizeText(element.text);
      if (value.length > 0) return statement(`${label} ${quoteValue(value)}`, false, element.line, []);
      return statement(label, element.flattened === true, element.line, []);
    }

    if (isMemberList(element)) {
      const values = element.children.map((child) => quoteValue(normalizeText(child.text)));
      const text = values.length === 1 ? `${label} ${values[0]}` : `${label} [ ${values.join(' ')} ]`;
      return statement(text, false, element.line, []);
    }

    return statement(label, true, element.line, element.children.map(convert));
  };

  return { statements: unwrap(roots, hints).map(convert), longLines };
}

/**
 * The configuration elements of a document: the content of wrapper
 * elements listed in the hints (an XML API `<response><result>`), or the
 * roots themselves.
 */
function unwrap(roots: readonly XmlElement[], hints: XmlFormatHints): readonly XmlElement[] {
  let current = roots;
  for (const wrapper of hints.wrapperElements ?? []) {
    const only = current.length === 1 ? current[0] : undefined;
    if (!only || only.name !== wrapper) break;
    current = only.children;
  }
  return current;
}
