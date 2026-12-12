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
   * The line of the last character of its character data that is not
   * whitespace; absent when it has none.
   */
  textEndLine?: number;
  /** The line where its start tag ends, when that is a later line than `line` (attributes over several lines). */
  tagEndLine?: number;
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

/** Root elements of the XML exports detection knows (PAN-OS, JunOS, NETCONF). */
const XML_EXPORT_ROOTS: ReadonlySet<string> = new Set(['config', 'response', 'rpc-reply', 'configuration']);

/** How much of the start of a text {@link looksLikeXml} reads. */
const XML_SAMPLE = 1024;

/**
 * Whether a configuration text is XML. A byte order mark and leading blank
 * lines are ignored; then the text must start with
 * - an XML declaration, a comment or a DOCTYPE, or
 * - an empty root element (`<config version="10.1.0"/>`), or
 * - a root start tag followed by markup, not text: `<config>` then `<`, and
 *   either an end tag or empty-element tag further on or a root that XML
 *   exports use (config, response, rpc-reply, configuration).
 *
 * A CLI prompt (`<HUAWEI>display current-configuration`) or an HTML wrapper
 * (`<pre>` around an IOS configuration) has text after its first tag, so it
 * is left to the line-based formats.
 */
export function looksLikeXml(text: string): boolean {
  let start = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  const sample = text.slice(0, XML_SAMPLE);
  while (start < sample.length && WHITESPACE.test(sample[start] ?? '')) start++;
  if (sample[start] !== '<') return false;
  if (
    sample.startsWith('<!--', start) ||
    /^<\?xml[\s?]/.test(sample.slice(start, start + 6)) ||
    /^<!DOCTYPE\s/i.test(sample.slice(start, start + 10))
  ) {
    return true;
  }

  const root = readStartTag(sample, start);
  if (!root || root.error !== undefined) return false;
  if (root.selfClosing) return true;

  let next = root.end;
  while (next < sample.length && WHITESPACE.test(sample[next] ?? '')) next++;
  if (sample[next] !== '<') return false;
  return XML_EXPORT_ROOTS.has(root.name) || /<\/|\/>/.test(sample.slice(next));
}

/** Locate the cues for an input that already passed `looksLikeXml`. */
export function reportXmlDetectionWitnesses(text: string, report: (id: string, start: number, end: number) => void): void {
  const sample = text.slice(0, XML_SAMPLE);
  const trimmed = sample.trimStart();
  const start = sample.length - trimmed.length;
  const opener = trimmed.startsWith('<!--') ? 'xml-comment'
    : /^<\?xml[\s?]/.test(trimmed) ? 'xml-prolog'
    : /^<!DOCTYPE\s/i.test(trimmed) ? 'xml-doctype' : undefined;
  if (opener) {
    report(opener, start, start + 1);
    return;
  }

  const root = readStartTag(sample, start);
  if (!root || root.error !== undefined) return;
  report('xml-root', start, root.end);
  if (root.selfClosing) return;

  const following = sample.slice(root.end).trimStart();
  const next = sample.length - following.length;
  if (!following.startsWith('<')) return;
  report('xml-following-markup', next, next + 1);
  if (XML_EXPORT_ROOTS.has(root.name)) return;

  const ending = /<\/|\/>/.exec(following);
  if (ending) report('xml-closing-marker', next + ending.index, next + ending.index + ending[0].length);
}

/**
 * XML name characters (XML 1.0 NameStartChar / NameChar; characters outside
 * the Basic Multilingual Plane are accepted as surrogate pairs). `<`, `>`,
 * `/`, `=`, quotes and whitespace are never part of a name, so reading a
 * name stops at the next tag.
 */
const NAME_START_CHAR =
  /[:A-Z_a-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u02FF\u0370-\u037D\u037F-\u1FFF\u200C-\u200D\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD\uD800-\uDFFF]/;
const NAME_CHAR =
  /[-.0-9:A-Z_a-z\u00B7\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u037D\u037F-\u1FFF\u200C-\u200D\u203F\u2040\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD\uD800-\uDFFF]/;
const WHITESPACE = /\s/;
const CDATA_OPEN = '<![CDATA[';
const CDATA_CLOSE = ']]>';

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

/** @internal A bare, single-line text field whose original columns a caller needs. */
export interface XmlTextCapture {
  /** Optional raw ranges of markup names, in source order. Attribute values and text never qualify. */
  names?: { minLength: number; add: (line: number, start: number, end: number) => void };
  parent: string;
  elements: ReadonlySet<string>;
  add: (line: number, start: number, end: number) => void;
}

/**
 * @internal Reports a selected leaf's nonempty raw text or CDATA body after its exact own close.
 * The half-open UTF-16 offsets index the input and exclude the XML delimiters.
 */
export interface XmlBodyCapture {
  select: (name: string, parent: string | undefined) => boolean;
  /** The tag offsets start at the raw names and end after the closing tag. */
  add: (element: XmlElement, kind: 'text' | 'cdata', start: number, end: number, openName: number, closeName: number, closeEnd: number) => void;
}

interface Frame {
  /** Offset immediately after a start tag selected for source text capture. */
  textStart?: number;
  /** Offset immediately after a start tag selected for raw body capture. */
  bodyStart?: number;
  /** Start of the element name of the opening tag selected for body capture. */
  bodyOpenName?: number;
  /** End of the CDATA payload if it starts immediately after that start tag. */
  cdataEnd?: number;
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
export function parseXml(text: string, capture?: XmlTextCapture, bodyCapture?: XmlBodyCapture): XmlDocument {
  const names = capture?.names;
  const roots: XmlElement[] = [];
  const problems: XmlProblem[] = [];
  const stack: Frame[] = [];
  /** Number of elements on the stack with each name (closeElement reads it before searching). */
  const openCount = new Map<string, number>();
  const n = text.length;

  // Line tracking: positions only move forward
  let lineCursor = 0;
  let lineStart = 0;
  let line = 0;
  const lineAt = (pos: number): number => {
    const end = Math.min(pos, n);
    for (let i = lineCursor; i < end; i++) {
      if (text.charCodeAt(i) === 10) {
        line++;
        lineStart = i + 1;
      }
    }
    if (end > lineCursor) lineCursor = end;
    return line;
  };

  const captureNameAt = (start: number, end: number): void => {
    const row = lineAt(start);
    names?.add(row, start - lineStart, end - lineStart);
  };

  const malformed = (message: string, pos: number): void => {
    problems.push({ kind: 'malformed', message, line: lineAt(pos) });
  };

  let strayText = false;
  /** Adds `value`, read from `text` between `pos` and `end` (entities decoded), to the open element. */
  const addText = (value: string, pos: number, end: number): void => {
    const top = stack.at(-1);
    if (top) {
      top.element.text += value;
      // where its text ends: the last character that is not whitespace, read backwards over the
      // whitespace at the end only
      let last = end - 1;
      while (last >= pos && WHITESPACE.test(text[last] ?? '')) last--;
      if (last >= pos) top.element.textEndLine = lineAt(last);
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
      addText(decodeXmlEntities(text.slice(pos)), pos, n);
      break;
    }
    if (lt > pos) addText(decodeXmlEntities(text.slice(pos, lt)), pos, lt);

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

    if (text.startsWith(CDATA_OPEN, lt)) {
      const start = lt + CDATA_OPEN.length;
      const end = text.indexOf(CDATA_CLOSE, start);
      if (end === -1) {
        malformed('unterminated CDATA section', lt);
        addText(text.slice(start), start, n);
        pos = n;
        break;
      }
      if (bodyCapture) {
        const top = stack.at(-1);
        if (top?.bodyStart === lt) top.cdataEnd = end;
      }
      addText(text.slice(start, end), start, end);
      pos = end + CDATA_CLOSE.length;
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
      if (capture || bodyCapture) {
        const top = stack.at(-1);
        if (top?.element.name === name) {
          const captureName = names && name.length >= names.minLength;
          const banner = capture && top.textStart === pos && lt > pos && lineAt(lt) === top.element.line;
          const bodyStart = top.bodyStart;
          // These captures require the actual end tag before permissive recovery.
          if ((captureName || banner || bodyStart !== undefined) && text.startsWith(name, lt + 2) &&
              /^[\t\r\n ]*$/.test(text.slice(lt + 2 + name.length, end))) {
            if (captureName) captureNameAt(lt + 2, lt + 2 + name.length);
            if (capture && banner) capture.add(line, pos - lineStart, lt - lineStart);
            const openName = top.bodyOpenName;
            if (bodyCapture && bodyStart !== undefined && openName !== undefined) {
              const cdataEnd = top.cdataEnd;
              // Adjacent bounds exclude children, comments, and mixed or repeated bodies.
              if (cdataEnd !== undefined) {
                const start = bodyStart + CDATA_OPEN.length;
                if (cdataEnd > start && cdataEnd + CDATA_CLOSE.length === lt) bodyCapture.add(top.element, 'cdata', start, cdataEnd, openName, lt + 2, end + 1);
              } else if (bodyStart === pos && lt > pos) {
                bodyCapture.add(top.element, 'text', pos, lt, openName, lt + 2, end + 1);
              }
            }
          }
        }
      }
      closeElement(name, lt);
      pos = end + 1;
      continue;
    }

    // Start tag
    const tag = readStartTag(text, lt, names?.minLength);
    if (!tag) {
      // `<` that starts no tag: keep it as text
      addText('<', lt, lt + 1);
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
    if (!tag.error && names) {
      if (tag.name.length >= names.minLength) captureNameAt(lt + 1, lt + 1 + tag.name.length);
      if (tag.nameSpans) for (const [start, end] of tag.nameSpans) captureNameAt(start, end);
    }
    const tagEnd = lineAt(tag.end - 1);
    if (tagEnd > element.line) element.tagEndLine = tagEnd;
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
      const frame: Frame = {
        element,
        container: deep && parent ? parent.container : element,
        depth: deep ? parentDepth : parentDepth + 1,
      };
      if (capture && parent?.element.name === capture.parent && capture.elements.has(tag.name) &&
          tag.error === undefined && tag.attributes.size === 0 && tagEnd === element.line) {
        frame.textStart = tag.end;
      }
      if (bodyCapture && !deep && tag.error === undefined && bodyCapture.select(element.name, parent?.element.name)) {
        frame.bodyStart = tag.end;
        frame.bodyOpenName = lt + 1;
      }
      stack.push(frame);
      openCount.set(element.name, (openCount.get(element.name) ?? 0) + 1);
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

  /**
   * Closes the nearest open element named `name` and those opened inside it.
   * The stack is searched only when such an element is open, and then only
   * down to it, so every frame is passed over once: reading stays linear
   * however many end tags match nothing.
   */
  function closeElement(name: string, at: number): void {
    if ((openCount.get(name) ?? 0) === 0) {
      malformed(`end tag </${name}> matches no open element`, at);
      return;
    }
    const top = stack.length - 1;
    for (let i = top; i >= 0; i--) {
      const frame = stack[i];
      if (!frame) continue;
      const frameName = frame.element.name;
      openCount.set(frameName, (openCount.get(frameName) ?? 1) - 1);
      if (frameName === name) {
        if (i !== top) {
          const open = stack[top]?.element.name ?? '';
          malformed(`end tag </${name}> closes unclosed <${open}>`, at);
        }
        stack.length = i;
        return;
      }
    }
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
  nameSpans?: [number, number][];
  name: string;
  attributes: Map<string, string>;
  selfClosing: boolean;
  /** Position after the tag. */
  end: number;
  error?: string;
}

/** Reads a start tag at `lt` (`<name attr="v" ...>` or `.../>`); null when `<` starts no tag. */
function readStartTag(text: string, lt: number, minName?: number): StartTag | null {
  let nameSpans: [number, number][] | undefined;
  const n = text.length;
  let i = lt + 1;
  const nameStart = i;
  if (!NAME_START_CHAR.test(text[i] ?? '')) return null;
  while (i < n && NAME_CHAR.test(text[i] ?? '')) i++;
  const name = text.slice(nameStart, i);

  const attributes = new Map<string, string>();
  for (;;) {
    while (i < n && WHITESPACE.test(text[i] ?? '')) i++;
    if (i >= n) {
      return { name, attributes, selfClosing: false, end: n, error: `unterminated start tag <${name}>` };
    }
    const c = text[i];
    if (c === '>') return { name, attributes, nameSpans, selfClosing: false, end: i + 1 };
    if (c === '/' && text[i + 1] === '>') return { name, attributes, nameSpans, selfClosing: true, end: i + 2 };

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
    if (minName !== undefined && attrName.length >= minName) (nameSpans ??= []).push([attrStart, attrStart + attrName.length]);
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

/**
 * Character data as one line: a whitespace run with a line break in it
 * (multi-line certificates, keys) becomes one space. Each run is matched
 * once with no backtracking, so long runs take linear time.
 */
function normalizeText(text: string): string {
  if (!/[\r\n]/.test(text)) return sanitizeText(text);
  return sanitizeText(text.replace(/\s+/g, (run) => (/[\r\n]/.test(run) ? ' ' : run)));
}

/**
 * A brace-display statement rebuilt from XML: its value, when written over several lines, ends on
 * `lastLineIndex` (0-based, relative to the parsed text), a later line than `lineIndex`.
 */
export interface XmlStatement extends SetFormatStatement {
  lastLineIndex?: number;
  children: XmlStatement[];
}

/** Result of converting an element tree to brace-display statements. */
export interface XmlStatements {
  statements: XmlStatement[];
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

  const statement = (text: string, block: boolean, line: number, children: XmlStatement[], lastLine?: number): XmlStatement => {
    let bounded = text;
    if (bounded.length > MAX_LINE_LENGTH) {
      bounded = bounded.slice(0, MAX_LINE_LENGTH);
      longLines.push(line);
    }
    const out: XmlStatement = { text: bounded, block, lineIndex: line, children };
    if (lastLine !== undefined && lastLine > line) out.lastLineIndex = lastLine;
    return out;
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

  /** The last line a leaf's start tag or text reaches. */
  const leafEnd = (element: XmlElement): number => Math.max(element.line, element.tagEndLine ?? -1, element.textEndLine ?? -1);

  const convert = (element: XmlElement): XmlStatement => {
    const label = labelOf(element);

    if (element.children.length === 0) {
      const value = normalizeText(element.text);
      // a value written over several lines is one statement that ends where its text does
      if (value.length > 0) return statement(`${label} ${quoteValue(value)}`, false, element.line, [], leafEnd(element));
      return statement(label, element.flattened === true, element.line, [], element.tagEndLine);
    }

    if (isMemberList(element)) {
      const values = element.children.map((child) => quoteValue(normalizeText(child.text)));
      const text = values.length === 1 ? `${label} ${values[0]}` : `${label} [ ${values.join(' ')} ]`;
      // a member written over several lines is read into the statement, which then ends where the
      // last member does (members one to a line leave the statement on its own line, as before)
      const spread = element.children.some((child) => leafEnd(child) > child.line);
      const end = spread ? element.children.reduce((last, child) => Math.max(last, leafEnd(child)), element.tagEndLine ?? -1) : element.tagEndLine;
      return statement(text, false, element.line, [], end);
    }

    return statement(label, true, element.line, element.children.map(convert), element.tagEndLine);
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
