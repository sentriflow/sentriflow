// What the parsed document tells the config sanitiser about each line: where a
// statement stands, its secret context as the document's secret index reads it (an SNMP section,
// inside a section, below a bare secret keyword), and which lines are the body of a free-text block
// the parser recorded (a banner, a certificate hex dump).

import { SecretLines } from '../engine/secrets/secretIndex';
import { lexicalParentLineOf } from '../engine/secrets/contexts';
import type { ClassicSrosAuthSlot, SecretLineContext } from '../engine/secrets/spans';
import { type ConfigDocument, xmlPasswordBodyRangesOf } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import { braceBannerBody, braceBannerContinuation } from '../parser/freeText';
import type { FreeTextBlock } from '../parser/freeText';
import { hasControlChar } from '../parser/controlChars';
import { xmlPasswordTagsOf } from '../parser/SchemaAwareParser';
import { MAX_LINE_LENGTH } from '../constants';
import type { Span } from './found';
import { isBlankAt } from './line-text';
import { isKeptName } from './names';
import { isKeptValue, isOwnPlaceholder } from './placeholders';
import { isDefaultHostname } from './statements';

/** A line inside a free-text block of the parser. */
export interface OpaqueLine {
  /** `text`: banner text; `hex`: a certificate body; `keep`: the line that ends the block. */
  kind: 'text' | 'hex' | 'keep';
  /** The delimiter that ends the banner on this line: the text stops before it. */
  until?: string;
  /** On the last line of a banner: the line that opens it. */
  opened?: number;
  /** The whole line is text: the opening line is not written as the parser read it. */
  whole?: boolean;
}

/** Proven compact banner bodies and the bounded system setting after them. */
export interface BraceBannerLine {
  bodies: Span[];
  host?: Span;
  ambiguous?: true;
}

/** Raw columns of a selected XML password's payload or syntax. */
export interface XmlCdataPart extends Span {
  kind: 'payload' | 'delimiter' | 'tag-name' | 'tag-attributes';
}

const isLoginBanner = (vendor: string, parents: readonly string[], keyword: string): boolean => {
  if (parents[0] !== 'system' || parents[1] !== 'login') return false;
  return vendor === 'juniper-junos'
    ? parents.length === 2 && (keyword === 'message' || keyword === 'announcement')
    : parents.length === 3 && parents[2] === 'banner' && (keyword === 'pre-login' || keyword === 'post-login');
};

/** A clear plain hostname renders to a stable name placeholder under the ordinary identity rule. */
const isPlainHostname = (raw: string): boolean =>
  /^[a-z0-9-]+$/i.test(raw) && !isKeptName(raw) && !isDefaultHostname(raw) && (!isKeptValue(raw) || isOwnPlaceholder(raw));

/** Only whitespace and the statement or block terminators can separate proved compact ranges. */
const BRACE_CONTENT = /[^\s;}]/;

/** The first compact statement can follow only indentation and the enclosing blocks opened on its line. */
const provedBracePrefix = (raw: string, start: number, parents: readonly string[]): boolean => {
  let at = start;
  while (at > 0 && isBlankAt(raw, at - 1)) at--;
  for (let index = parents.length - 1; at > 0; index--) {
    const parent = parents[index];
    if (!parent || raw[--at] !== '{') return false;
    while (at > 0 && isBlankAt(raw, at - 1)) at--;
    at -= parent.length;
    if (at < 0 || !raw.startsWith(parent, at)) return false;
    while (at > 0 && isBlankAt(raw, at - 1)) at--;
  }
  return true;
};

const compactBannerLine = (node: ConfigNode, parents: readonly string[], vendor: string, raw: string | undefined, scoped?: BraceBannerLine): BraceBannerLine | undefined => {
  if (scoped?.ambiguous) return scoped;
  const head = node.words[0];
  const banner = node.type === 'command' && head && isLoginBanner(vendor, parents, head.text);
  if (!scoped && !banner) return undefined;
  const last = node.words.at(-1);
  const previous = scoped?.bodies.at(-1);
  if (head && !head.quoted && last && raw && raw.slice(head.start, head.end) === head.text &&
      (!previous || (previous.end < head.start && !BRACE_CONTENT.test(raw.slice(previous.end + 1, head.start))))) {
    if (banner && !scoped?.host) {
      const body = braceBannerBody(raw, head.end, last.end);
      // The existing whole-line rule covers a banner that starts the line and stands by itself.
      if (body && (scoped || provedBracePrefix(raw, head.start, parents)) &&
          (head.start > node.indent || BRACE_CONTENT.test(raw.slice(last.end)))) {
        if (!scoped) return { bodies: [body] };
        scoped.bodies.push(body);
        return scoped;
      }
    } else if (scoped && node.type !== 'comment' &&
        parents.length === 1 && parents[0] === 'system' && head.text === 'host-name' &&
        node.words.length === 2 && !scoped.host && isPlainHostname(raw.slice(last.start, last.end)) &&
        /^\s*(?:[;}]|$)/.test(raw.slice(last.end))) {
      scoped.host = { start: head.start, end: last.end };
      return scoped;
    }
  }
  // Other same-line siblings can hold data in roles the compact reader cannot prove.
  if (scoped) scoped.ambiguous = true;
  return scoped;
};

export interface Structure {
  /** Per line where a statement starts: the ids of the enclosing statements, outermost first. */
  parents: Map<number, readonly string[]>;
  /**
   * The secret context of a line, from the document's secret index (`SecretLines.lineContext`): in an
   * SNMP section, inside a section (a password policy or user-level word there is a password), all of it
   * part of another secret's value. Each is set only when true: a line not known to be inside a section
   * counts as inside one when it is indented (`SecretLineContext.nested`).
   */
  context: (line: number) => SecretLineContext;
  /** End of the raw deactivation prefix, including its indentation and first parser-visible separator. */
  deactivationEnd?: (line: number) => number | undefined;
  /** Exact physical operand of a parsed classic SR OS authentication child. */
  classicSrosAuth?: (line: number) => ClassicSrosAuthSlot | undefined;
  opaque: Map<number, OpaqueLine>;
  /** Bare text ranges located by the XML document reader, when scoped banner fields exist. */
  xmlBanners?: ReadonlyMap<number, readonly Span[]>;
  /** The raw payload and syntax of proved password CDATA bodies, by physical row. */
  xmlCdata?: ReadonlyMap<number, readonly XmlCdataPart[]>;
  /** Same-line banner bodies in the parsed Junos and VyOS login paths. */
  braceBanners?: ReadonlyMap<number, BraceBannerLine>;
  /** Open and close columns of a positively bounded VyOS banner over two lines, keyed by the opening line. */
  braceContinuations?: ReadonlyMap<number, { open: number; close: number }>;
  /**
   * The document's input format is XML. In any other file a line that starts with `<` also gives up the
   * index's spans outside its tags (`<!-- x --> password <v>`).
   */
  xml: boolean;
}

export const NO_PARENTS: readonly string[] = [];
/** At most eight frozen contexts, keyed by the three flags the sanitiser keeps. */
const PROJECTIONS: SecretLineContext[] = [];
const KEEP: OpaqueLine = { kind: 'keep' };
const HEX: OpaqueLine = { kind: 'hex' };
const TEXT: OpaqueLine = { kind: 'text' };

const XML_PASSWORD_NAME_LENGTH = 'password'.length;
const CDATA_OPEN_LENGTH = '<![CDATA['.length;
const CDATA_CLOSE_LENGTH = ']]>'.length;

/** Maps parser offsets in the LF-joined source onto the existing raw text rows. */
const xmlCdataLines = (doc: ConfigDocument, texts: readonly string[]): Structure['xmlCdata'] => {
  const ranges = xmlPasswordBodyRangesOf(doc);
  if (!ranges) return undefined;
  let parts: Map<number, XmlCdataPart[]> | undefined;
  let line = 0;
  let offset = 0;
  const seek = (start: number): void => {
    while (line < texts.length) {
      const end = offset + (texts[line]?.length ?? 0);
      if (start <= end) return;
      offset = end + 1;
      line++;
    }
  };
  // A long row is replaced whole by the ordinary fail-safe. Do not repair only the rest of its element.
  const boundedRows = (start: number, end: number): boolean => {
    seek(start);
    let at = offset;
    for (let row = line; row < texts.length; row++) {
      const length = texts[row]?.length ?? 0;
      if (length > MAX_LINE_LENGTH) return false;
      if (at + length >= end) return true;
      at += length + 1;
    }
    return false;
  };
  const add = (start: number, end: number, kind: XmlCdataPart['kind']): void => {
    while (start < end && line < texts.length) {
      const rowEnd = offset + (texts[line]?.length ?? 0);
      const to = Math.min(rowEnd, end);
      if (start < to) {
        const part = { start: start - offset, end: to - offset, kind };
        const row = parts?.get(line);
        if (row) row.push(part);
        else (parts ??= new Map()).set(line, [part]);
      }
      if (end <= rowEnd) return;
      offset = rowEnd + 1;
      start = Math.max(start, offset);
      line++;
    }
  };
  for (let i = 0; i < ranges.length; i++) {
    const range = ranges[i];
    if (range?.kind !== 'cdata') continue;
    const tags = xmlPasswordTagsOf(range);
    if (!tags) continue;
    const [openName, closeName, closeEnd] = tags;
    if (!boundedRows(openName, closeEnd)) continue;
    const nameEnd = openName + XML_PASSWORD_NAME_LENGTH;
    add(openName, nameEnd, 'tag-name');
    add(nameEnd, range.start - CDATA_OPEN_LENGTH - 1, 'tag-attributes');
    add(range.start - CDATA_OPEN_LENGTH, range.start, 'delimiter');
    add(range.start, range.end, 'payload');
    add(range.end, range.end + CDATA_CLOSE_LENGTH, 'delimiter');
    add(closeName, closeName + XML_PASSWORD_NAME_LENGTH, 'tag-name');
  }
  return parts;
};

/** Nothing known: the parse failed (D2.4). */
export const emptyStructure = (): Structure => ({ parents: new Map(), context: () => ({}), opaque: new Map(), xml: false });

/**
 * Whether the opening line of `block` holds a control character the parser removed before matching
 * the vendor's definition (a raw Ctrl-C, which it reads as `^C`, aside): up to where its text starts,
 * or anywhere on a line that a terminator line ends (all of it is statement, and a definition may
 * match up to its end). Read as written, such a line may match no definition, or another one; its
 * block's end is then not certain, so the last line is masked whole and never kept.
 */
const unsure = (block: FreeTextBlock, first: string): boolean => {
  const opening = block.end === 'terminator' ? first : first.slice(0, block.head.start);
  return hasControlChar(opening.includes('\u0003') ? opening.replaceAll('\u0003', '') : opening);
};

/**
 * How line `line` of `texts`, after the first of `node`'s block, is read: its body (`hex` or `text`),
 * or on its last line the text up to the delimiter, or a line that ends the block and stays.
 */
const opaqueLine = (node: ConfigNode, block: FreeTextBlock, texts: readonly string[], line: number): OpaqueLine => {
  const body = block.content === 'hex' ? HEX : TEXT;
  if (line !== node.loc.endLine) return body;
  const opened = node.loc.startLine;
  const doubt = unsure(block, texts[opened] ?? '');
  if (block.end === 'delimiter') {
    if (block.content === 'hex') return body;
    // what follows the delimiter is still read as a statement
    return doubt ? { kind: 'text', until: block.delimiter, opened, whole: true } : { kind: 'text', until: block.delimiter, opened };
  }
  if (block.tailEnd === undefined || doubt) return body;
  // a line holding only the delimiter stays; so does the terminator line, when it is written as the
  // parser read it (a control character in it leaves it the block's body)
  return block.end === 'delimiter-line' || (texts[line] ?? '').trim() === block.delimiter ? KEEP : body;
};

/**
 * One walk of the tree, with the path to each node carried along (the same ids `ancestorsOf` gives,
 * without its per-node search, which is not linear over a flat file), and the free-text lines of the
 * document's line table, each read from the block the parser recorded on the statement that opens it.
 * `texts` are the document's lines, numbered from 0. `pathInLine`: the lines are in set or full-path
 * form, so each names its own path and the tree built from them is not where a line stands.
 */
export const readStructure = (doc: ConfigDocument, texts: readonly string[], pathInLine: boolean): Structure => {
  const nodes = doc.roots;
  const index = SecretLines.of(doc);
  const context = (line: number): SecretLineContext => {
    const read = index.lineContext(line);
    // a set or full-path line names its own keywords: it is never the bare value of a keyword above it,
    // whatever tree the parser builds from the shared path
    const whole = read.whole && !pathInLine;
    const key = (read.snmp ? 1 : 0) | (read.nested ? 2 : 0) | (whole ? 4 : 0);
    return PROJECTIONS[key] ??= Object.freeze({ ...(read.snmp ? { snmp: true } : {}), ...(read.nested ? { nested: true } : {}), ...(whole ? { whole: true } : {}) });
  };
  const structure: Structure = { parents: new Map(), context, opaque: new Map(), xml: doc.inputFormat === 'xml' };
  if (structure.xml && doc.vendor?.id === 'paloalto-panos') {
    const xmlCdata = xmlCdataLines(doc, texts);
    if (xmlCdata) structure.xmlCdata = xmlCdata;
  }
  const braceVendor = doc.inputFormat === 'brace' ? doc.vendor?.id : undefined;
  if (braceVendor === 'juniper-junos' && doc.inactive.length > 0) {
    structure.deactivationEnd = (line) => index.deactivationPrefixEnd(line);
  }
  if (doc.inputFormat === 'indent' && doc.vendor?.id === 'nokia-sros') {
    structure.classicSrosAuth = (line) => index.classicSrosAuthAt(line);
  }
  let braceBanners: Map<number, BraceBannerLine> | undefined;
  let braceContinuations: Map<number, { open: number; close: number }> | undefined;
  const walk = (list: readonly ConfigNode[], inherited: readonly string[]): void => {
    for (const node of list) {
      const headerLine = lexicalParentLineOf(node);
      const header = headerLine === undefined ? undefined : index.nodesOn(headerLine)[0];
      const parents = header ? [header.id] : inherited;
      const real = node.type !== 'virtual_root';
      if (real && !pathInLine && node.loc && !structure.parents.has(node.loc.startLine)) structure.parents.set(node.loc.startLine, parents);
      if ((braceVendor === 'juniper-junos' || braceVendor === 'vyos') && real) {
        const line = node.loc.startLine;
        const prior = braceBanners?.get(line);
        const found = compactBannerLine(node, parents, braceVendor, texts[line], prior);
        if (!prior && found) (braceBanners ??= new Map()).set(line, found);
        if (!found && braceVendor === 'vyos' && node.type === 'command' && parents.length === 3) {
          const head = node.words[0];
          const raw = texts[line];
          const next = texts[line + 1];
          if (head && !head.quoted && head.start === node.indent && isLoginBanner(braceVendor, parents, head.text) &&
              raw && raw.slice(head.start, head.end) === head.text && next && next.search(/\S/) >= node.indent) {
            const tail = braceBannerContinuation(raw, head.end, next);
            if (tail) (braceContinuations ??= new Map()).set(line, tail);
          }
        }
      }
      if (node.children.length > 0) walk(node.children, real ? [...parents, node.id] : parents);
    }
  };
  walk(nodes, NO_PARENTS);
  if (braceBanners) {
    for (const [line, scoped] of braceBanners) {
      const raw = texts[line];
      const last = scoped.bodies.at(-1);
      // The brace tree can omit comments after the last node, so check the rest of the raw line.
      if (scoped.ambiguous || !raw || !last || BRACE_CONTENT.test(raw.slice(scoped.host?.end ?? last.end + 1))) braceBanners.delete(line);
    }
    if (braceBanners.size > 0) structure.braceBanners = braceBanners;
  }
  if (braceContinuations) structure.braceContinuations = braceContinuations;
  // A line after the first of a block, as the table reads it: a guessed banner's lines that the parser
  // also reads as statements are statements here too, never banner text
  const table = doc.lineTable();
  if (table) {
    for (const line of table.linesOf('free-text')) {
      const node = table.blockAt(line);
      if (node?.block && line < texts.length) structure.opaque.set(line, opaqueLine(node, node.block, texts, line));
    }
  }
  return structure;
};
