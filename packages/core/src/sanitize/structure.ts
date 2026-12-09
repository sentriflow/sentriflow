// What the parsed document tells the config sanitiser about each line: where a
// statement stands, its secret context as the document's secret index reads it (an SNMP section,
// inside a section, below a bare secret keyword), and which lines are the body of a free-text block
// the parser recorded (a banner, a certificate hex dump).

import { SecretLines } from '../engine/secrets/secretIndex';
import type { SecretLineContext } from '../engine/secrets/spans';
import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import type { FreeTextBlock } from '../parser/freeText';
import { hasControlChar } from '../parser/controlChars';
import type { Span } from './found';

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
  opaque: Map<number, OpaqueLine>;
  /** Bare text ranges located by the XML document reader, when scoped banner fields exist. */
  xmlBanners?: ReadonlyMap<number, readonly Span[]>;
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
  const walk = (list: readonly ConfigNode[], parents: readonly string[]): void => {
    for (const node of list) {
      const real = node.type !== 'virtual_root';
      if (real && !pathInLine && node.loc && !structure.parents.has(node.loc.startLine)) structure.parents.set(node.loc.startLine, parents);
      if (node.children.length > 0) walk(node.children, real ? [...parents, node.id] : parents);
    }
  };
  walk(nodes, NO_PARENTS);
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
