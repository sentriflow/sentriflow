// What the parsed document tells the config sanitiser about each line: where a
// statement stands, whether it sits in an SNMP section or below a bare secret keyword, and which
// lines are the body of a free-text block the parser recorded (a banner, a certificate hex dump).

import { lineSecretContexts, nestedSecretLines } from '../engine/secretMask';
import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import type { FreeTextBlock } from '../parser/freeText';

/** A line inside a free-text block of the parser. */
export interface OpaqueLine {
  /** `text`: banner text; `hex`: a certificate body; `keep`: the line that ends the block. */
  kind: 'text' | 'hex' | 'keep';
  /** The delimiter that ends the banner on this line: the text stops before it. */
  until?: string;
}

export interface Structure {
  /** Per line where a statement starts: the ids of the enclosing statements, outermost first. */
  parents: Map<number, readonly string[]>;
  /** Per line: SNMP section, and whole line a secret (`lineSecretContexts`). A missing line is neither. */
  contexts: Map<number, { snmp: boolean; whole: boolean }>;
  /** Lines inside a section (`nestedSecretLines`): a password policy or user-level word there is a password. */
  nested: ReadonlySet<number>;
  opaque: Map<number, OpaqueLine>;
}

export const NO_PARENTS: readonly string[] = [];
const KEEP: OpaqueLine = { kind: 'keep' };
const HEX: OpaqueLine = { kind: 'hex' };
const TEXT: OpaqueLine = { kind: 'text' };

/** Nothing known: the parse failed (D2.4). */
export const emptyStructure = (): Structure => ({ parents: new Map(), contexts: new Map(), nested: new Set(), opaque: new Map() });

/**
 * How line `line` of `texts`, after the first of `node`'s block, is read: its body (`hex` or `text`),
 * or on its last line the text up to the delimiter, or a line that ends the block and stays.
 */
const opaqueLine = (node: ConfigNode, block: FreeTextBlock, texts: readonly string[], line: number): OpaqueLine => {
  const body = block.content === 'hex' ? HEX : TEXT;
  if (line !== node.loc.endLine) return body;
  if (block.end === 'delimiter') {
    if (block.content === 'hex') return body;
    // the delimiter as the first line writes it: a raw Ctrl-C (which the parser names `^C`) is not
    // closed by the two characters `^C`
    const first = texts[node.loc.startLine] ?? '';
    const until = block.delimiter === '^C' && first.charCodeAt(block.head.start - 1) === 3 ? '\u0003' : block.delimiter;
    return { kind: 'text', until };
  }
  if (block.tailEnd === undefined) return body;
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
  const structure: Structure = { parents: new Map(), contexts: lineSecretContexts(nodes), nested: nestedSecretLines(nodes), opaque: new Map() };
  // a set or full-path line names its own keywords: it is never the bare value of a keyword above it,
  // whatever tree the parser builds from the shared path
  if (pathInLine) for (const context of structure.contexts.values()) context.whole = false;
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
