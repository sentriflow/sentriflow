// packages/core/src/parser/lines.ts
// What each line of a parsed text is, read from the tree the parser built, the text and the vendor's
// comment patterns: a document fact (`ConfigDocument.lineTable()`), not a second reader of any layout.

import type { ConfigNode } from '../types/ConfigNode';
import { isCommentLine } from './lineClass';
import { sanitizeText } from './Sanitizer';
import type { VendorSchema } from './VendorSchema';

/**
 * What a line is:
 * - `statement`: a node other than a comment starts on it (also a line of a guessed banner's text,
 *   which the parser reads as a statement too), or it continues a statement the parser joined from
 *   several lines (a value quoted over several lines in set commands or written over several lines
 *   in XML: its `loc` is its first line and `ConfigNode.lastLine` its last);
 * - `free-text`: a line of a free-text block after the statement that opens it (the end delimiter's
 *   line and a terminator line included);
 * - `blank`: nothing but whitespace and control characters;
 * - `comment`: a comment node starts on it, or it matches the vendor's comment patterns;
 * - `other`: anything else (block enders, braces, a line the parser discarded or joined to the line
 *   before it).
 */
export type LineKind = 'blank' | 'comment' | 'statement' | 'free-text' | 'other';

/** The kind of every line of a parsed text, numbered as `ConfigNode.loc` numbers them. */
export interface LineTable {
  /** The number of the first line (a snippet's `startLine`). */
  readonly first: number;
  /** How many lines the text has. */
  readonly count: number;
  /** The kind of `line`; a `RangeError` for a line outside `first` to `first + count - 1`. */
  kind(line: number): LineKind;
  /**
   * The first node, in document order, that starts on `line` and is not a comment; on a line that
   * continues a statement's quoted value, that statement.
   */
  statementAt(line: number): ConfigNode | undefined;
  /** The node whose free-text block (`ConfigNode.block`) covers `line`, its first line included. */
  blockAt(line: number): ConfigNode | undefined;
  /** The lines of `kind`, ascending. */
  linesOf(kind: LineKind): readonly number[];
}

// Verify the original line as well as the tree position. Some parser
// inputs retain CR in rawText while the line table splits on CRLF.
export function matchesSource(node: ConfigNode, at: number, lines: readonly string[], table: LineTable): boolean {
  const raw = lines[at - table.first];
  return raw !== undefined && node.loc.startLine === at && table.statementAt(at) === node &&
    !node.block && node.lexicalScope === undefined && (raw === node.rawText || raw + '\r' === node.rawText);
}

// A filtered tree can omit an indented child without removing its source.
// Blank lines and comments do not end an indented body.
export function hasIndentedFollower(lines: readonly string[], table: LineTable, line: number): boolean {
  for (let at = line + 1; at < table.first + table.count; at++) {
    const kind = table.kind(at);
    if (kind !== 'blank' && kind !== 'comment') return /^\s/.test(lines[at - table.first] ?? '');
  }
  return false;
}

const KINDS: readonly LineKind[] = ['blank', 'comment', 'statement', 'free-text', 'other'];

/**
 * The line table of a parse: `roots` the tree, `lines` the text's lines, `vendor` the schema it was
 * parsed with, `first` the number of the first line. Nodes outside the lines are left out.
 */
export function buildLineTable(roots: readonly ConfigNode[], lines: readonly string[], vendor: VendorSchema, first: number): LineTable {
  const count = lines.length;
  // indexes into KINDS, set from the weakest kind to the strongest, each overriding the one before
  const kinds = new Uint8Array(count);
  const statements = new Map<number, ConfigNode>();
  const blocks = new Map<number, ConfigNode>();
  const comments: number[] = [];
  const continued = new Map<number, ConfigNode>();
  const inside = (line: number): boolean => line >= first && line < first + count;
  lines.forEach((line, i) => {
    const text = sanitizeText(line);
    kinds[i] = text === '' ? 0 : isCommentLine(vendor, text) ? 1 : 4;
  });
  const stack = [...roots].reverse();
  for (let node = stack.pop(); node; node = stack.pop()) {
    const start = node.loc.startLine;
    if (node.type === 'comment') {
      if (inside(start)) comments.push(start - first);
    } else if (node.type !== 'virtual_root') {
      if (inside(start) && !statements.has(start - first)) statements.set(start - first, node);
      // a statement joined from several lines: the lines after its first, up to its last
      for (let line = Math.max(start + 1, first); node.lastLine !== undefined && line <= node.lastLine && inside(line); line++) {
        if (!continued.has(line - first)) continued.set(line - first, node);
      }
      for (let line = Math.max(start, first); node.block && line <= node.loc.endLine && inside(line); line++) {
        if (!blocks.has(line - first)) blocks.set(line - first, node);
        if (line > start) kinds[line - first] = 3;
      }
    }
    for (let i = node.children.length - 1; i >= 0; i--) {
      const child = node.children[i];
      if (child) stack.push(child);
    }
  }
  for (const i of comments) kinds[i] = 1;
  for (const [i, node] of continued) {
    kinds[i] = 2;
    if (!statements.has(i)) statements.set(i, node);
  }
  for (const i of statements.keys()) kinds[i] = 2;

  const index = (line: number): number => {
    if (!Number.isInteger(line) || !inside(line)) throw new RangeError(`line ${line} is not in lines ${first} to ${first + count - 1}`);
    return line - first;
  };
  return {
    first,
    count,
    kind: (line) => KINDS[kinds[index(line)] ?? 4] ?? 'other',
    statementAt: (line) => statements.get(line - first),
    blockAt: (line) => blocks.get(line - first),
    linesOf: (kind) => {
      const out: number[] = [];
      kinds.forEach((k, i) => {
        if (KINDS[k] === kind) out.push(first + i);
      });
      return out;
    },
  };
}
