// What the parsed tree tells the config sanitiser about each line: where a
// statement stands, whether it sits in an SNMP section or below a bare secret keyword, and which
// lines are the body of a free-text block of the parser (a banner, a certificate hex dump).

import { tokenize } from '../engine/secrets/tokens';
import { lineSecretContexts, nestedSecretLines } from '../engine/secrets/contexts';
import type { VendorSchema } from '../parser/VendorSchema';
import type { ConfigNode } from '../types/ConfigNode';
import { bannerText } from '../parser/freeText';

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

/** Nothing known: the parse failed (D2.4). */
export const emptyStructure = (): Structure => ({ parents: new Map(), contexts: new Map(), nested: new Set(), opaque: new Map() });

/**
 * One walk of the tree, with the path to each node carried along (the same ids `ancestorsOf` gives,
 * without its per-node search, which is not linear over a flat file). `pathInLine`: the lines are in
 * set or full-path form, so each names its own path and the tree built from them is not where a
 * line stands.
 */
export const readStructure = (nodes: readonly ConfigNode[], schema: VendorSchema, texts: readonly string[], pathInLine: boolean): Structure => {
  const structure: Structure = { parents: new Map(), contexts: lineSecretContexts(nodes), nested: nestedSecretLines(nodes), opaque: new Map() };
  // a set or full-path line names its own keywords: it is never the bare value of a keyword above it,
  // whatever tree the parser builds from the shared path
  if (pathInLine) for (const context of structure.contexts.values()) context.whole = false;
  const blocks = schema.opaqueBlocks;
  const markOpaque = (from: number, to: number): void => {
    const first = texts[from] ?? '';
    const trimmed = first.trim();
    const def = blocks?.find((d) => d.pattern.test(trimmed));
    const hex = tokenize(trimmed)[0]?.word === 'certificate';
    for (let i = from + 1; i < to; i++) structure.opaque.set(i, { kind: hex ? 'hex' : 'text' });
    const end = def?.end;
    if (end === 'delimiter' && !hex) structure.opaque.set(to, { kind: 'text', until: bannerText(first)?.delimiter ?? '' });
    else if (end === 'delimiter-line' || (end instanceof RegExp && end.test((texts[to] ?? '').trim()))) structure.opaque.set(to, KEEP);
    else structure.opaque.set(to, { kind: hex ? 'hex' : 'text' });
  };
  // Lines where a node starts. A guessed banner (no end delimiter) spans lines the parser also reads
  // as statements: those lines are statements here too, never banner text
  const starts = new Set<number>();
  const walk = (list: readonly ConfigNode[], parents: readonly string[]): void => {
    for (const node of list) {
      const real = node.type !== 'virtual_root';
      if (real && node.loc) {
        const line = node.loc.startLine;
        starts.add(line);
        if (!pathInLine && !structure.parents.has(line)) structure.parents.set(line, parents);
        const last = Math.min(node.loc.endLine, texts.length - 1);
        if (blocks && node.children.length === 0 && last > line) markOpaque(line, last);
      }
      if (node.children.length > 0) walk(node.children, real ? [...parents, node.id] : parents);
    }
  };
  walk(nodes, NO_PARENTS);
  for (const line of starts) structure.opaque.delete(line);
  return structure;
};
