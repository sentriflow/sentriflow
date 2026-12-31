// packages/core/src/engine/document.ts
// One parsed configuration and the facts read from it, each computed once.

// Defined only by the browser bundler. Source consumers retain all facts.
declare const __SF_SANITIZE_ONLY__: boolean;

import type { ConfigNode } from '../types/ConfigNode';
import type { Context } from '../types/IRule';
import type { VendorSchema } from '../parser/VendorSchema';
import type { ParseInputFormat, ParseWarning } from '../parser/SchemaAwareParser';
import { buildLineTable, hasIndentedFollower, type LineTable } from '../parser/lines';
import { blockKindOf, isFlatGlobal, isRuleBoundary } from '../parser/lineClass';
import { isEosLeaf } from '../parser/vendors/arista-eos';
import { sanitizeText } from '../parser/Sanitizer';
import { iosAclPeers, iosInlineAcl, iosPeerEnd, iosRequired } from '../parser/iosBoundary';
import { cxPeers, cxRequired, switchKeyChains, switchSnmpRequired } from '../parser/cxBoundary';
import { eosRequired, eosRouterGlobals } from '../parser/eosRouter';
import { wlcContract, wlcProfiles } from '../parser/wlcBoundary';
import { nxResidualGlobals, vrpNxRequired, vrpSslEnd, vrpSslPolicy } from '../parser/vrpNxBoundary';
import { vrpIndentedGlobals } from '../parser/vrpIndent';
import { selectorText } from './selector';
import { SentriflowError } from '../errors';

/**
 * A fact of a configuration: a value computed from a {@link ConfigDocument}
 * on its first request and kept for that document. A fact is identified by
 * its object, so define it once, at module level; the name (`<family>/<what>`)
 * is for reading and for {@link ConfigDocument.computedFacts}.
 */
export interface Fact<T> {
  readonly name: string;
  readonly compute: (doc: ConfigDocument) => T;
}

/** Defines a fact; read it with `doc.memo(fact)`. */
export function defineFact<T>(name: string, compute: (doc: ConfigDocument) => T): Fact<T> {
  return { name, compute };
}

/** What a parser knows about a configuration besides its tree. */
export interface ConfigDocumentInit {
  roots: ConfigNode[];
  text?: string;
  vendor?: VendorSchema;
  inputFormat?: ParseInputFormat;
  warnings?: readonly ParseWarning[];
  /** The number of the text's first line, as the parser was given it (`ParserOptions.startLine`); 0 by default. */
  startLine?: number;
  /**
   * The statements the configuration marks deactivated, which the parser keeps out of the tree
   * (`SchemaAwareParser.getInactive()`): no rule sees them; the secret index masks their lines.
   */
  inactive?: readonly ConfigNode[];
}

/** Where a node was read: its parent (null for a root) and its index in the parent's children (or the roots). */
interface Link {
  parent: ConfigNode | null;
  index: number;
}

const skipped = (node: ConfigNode): boolean => node.type === 'virtual_root' || node.type === 'comment';

const linksFact = defineFact('document/parents', (doc) => {
  const links = new Map<ConfigNode, Link>();
  const stack: ConfigNode[] = [];
  doc.roots.forEach((root, index) => {
    links.set(root, { parent: null, index });
    stack.push(root);
  });
  for (let parent = stack.pop(); parent; parent = stack.pop()) {
    const node = parent;
    node.children.forEach((child, index) => {
      links.set(child, { parent: node, index });
      stack.push(child);
    });
  }
  return links;
});

// The values the built-in facts hand out are frozen: they are shared by every
// rule of every run of the document.
const topLevelFact = defineFact('document/top-level', (doc) =>
  Object.freeze(
    doc.roots.flatMap((root) => (root.type === 'virtual_root' ? root.children : [root])).filter((node) => node.type !== 'comment')
  )
);

const statementsFact = defineFact('document/statements', (doc) => {
  const out: ConfigNode[] = [];
  const stack = [...doc.roots].reverse();
  for (let node = stack.pop(); node; node = stack.pop()) {
    if (!skipped(node)) out.push(node);
    for (let i = node.children.length - 1; i >= 0; i--) {
      const child = node.children[i];
      if (child) stack.push(child);
    }
  }
  return Object.freeze(out);
});

const firstWordsFact = defineFact('document/first-words', (doc) => {
  const groups = new Map<string, ConfigNode[]>();
  for (const node of doc.statements()) {
    const word = selectorText(node.id).split(' ')[0] ?? '';
    const group = groups.get(word);
    if (group) group.push(node);
    else groups.set(word, [node]);
  }
  for (const group of groups.values()) Object.freeze(group);
  return groups;
});

const lineTableFact = defineFact('document/line-table', (doc): LineTable | undefined => {
  const { text, vendor } = doc;
  return text === undefined || vendor === undefined ? undefined : buildLineTable(doc.roots, doc.lines(), vendor, doc.startLine);
});

/**
 * How a document's statements were placed in its tree (see {@link ConfigDocument.hierarchy}):
 * `explicit` by braces, `set` paths, XML or full paths; `indentation` by indentation alone; `schema`
 * by the vendor's blocks, with no statement indented under another; `mixed` by both.
 */
export type Hierarchy = 'explicit' | 'indentation' | 'schema' | 'mixed';

const EXPLICIT_FORMATS: ReadonlySet<ParseInputFormat> = new Set<ParseInputFormat>(['brace', 'set', 'xml', 'flat']);

/**
 * Whether the statements after a top-level section may belong to it: its body was placed by the
 * vendor's blocks (a child indented no deeper than the header), or it has no children and its kind
 * of block may have a body. Projected EOS settings and sections with `body: false` take no body.
 * Without the vendor, any kind may. A statement that opens a free-text block (a banner) takes nothing after it: the
 * block's end is known.
 */
const mayTakeNext = (section: ConfigNode, vendor: VendorSchema | undefined): boolean => {
  if (section.block || section.lexicalScope === 'serving') return false;
  const first = section.children[0];
  if (first) return first.indent <= section.indent;
  return !vendor || (!isEosLeaf(section.id, vendor) && vendor.blockStarters[blockKindOf(vendor, section.id)]?.body !== false);
};

/**
 * The top-level statements whose place is a guess: after a section that may take them (mayTakeNext),
 * every statement up to the next top-level section, and any top-level statement with `placedBy`.
 * Empty for brace, `set`, XML and full-path input.
 */
const uncertainTopFact = defineFact('document/uncertain-top-level', (doc) => {
  const out = new Set<ConfigNode>();
  const format = doc.inputFormat;
  if (format !== undefined && EXPLICIT_FORMATS.has(format)) return out;
  let open = false;
  for (const node of doc.topLevel()) {
    if (node.type === 'section') open = mayTakeNext(node, doc.vendor);
    else if (open || node.placedBy !== undefined) {
      // In a filtered copy, a promoted command can be the only evidence
      // of the omitted section. Keep later commands uncertain until a section.
      if (node.placedBy === 'schema' && isFlatGlobal(node.id, doc.vendor, 'recover')) open = true;
      out.add(node);
    }
  }
  return out;
});

// FortiOS prints nested config/edit pairs even in flat exports. Only a
// balanced outer end is evidence. Stop at a gap rather than guessing depth.
function fortiEnds(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  if (doc.startLine || doc.firstStatement()?.source === 'snippet') return;
  const stack: ConfigNode[] = [];
  let quote = '';
  for (let line = table.first; line < table.first + table.count; line++) {
    const source = doc.lines()[line - table.first];
    if (source === undefined) return;
    const continued = quote !== '';
    if (!continued && (table.kind(line) === 'blank' || table.kind(line) === 'comment')) continue;

    // A literal end inside a quoted value is not a terminator. A closing
    // quote can itself be on a line classified as a comment.
    const text = sanitizeText(source);
    if (/\\\s*$/.test(text)) return;
    for (let i = 0; i < text.length; i++) {
      const c = text.charAt(i);
      if (c === '\\') i++;
      else if (quote) {
        if (c === quote) quote = '';
      } else if ((c === '"' || c === "'") && /[\s='"]/.test(text.charAt(i - 1) || ' ')) quote = c;
    }
    if (continued) continue;
    const node = table.statementAt(line);
    if (!node || node.block || (source !== node.rawText && source + '\r' !== node.rawText)) return;
    if (/^(config|edit)$/i.test(node.id) || (quote && !/^set\s/i.test(node.id))) return;
    if (/^(config|edit)\s+\S/i.test(node.id)) stack.push(node);
    else if (/^(end|next)$/i.test(node.id)) {
      const opener = stack.pop();
      const end = /^end$/i.test(node.id);
      if (!opener || end !== /^config\s/i.test(opener.id)) return;
      if (end && !stack.length && !opener.indent && !node.indent && opener.blockDepth === 0 &&
          doc.isTopLevel(opener) && doc.isTopLevel(node) && !node.children.length) confirmed.add(node);
    }
  }
}

// This supplements the conservative uncertainty fact for rules only.
// An omitted statement breaks the chain, even in an otherwise flat copy.
const confirmedGlobals = typeof __SF_SANITIZE_ONLY__ !== 'undefined' && __SF_SANITIZE_ONLY__
  ? undefined
  : defineFact('document/confirmed-globals', (doc) => {
  const confirmed = new Set<ConfigNode>();
  const table = doc.lineTable();
  if (!table || !doc.vendor) return confirmed;
  if (doc.vendor.id === 'cisco-nxos') nxResidualGlobals(doc, table, confirmed);
  if (doc.vendor.id === 'arista-eos') eosRouterGlobals(doc, table, confirmed);
  if (doc.vendor.id === 'aruba-aosswitch') switchKeyChains(doc, table, confirmed);
  if (doc.vendor.id === 'aruba-aoscx') cxPeers(doc, table, confirmed);
  if (doc.vendor.id === 'aruba-wlc') wlcProfiles(doc, table, confirmed);
  if (doc.vendor.id === 'huawei-vrp') vrpIndentedGlobals(doc, table, confirmed);
  if (doc.vendor.id === 'fortinet-fortigate') {
    fortiEnds(doc, table, confirmed);
    return confirmed;
  }
  let next: number | undefined;
  // A real block cannot certify arbitrary following commands. Require
  // independent global syntax for each one until the first mismatch.
  let required: Pick<RegExp, 'test'> | undefined;
  let flatAcl = false;
  for (const node of doc.topLevel()) {
    const line = node.loc.startLine;
    const source = doc.lines()[line - table.first];
    if (node.indent || node.block || node.lexicalScope !== undefined ||
        table.statementAt(line) !== node || (source !== node.rawText && source + '\r' !== node.rawText)) {
      next = undefined;
      continue;
    }
    if (next !== undefined) {
      while (next < line && (table.kind(next) === 'blank' || table.kind(next) === 'comment')) next++;
    }
    // These blocks already have indented bodies. Reclassifying the nodes as
    // sections would reset the masking scope of following flat commands.
    const firewall = doc.vendor.id === 'aruba-wlc' && /^firewall$/i.test(node.id);
    const eosBlock = doc.vendor.id === 'arista-eos' && /^(?:system l1|ip security)$/i.test(node.id);
    const ssl = doc.vendor.id === 'huawei-vrp' && /^ssl policy(?: |$)/i.test(node.id);
    if (node.children.length || firewall || eosBlock || ssl) {
      if (doc.vendor.id === 'cisco-ios' && required && next === line) {
        const after = iosPeerEnd(node, doc.lines(), table, required);
        if (after !== undefined) {
          confirmed.add(node);
          // A verified IOS block can establish another complete peer, never
          // restore the flat-command allowance of the numbered ACL.
          flatAcl = false;
          next = after;
          continue;
        }
      }
      if (ssl && !required && next === line && vrpSslPolicy.test(node.id)) {
        const after = vrpSslEnd(node, doc.lines(), table);
        if (after !== undefined) {
          confirmed.add(node);
          next = after;
          continue;
        }
      }
      const child = node.children[0];
      const body = doc.lines()[line + 1 - table.first];
      const adjacent = body !== undefined && child && child.loc.startLine === line + 1 &&
        table.statementAt(line + 1) === child && (body === child.rawText || body + '\r' === child.rawText);
      // VRP groups this flat peer under the bare switch. The following
      // physical separator closes the pair, even with an anonymised ID.
      if (adjacent && doc.vendor.id === 'huawei-vrp' && node.blockDepth === 0 &&
          /^snmp-agent$/i.test(node.id) && node.children.length === 1 && child.placedBy === 'schema' &&
          !child.indent && !child.children.length && /^snmp-agent local-engineid [a-z0-9]{1,64}$/i.test(child.id) &&
          doc.lines()[line + 2 - table.first] === '#') {
        next = line + 3;
        required = undefined;
        continue;
      }
      if (adjacent && !required && next === line && node.type === 'command' && !node.placedBy && child.indent > 0 &&
          (eosBlock || firewall)) {
        confirmed.add(node);
        // A clipped firewall body cannot justify a contract beyond it.
        const end = line + node.children.length + 1;
        if (firewall && doc.lines()[end - table.first] === '!' && node.children.every((item, i) => {
          const at = line + i + 1;
          const raw = doc.lines()[at - table.first];
          return item.indent > 0 && !item.children.length && !item.block && item.loc.startLine === at &&
            table.statementAt(at) === item && (raw === item.rawText || raw + '\r' === item.rawText);
        })) {
          next = end + 1;
          required = wlcContract;
          continue;
        }
      }
      next = undefined;
      continue;
    }
    if (node.type === 'section') {
      required = doc.vendor.id === 'cisco-ios' ? iosRequired(node.id, doc.lines()[line + 1 - table.first])
        : doc.vendor.id === 'aruba-aoscx' ? cxRequired(node.id)
        : doc.vendor.id === 'aruba-aosswitch' ? switchSnmpRequired(node.id)
        : doc.vendor.id === 'arista-eos' ? eosRequired(node.id)
        : vrpNxRequired(doc.vendor.id, node.id);
      flatAcl = required === iosAclPeers;
      next = node.blockDepth === 0 && (required || isRuleBoundary(node, doc.vendor)) ? line + 1 : undefined;
      continue;
    }
    if (next === undefined) continue;
    if (hasIndentedFollower(doc.lines(), table, line)) {
      next = undefined;
      continue;
    }
    if (flatAcl && next === line && !node.placedBy && iosInlineAcl(node.id)) {
      confirmed.add(node);
      next = undefined;
      continue;
    }
    const matches = required && !flatAcl ? required.test(node.id)
      : !(flatAcl && /^ipv6 access-list(?: |$)/i.test(node.id)) &&
        (node.placedBy === undefined || isFlatGlobal(node.id, doc.vendor, 'place'));
    if (next !== line || !matches) {
      next = undefined;
      continue;
    }
    confirmed.add(node);
    next = line + 1;
  }
  return confirmed;
});

const hierarchyFact = defineFact('document/hierarchy', (doc): Hierarchy => {
  const format = doc.inputFormat;
  if (format !== undefined && EXPLICIT_FORMATS.has(format)) return 'explicit';
  let guessed = doc.memo(uncertainTopFact).size > 0;
  let indented = false;
  const visit = (list: readonly ConfigNode[], header: ConfigNode | undefined): void => {
    for (const node of list) {
      if (node.type === 'comment') continue;
      if (node.placedBy !== undefined) guessed = true;
      else if (header && node.indent > header.indent) indented = true;
      visit(node.children, node.type === 'virtual_root' ? undefined : node);
    }
  };
  visit(doc.roots, undefined);
  if (!guessed) return 'indentation';
  return indented ? 'mixed' : 'schema';
});

const NO_WARNINGS: readonly ParseWarning[] = Object.freeze([]);
const NO_NODES: readonly ConfigNode[] = Object.freeze([]);

/** What computing a fact gave: its value, or the error it threw. */
type Outcome = { value: unknown } | { error: unknown };

/** Lets ancestorsOf read a document's parents again (set in the class body). */
let dropParents: (doc: ConfigDocument) => void;

/** Absolute UTF-16 bounds of a selected multiline PAN-OS password body. @internal */
export interface XmlPasswordBodyRange {
  readonly kind: 'text' | 'cdata';
  readonly start: number;
  readonly end: number;
}

interface XmlPasswordBodySource {
  readonly text: string;
  readonly startLine: number;
  readonly ranges: readonly XmlPasswordBodyRange[];
}

/** Associates the parser's source evidence with the document of the returned roots. @internal */
export let rememberXmlPasswordBodySource: (roots: ConfigNode[], source: XmlPasswordBodySource) => void;
/** Reads the ranges only when the document describes the same raw text and line origin. @internal */
export let xmlPasswordBodyRangesOf: (doc: ConfigDocument) => readonly XmlPasswordBodyRange[] | undefined;

/**
 * The document of each root array. A parser returns a new array for every
 * text it parses, and a tree is not changed in place after parsing, so a
 * root array stands for one configuration: a changed configuration is a new
 * array, and so a new document. A tree changed in place keeps the facts
 * already computed for it.
 */
const documents = new WeakMap<ConfigNode[], ConfigDocument>();

/**
 * One parsed configuration: its roots, what the parser knew about it, and
 * the facts read from it. Each fact (the built-in ones below, and any a rule
 * family defines with {@link defineFact}) is computed on its first request
 * and kept for the document. Rules reach the engine's document as
 * `context.doc` (or `documentOf(context)` from a bare context).
 */
export class ConfigDocument {
  private info: Omit<ConfigDocumentInit, 'roots'> = {};
  private readonly values = new Map<Fact<unknown>, Outcome>();
  private readonly counts = new Map<string, number>();
  /** Facts being computed, to refuse a fact that asks for itself. */
  private readonly pending = new Set<Fact<unknown>>();
  private lineCache: readonly string[] | undefined;
  #xmlPasswordBodySource?: XmlPasswordBodySource;

  static {
    dropParents = (doc) => {
      doc.values.delete(linksFact);
      doc.counts.delete(linksFact.name);
    };
    rememberXmlPasswordBodySource = (roots, source) => {
      ConfigDocument.of(roots).#xmlPasswordBodySource = source;
    };
    xmlPasswordBodyRangesOf = (doc) => {
      const source = doc.#xmlPasswordBodySource;
      return source && source.text === doc.text && source.startLine === doc.startLine ? source.ranges : undefined;
    };
  }

  private constructor(readonly roots: ConfigNode[]) {}

  /** The document of a root array, made on its first request (see `documents` for the contract). */
  static of(roots: ConfigNode[]): ConfigDocument {
    let doc = documents.get(roots);
    if (!doc) documents.set(roots, (doc = new ConfigDocument(roots)));
    return doc;
  }

  /** The document of `init.roots`, with the other fields of `init` filled in where they are still unset. */
  static from(init: ConfigDocumentInit): ConfigDocument {
    const doc = ConfigDocument.of(init.roots);
    const info = doc.info;
    info.text ??= init.text;
    info.vendor ??= init.vendor;
    info.inputFormat ??= init.inputFormat;
    info.warnings ??= init.warnings && Object.freeze([...init.warnings]);
    info.startLine ??= init.startLine;
    info.inactive ??= init.inactive && Object.freeze([...init.inactive]);
    return doc;
  }

  get text(): string | undefined {
    return this.info.text;
  }
  get vendor(): VendorSchema | undefined {
    return this.info.vendor;
  }
  get inputFormat(): ParseInputFormat | undefined {
    return this.info.inputFormat;
  }
  get warnings(): readonly ParseWarning[] {
    return this.info.warnings ?? NO_WARNINGS;
  }
  /** The number of the text's first line (a snippet's line in the file it was cut from); 0 by default. */
  get startLine(): number {
    return this.info.startLine ?? 0;
  }

  /**
   * The statements the configuration marks deactivated (`ConfigDocumentInit.inactive`), in line order;
   * a frozen `[]` by default. They are not part of the tree: no fact of the document and no rule reads them, only
   * the secret index, which masks the secrets on their lines.
   */
  get inactive(): readonly ConfigNode[] {
    return this.info.inactive ?? NO_NODES;
  }

  /** The text split at line ends (`[]` without text). */
  lines(): readonly string[] {
    const text = this.info.text;
    return text === undefined ? [] : (this.lineCache ??= Object.freeze(text.split(/\r?\n/)));
  }

  /**
   * What each line of the text is (blank, comment, statement, free text or other), numbered from
   * {@link startLine} as `loc` numbers lines. Undefined without the text or the vendor: a document
   * built from nodes alone has no line table.
   */
  lineTable(): LineTable | undefined {
    return this.memo(lineTableFact);
  }

  /**
   * How the statements were placed in the tree: `explicit` for brace, `set`, XML and full-path
   * input. Otherwise (text read by indentation, or a document without its input format):
   * `indentation` when no statement has `placedBy` and none is {@link uncertainTopLevel}; `schema`
   * when some are and no statement is indented under the statement above it; `mixed` otherwise.
   */
  hierarchy(): Hierarchy {
    return this.memo(hierarchyFact);
  }

  /**
   * Whether the level of `node` is a guess, so that it may belong to a section before it or be top
   * level although a block holds it. At the top level: a statement after a section that may take the
   * statements after it (one whose body the parser placed by the vendor's blocks, or one without
   * children whose kind of block may have a body), up to the next top-level section, and any
   * top-level statement with `placedBy`. Below a top-level block: a statement with `placedBy`
   * indented no deeper than the block's header. False for any other node, for a node not in the
   * tree, and for brace, `set`, XML and full-path input.
   */
  uncertainTopLevel(node: ConfigNode): boolean {
    if (this.memo(uncertainTopFact).has(node)) return true;
    // any other statement is uncertain only inside a block, with `placedBy`
    if (node.placedBy === undefined) return false;
    const ancestors = this.ancestors(node)?.filter((parent) => parent.type !== 'virtual_root');
    if (ancestors === undefined) return false;
    const top = ancestors[0];
    if (top) return node.placedBy !== undefined && node.indent <= top.indent;
    return this.memo(uncertainTopFact).has(node);
  }

  /** The top-level statements: the roots, each virtual root replaced by its children, comment nodes left out. */
  topLevel(): readonly ConfigNode[] {
    return this.memo(topLevelFact);
  }

  firstStatement(): ConfigNode | undefined {
    return this.topLevel()[0];
  }

  /** Every node, depth first in document order, without virtual roots and comment nodes. */
  statements(): readonly ConfigNode[] {
    return this.memo(statementsFact);
  }

  /**
   * The parent of `node`: null for a root, the virtual root for a statement
   * inside one, undefined for a node that is not in the tree (or no longer
   * where the tree was read).
   */
  parentOf(node: ConfigNode): ConfigNode | null | undefined {
    const link = this.memo(linksFact).get(node);
    if (!link) return undefined;
    const { parent, index } = link;
    return (parent ? parent.children : this.roots)[index] === node ? parent : undefined;
  }

  /** The nearest parent that is not a virtual root. */
  enclosing(node: ConfigNode): ConfigNode | undefined {
    let parent = this.parentOf(node);
    while (parent?.type === 'virtual_root') parent = this.parentOf(parent);
    return parent ?? undefined;
  }

  /**
   * The blocks enclosing `node`, outermost first: `[]` for a root, undefined
   * when the node is not in the tree. Each step checks one slot, so a lookup
   * costs the depth of the node.
   */
  ancestors(node: ConfigNode): readonly ConfigNode[] | undefined {
    const path: ConfigNode[] = [];
    for (let current = node; ; ) {
      const parent = this.parentOf(current);
      if (parent === undefined) return undefined;
      if (parent === null) return path.reverse();
      path.push(parent);
      current = parent;
    }
  }

  /** Whether `node` is one of {@link topLevel}. */
  isTopLevel(node: ConfigNode): boolean {
    const parent = this.parentOf(node);
    if (node.type === 'comment' || parent === undefined) return false;
    return parent === null ? node.type !== 'virtual_root' : parent.type === 'virtual_root' && this.parentOf(parent) === null;
  }

  /** Whether a verified header or matching outer terminator establishes global scope. */
  hasGlobalBoundary(node: ConfigNode): boolean {
    if (!confirmedGlobals) return false;
    return this.text !== undefined && this.vendor !== undefined && this.memo(confirmedGlobals).has(node);
  }

  /** The {@link statements} whose first word is `word`, compared in lower case. */
  byFirstWord(word: string): readonly ConfigNode[] {
    return this.memo(firstWordsFact).get(word.toLowerCase()) ?? [];
  }

  /**
   * The value of `fact` for this document, computed on the first request.
   * A compute that throws is not run again: later requests throw the same
   * error. A fact that asks for itself while it is computed fails.
   */
  memo<T>(fact: Fact<T>): T {
    let outcome = this.values.get(fact);
    if (!outcome) {
      if (this.pending.has(fact)) throw new SentriflowError('FACT_CYCLE', `Fact ${fact.name} asks for itself`);
      this.pending.add(fact);
      try {
        outcome = { value: fact.compute(this) };
      } catch (error) {
        outcome = { error };
      } finally {
        this.pending.delete(fact);
      }
      this.values.set(fact, outcome);
      this.counts.set(fact.name, (this.counts.get(fact.name) ?? 0) + 1);
    }
    if ('error' in outcome) throw outcome.error;
    return outcome.value as T;
  }

  /** How often each fact was computed, by name (1 once computed), as a copy. A test seam. */
  computedFacts(): ReadonlyMap<string, number> {
    return new Map(this.counts);
  }
}

/**
 * Reads the parents of a document's tree again, keeping the document and its
 * other facts (ancestorsOf, on a miss).
 */
export function rereadParents(doc: ConfigDocument): void {
  dropParents(doc);
}

/** The document of a rule's context: `context.doc`, else the document of `getAst()`, else undefined. */
export function documentOf(context: Context | undefined): ConfigDocument | undefined {
  if (context?.doc) return context.doc;
  const roots = context?.getAst?.();
  return roots ? ConfigDocument.of(roots) : undefined;
}
