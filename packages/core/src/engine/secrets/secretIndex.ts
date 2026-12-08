// packages/core/src/engine/secrets/secretIndex.ts
//
// The secret index of a document: the secret context of each statement and of each line, and the
// secrets of each line and statement, read from one walk of the tree. The walk runs once per document;
// a line's or a statement's secrets are read on first request. The engine masks every result through
// it, and a rule reads it with `secretsOf(context)`.

import type { ConfigNode } from '../../types/ConfigNode';
import { MAX_LINE_LENGTH } from '../../constants';
import type { Context, RuleResult } from '../../types/IRule';
import { type ConfigDocument, defineFact, documentOf } from '../document';
import { AUTH_ALGORITHMS, MIN_PIECE, PRIV_ALGORITHMS, STORAGE_WORDS, isNumber } from './keywords';
import { asciiLower } from './tokens';
import { type SecretLineContext, type SecretSpan, addPieces, lineSecrets } from './spans';
import { type NodeScope, contextOf as scopeContext, idContextOf, isXmlText, walkSecretScopes } from './contexts';
import { maskAnywhere, maskMessage, maskPieces, maskSecretText, maskSecretWords, maskTextOf, spanPieces } from './project';
import { rememberUnmasked } from './results';

const NO_PIECES: ReadonlySet<string> = new Set();
const NO_SPANS: readonly SecretSpan[] = Object.freeze([]);
const NO_NODES: readonly ConfigNode[] = Object.freeze([]);
const NO_WORDS: readonly string[] = Object.freeze([]);

const isBlankCode = (c: number): boolean => c === 32 || (c >= 9 && c <= 13);
const isQuoteCode = (c: number): boolean => c === 34 || c === 39;

/**
 * Whether a span of `line` is its last word, with or without quotes and a closing `;`, right after a
 * storage word that is not an algorithm (`key-string 7 <v>`, `set password ENC <v>`): a lone value,
 * which a rule may echo as it stands.
 */
const isLoneValue = (line: string, start: number, end: number): boolean => {
  let from = start;
  if (from > 0 && isQuoteCode(line.charCodeAt(from - 1))) from--;
  if (from === 0 || !isBlankCode(line.charCodeAt(from - 1))) return false;
  let to = end;
  if (to < line.length && isQuoteCode(line.charCodeAt(to))) to++;
  while (to < line.length && line.charCodeAt(to) === 59) to++;
  while (to < line.length && isBlankCode(line.charCodeAt(to))) to++;
  if (to < line.length) return false;
  let wordEnd = from;
  while (wordEnd > 0 && isBlankCode(line.charCodeAt(wordEnd - 1))) wordEnd--;
  let wordStart = wordEnd;
  while (wordStart > 0 && !isBlankCode(line.charCodeAt(wordStart - 1))) wordStart--;
  const word = asciiLower(line.slice(wordStart, wordEnd));
  // an algorithm (`md5 1`) may be followed by a key number, not a value
  return wordEnd > wordStart && STORAGE_WORDS.has(word) && !AUTH_ALGORITHMS.has(word) && !PRIV_ALGORITHMS.has(word);
};

/**
 * The secret words of a line's spans, for masking a message by them (`spanPieces`), and the pieces of
 * a lone value after a storage word (`isLoneValue`) however short they are, a number however few digits
 * it has: a rule that echoes that value alone (`7 Zq`, `7 123`) prints a secret.
 */
const piecesOfSpans = (line: string, spans: readonly SecretSpan[], whole: boolean | undefined): readonly string[] => {
  if (spans.length === 0 && whole !== true) return NO_WORDS;
  const pieces = spanPieces(line, spans, whole === true);
  let lone: Set<string> | undefined;
  for (const span of spans) {
    if (span.kind === 'url-password' || span.kind === 'xml' || !isLoneValue(line, span.start, span.end)) continue;
    const value = new Set<string>();
    addPieces(line.slice(span.start, span.end), value, true, true);
    for (const piece of value) if (piece.length < MIN_PIECE || isNumber(piece)) (lone ??= new Set(pieces)).add(piece);
  }
  return lone ? [...lone] : pieces;
};

/**
 * The secrets of one configuration, by statement and by line. `SecretIndex.of(doc)` gives the index of a
 * document, made on its first request (a fact of the document): one walk of the tree gives each
 * statement's context (SNMP section, nested, all part of another secret's value) and each line's; the
 * spans of a line and the pieces of a statement are read when first asked for and kept.
 *
 * A top-level statement whose level is a guess (`ConfigDocument.uncertainTopLevel`) is read as nested,
 * and so is every top-level statement after a `line` section: a password word that has no value at the
 * top level (`password complexity`) is a password there.
 */
export class SecretIndex {
  static readonly #fact = defineFact('core/secrets', (doc) => new SecretIndex(doc));

  readonly #doc: ConfigDocument;
  #scopes: Map<ConfigNode, NodeScope> | undefined;
  #byLine: Map<number, ConfigNode[]> | undefined;
  readonly #lineContexts = new Map<number, SecretLineContext>();
  readonly #spanCache = new Map<number, readonly SecretSpan[]>();
  /** The pieces of a source line in its context (`lineContext`), by `loc` number. */
  readonly #linePieces = new Map<number, ReadonlySet<string>>();
  /** The pieces of a line in a context, by the context and the text: the nodes cut from one line share them. */
  readonly #textPieces = new Map<string, readonly string[]>();
  readonly #pieceCache = new Map<ConfigNode, ReadonlySet<string>>();
  /** A node's id masked as `maskSecretText` masks it, worked out with its pieces. */
  readonly #maskedIds = new Map<ConfigNode, string>();
  /** The lines below a node (`linesBelow`). */
  readonly #lineCache = new Map<ConfigNode, readonly ConfigNode[]>();
  /** `maskedId` of a node. */
  readonly #maskedFull = new Map<ConfigNode, string>();
  /** The pieces of every line below a node. */
  readonly #below = new Map<ConfigNode, ReadonlySet<string>>();

  private constructor(doc: ConfigDocument) {
    this.#doc = doc;
  }

  /** The index of `doc`, made on its first request and kept with the document (fact `core/secrets`). */
  static of(doc: ConfigDocument): SecretIndex {
    return doc.memo(SecretIndex.#fact);
  }

  /** The one walk: every node's scope, and the nodes that start on each line. */
  #walk(): void {
    const scopes = new Map<ConfigNode, NodeScope>();
    const byLine = new Map<number, ConfigNode[]>();
    const doc = this.#doc;
    walkSecretScopes(
      doc.roots,
      (node, scope) => {
        scopes.set(node, scope);
        if (node.type === 'virtual_root' || !node.loc) return;
        const at = byLine.get(node.loc.startLine);
        if (at) at.push(node);
        else byLine.set(node.loc.startLine, [node]);
      },
      // only a command is ever placed by a guess (`uncertainTopLevel`)
      (node) => node.type === 'command' && doc.uncertainTopLevel(node)
    );
    this.#scopes = scopes;
    this.#byLine = byLine;
  }

  #scopeOf(node: ConfigNode): NodeScope | undefined {
    if (!this.#scopes) this.#walk();
    return this.#scopes?.get(node);
  }

  #nodesOn(line: number): readonly ConfigNode[] {
    if (!this.#byLine) this.#walk();
    return this.#byLine?.get(line) ?? NO_NODES;
  }

  /**
   * The context of a node: whether it sits in an SNMP section, whether it sits inside a section (also a
   * top-level statement that may belong to the section before it), and whether all of it is part of
   * another secret's value. `{}` for a node that is not in the tree.
   */
  contextOf(node: ConfigNode): SecretLineContext {
    return idContextOf(this.#scopeOf(node));
  }

  /**
   * The context of a line, by its `loc` number: in an SNMP section when any node that starts on it is,
   * nested when any is, all part of another secret's value only when all are. `{}` for a line no node
   * starts on.
   */
  lineContext(line: number): SecretLineContext {
    let context = this.#lineContexts.get(line);
    if (context) return context;
    const nodes = this.#nodesOn(line);
    if (nodes.length === 0) {
      context = {};
    } else {
      let snmp = false;
      let nested = false;
      let whole = true;
      for (const node of nodes) {
        const scope = this.#scopeOf(node);
        snmp ||= scope?.snmp === true;
        nested ||= scope?.nested === true;
        whole &&= scope?.whole === true;
      }
      context = { ...(snmp ? { snmp: true } : {}), nested, ...(whole ? { whole: true } : {}) };
    }
    Object.freeze(context);
    this.#lineContexts.set(line, context);
    return context;
  }

  /** The source line with the `loc` number `line` (`ConfigDocument.lines()`); undefined without the text or past its end. */
  #source(line: number): string | undefined {
    return this.#doc.lines()[line - this.#doc.startLine];
  }

  /** The secret spans of the source line `line` (a `loc` number), in its context; `[]` without the text. */
  lineSpans(line: number): readonly SecretSpan[] {
    let spans = this.#spanCache.get(line);
    if (spans) return spans;
    const text = this.#source(line);
    spans = text === undefined ? NO_SPANS : Object.freeze(lineSecrets(text, this.lineContext(line)).spans);
    this.#spanCache.set(line, spans);
    return spans;
  }

  /** The source line `line` with its secret words masked (`maskSecretWords` in its context); `''` without the text. */
  maskedLine(line: number): string {
    const text = this.#source(line);
    return text === undefined ? '' : maskSecretWords(text, this.lineContext(line));
  }

  /** The pieces of a source line in its context. */
  #piecesAt(line: number): ReadonlySet<string> {
    let pieces = this.#linePieces.get(line);
    if (pieces) return pieces;
    const text = this.#source(line);
    const context = this.lineContext(line);
    pieces = text === undefined ? NO_PIECES : new Set(piecesOfSpans(text, this.lineSpans(line), context.whole));
    this.#linePieces.set(line, pieces);
    return pieces;
  }

  /** The pieces of a node's raw text line in the node's own context. */
  #rawPieces(line: string, context: SecretLineContext, whole: boolean): readonly string[] {
    const key = `${context.snmp === true ? 1 : 0}${context.nested === true ? 1 : 0}${whole ? 1 : 0}${line}`;
    let pieces = this.#textPieces.get(key);
    if (!pieces) {
      const secrets = lineSecrets(line, context, false, whole);
      pieces = piecesOfSpans(line, secrets.spans, secrets.whole);
      this.#textPieces.set(key, pieces);
    }
    return pieces;
  }

  /**
   * The secret words of a statement, lower case, for masking a message by them: the span texts of its id,
   * of every line of its raw text, and of the source line it starts on, each in its context (a line the
   * id was rebuilt from, shortened or cut from).
   */
  pieces(node: ConfigNode): ReadonlySet<string> {
    const cached = this.#pieceCache.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    if (node.type !== 'virtual_root') {
      const scope = this.#scopeOf(node);
      const id = lineSecrets(node.id, idContextOf(scope));
      for (const p of piecesOfSpans(node.id, id.spans, id.whole)) pieces.add(p);
      this.#maskedIds.set(node, maskTextOf(node.id, id));
      const raw = node.rawText;
      const trimmed = raw.trim();
      // XML (PAN-OS): the raw text may be a whole one-line document
      const xml = isXmlText(trimmed);
      const lines = trimmed !== node.id && !xml ? raw.split('\n') : undefined;
      if (lines) {
        // the node's raw lines in its own context: a default community name on them stays shown
        const context = scopeContext(scope);
        const whole = scope?.whole === true;
        for (const line of lines) for (const p of this.#rawPieces(line, context, whole)) pieces.add(p);
      }
      // the source line it starts on, where the id and the raw text may not be that line: a line cut into
      // several nodes or holding a one-line document, an XML statement, a line the parser shortened
      const at = node.loc?.startLine;
      if (at !== undefined && ((lines?.[0] ?? raw).length >= MAX_LINE_LENGTH || xml || this.#nodesOn(at).length > 1)) {
        const source = this.#source(at)?.trim();
        if (source !== undefined && source.replace(/[ \t]+/g, ' ') !== node.id && !lines?.some((line) => line.trim() === source)) {
          for (const p of this.#piecesAt(at)) pieces.add(p);
        }
      }
    }
    this.#pieceCache.set(node, pieces);
    return pieces;
  }

  /** The pieces of every line below a node. */
  #piecesBelow(node: ConfigNode): ReadonlySet<string> {
    const cached = this.#below.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    for (const child of node.children) {
      for (const p of this.pieces(child)) pieces.add(p);
      if (child.children.length > 0) for (const p of this.#piecesBelow(child)) pieces.add(p);
    }
    this.#below.set(node, pieces);
    return pieces;
  }

  /** The lines below `node`, in document order, but virtual roots and lines without an id. */
  #linesBelow(node: ConfigNode): readonly ConfigNode[] {
    let below = this.#lineCache.get(node);
    if (below) return below;
    const out: ConfigNode[] = [];
    const visit = (list: readonly ConfigNode[]): void => {
      for (const child of list) {
        if (child.type !== 'virtual_root' && child.id !== '') out.push(child);
        if (child.children.length > 0) visit(child.children);
      }
    };
    visit(node.children);
    below = out;
    this.#lineCache.set(node, below);
    return below;
  }

  /**
   * `value` with the id of each line below `node` that it holds replaced by that line's masked node id
   * (`maskedId`): a message that lists the ids of a section's lines. Only the lines whose id it holds are
   * read.
   */
  #maskListed(node: ConfigNode, value: string): string {
    let out = value;
    for (const line of this.#linesBelow(node)) {
      const id = line.id;
      if (id.length > out.length || !out.includes(id)) continue;
      const masked = this.maskedId(line);
      if (masked !== id) out = out.replaceAll(id, masked);
    }
    return out;
  }

  /** `node.id` as `maskSecretText` masks it in the node's context. */
  #maskedIdText(node: ConfigNode): string {
    this.pieces(node);
    return this.#maskedIds.get(node) ?? maskSecretText(node.id, scopeContext(this.#scopeOf(node)));
  }

  /** A node's id as the engine masks a result's `nodeId`: as a configuration line, then by the node's pieces. */
  maskedId(node: ConfigNode): string {
    let masked = this.#maskedFull.get(node);
    if (masked === undefined) {
      masked = maskPieces(this.#maskedIdText(node), this.pieces(node));
      this.#maskedFull.set(node, masked);
    }
    return masked;
  }

  /**
   * The indexes of `node.words` that hold any secret span: of its source line when the words were read
   * from it, else of its id (a statement rebuilt from `set` or XML input), else of both.
   */
  secretWords(node: ConfigNode): readonly number[] {
    const words = node.words;
    if (words.length === 0 || node.type === 'virtual_root') return [];
    const scope = this.#scopeOf(node);
    const raw = node.rawText.split('\n')[0] ?? '';
    const fits = (text: string): boolean =>
      words.every((w) => {
        if (w.end > text.length) return false;
        const at = text.slice(w.start, w.end);
        return w.quoted ? at.includes(w.text) : at === w.text;
      });
    const spans: SecretSpan[] = [];
    const rawFits = fits(raw);
    const idFits = fits(node.id);
    // the text the offsets index; when that is unclear, both (fail closed)
    if (rawFits || !idFits) spans.push(...lineSecrets(raw, scopeContext(scope), false, scope?.whole === true).spans);
    if (idFits || !rawFits) spans.push(...lineSecrets(node.id, idContextOf(scope)).spans);
    const out: number[] = [];
    words.forEach((w, i) => {
      if (spans.some((s) => s.start < w.end && w.start < s.end)) out.push(i);
    });
    return out;
  }

  /** Masks text of the engine's logs about `node`: its id as `maskedId`, other text as its lines and by its pieces. */
  maskForNode(node: ConfigNode, text: string): string {
    if (text === node.id) return this.maskedId(node);
    const context = scopeContext(this.#scopeOf(node));
    return maskAnywhere(maskMessage(maskSecretText(text, context), this.pieces(node)));
  }

  /**
   * `result` (produced by checking `node`) with its message, `nodeId` and remediation masked; a new object
   * when anything changed. The message and remediation are masked by the pieces of the lines the result
   * reports on (the checked node, the nodes that start on the result's line or that line itself, its
   * `nodeId`); for a node with children, also where they quote a line below it: its id, masked as that
   * line's node id is (a message that lists the children's ids), and a quoted string made of its pieces.
   * The `nodeId` is masked as a configuration line, then by the same pieces.
   */
  maskResult(result: RuleResult, node: ConfigNode): RuleResult {
    const own = this.pieces(node);
    /** The pieces of the other lines the result reports on, when there are any. */
    let more: Set<string> | undefined;
    const add = (found: Iterable<string>): void => {
      for (const p of found) if (!own.has(p)) (more ??= new Set()).add(p);
    };
    /** The node whose id is the result's nodeId. */
    let idNode: ConfigNode | undefined = result.nodeId === node.id ? node : undefined;
    const line = result.loc?.startLine;
    if (line !== undefined && line !== node.loc?.startLine) {
      const others = this.#nodesOn(line);
      for (const other of others) {
        add(this.pieces(other));
        if (!idNode && other.id === result.nodeId) idNode = other;
      }
      if (others.length === 0) add(this.#piecesAt(line));
    }
    let ownId: string | undefined;
    if (!idNode && typeof result.nodeId === 'string') {
      const read = lineSecrets(result.nodeId, scopeContext(this.#scopeOf(node)));
      ownId = maskTextOf(result.nodeId, read);
      add(piecesOfSpans(result.nodeId, read.spans, read.whole));
    }
    const all: ReadonlySet<string> = more ? new Set([...own, ...more]) : own;
    // a rule that judges a section may list the lines below it or quote a value of one ("community "public" is a default")
    const section = node.children.length > 0;
    const quotes = section && node.type !== 'virtual_root';
    const text = (value: string): string => {
      const listed = section ? this.#maskListed(node, value) : value;
      return maskAnywhere(maskMessage(listed, all, quotes && /["']/.test(listed) ? this.#piecesBelow(node) : undefined));
    };
    const message = typeof result.message === 'string' ? text(result.message) : result.message;
    let nodeId = result.nodeId;
    if (typeof nodeId === 'string') {
      // the node's own id with its own pieces is its masked id
      nodeId = idNode === node && !more ? this.maskedId(node) : maskPieces(idNode ? this.#maskedIdText(idNode) : (ownId ?? ''), all);
    }
    const remediation =
      typeof result.remediation !== 'string' ? result.remediation : result.remediation === result.message ? message : text(result.remediation);
    if (message === result.message && nodeId === result.nodeId && remediation === result.remediation) return result;
    const masked: RuleResult = { ...result, message, nodeId };
    if (remediation !== undefined) masked.remediation = remediation;
    if (message !== result.message) rememberUnmasked(masked, result);
    return masked;
  }
}

/** The secret index of a rule's document (`documentOf(context)`, then `SecretIndex.of`); undefined without one. */
export function secretsOf(context: Context | undefined): SecretIndex | undefined {
  const doc = documentOf(context);
  return doc ? SecretIndex.of(doc) : undefined;
}
