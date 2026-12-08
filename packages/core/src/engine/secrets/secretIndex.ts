// packages/core/src/engine/secrets/secretIndex.ts
//
// The secret index of a document: the secret context of each statement and of each line, and the
// secrets of each line and statement, read from one walk of the tree. The walk runs once per document
// (`SecretLines`, which the config sanitiser reads); a line's or a statement's secrets are read on first
// request. The engine masks every result through the index (`SecretIndex`, its masking in
// `secretMasks.ts`), and a rule reads it with `secretsOf(context)`.

import type { ConfigNode } from '../../types/ConfigNode';
import type { Context, RuleResult } from '../../types/IRule';
import { type ConfigDocument, type Fact, defineFact, documentOf } from '../document';
import { type SecretLineContext, type SecretSpan, lineSecrets } from './spans';
import { type IndexScope, idContextOf, isWholeLine, walkSecretScopes } from './contexts';
import { SecretMasks } from './secretMasks';

const NO_SPANS: readonly SecretSpan[] = Object.freeze([]);
const NO_NODES: readonly ConfigNode[] = Object.freeze([]);

/**
 * The walk of one configuration's secret index: each statement's context (SNMP section, nested, all part
 * of another secret's value) and each line's, from one walk of the tree, and the spans of each source
 * line, read when first asked for and kept. `SecretLines.of(doc)` gives the walk of a document, made on
 * its first request (the fact `core/secrets`); `SecretIndex.of(doc)` masks over the same walk.
 *
 * A top-level statement whose level is a guess (`ConfigDocument.uncertainTopLevel`) is read as nested,
 * and so is every top-level statement after a `line` section: a password word that has no value at the
 * top level (`password complexity`) is a password there.
 */
export class SecretLines {
  static readonly #fact = defineFact('core/secrets', (doc) => new SecretLines(doc));

  /** The document the walk reads. @internal */
  readonly doc: ConfigDocument;
  /** Where each node stands in the walk (document order, a node before the nodes below it). */
  #at: Map<ConfigNode, number> | undefined;
  /** By place in the walk: the node and its scope. */
  readonly #nodes: ConfigNode[] = [];
  readonly #scopes: IndexScope[] = [];
  /** The nodes that start on each line, by `loc` number. */
  #byLine: ConfigNode[][] | undefined;
  /** Where each line of the text starts (`source`). */
  #starts: number[] | undefined;
  readonly #lineContexts = new Map<number, SecretLineContext>();
  readonly #spanCache = new Map<number, readonly SecretSpan[]>();

  private constructor(doc: ConfigDocument) {
    this.doc = doc;
  }

  /** The walk of `doc`, made on its first request and kept with the document (fact `core/secrets`). */
  static of(doc: ConfigDocument): SecretLines {
    return doc.memo(SecretLines.#fact);
  }

  /** The one walk: every node's scope, and the nodes that start on each line. */
  #walk(): void {
    const places = new Map<ConfigNode, number>();
    const nodes = this.#nodes;
    const scopes = this.#scopes;
    const byLine: ConfigNode[][] = [];
    const doc = this.doc;
    /**
     * The statement the guess below has just read as nested. The walk visits a statement right after asking
     * about it, and each visit takes the flag and clears it: a guess holds for that visit only, so a node
     * that also sits inside a section is nested there for certain, and a visit the guess was not made for
     * is never read as a guess (fail closed).
     */
    let guessed: ConfigNode | undefined;
    walkSecretScopes(
      doc.roots,
      (node, scope) => {
        const guess = node === guessed;
        guessed = undefined;
        places.set(node, nodes.length);
        nodes.push(node);
        scopes.push(guess ? { ...scope, guessed: true } : scope);
        if (node.type === 'virtual_root' || !node.loc) return;
        const on = byLine[node.loc.startLine];
        if (on) on.push(node);
        else byLine[node.loc.startLine] = [node];
      },
      // only a command is ever placed by a guess (`uncertainTopLevel`)
      (node) => {
        guessed = node.type === 'command' && doc.uncertainTopLevel(node) ? node : undefined;
        return guessed !== undefined;
      }
    );
    this.#at = places;
    this.#byLine = byLine;
  }

  /** Where `node` stands in the walk; undefined for a node that is not in the tree. @internal */
  placeOf(node: ConfigNode): number | undefined {
    if (!this.#at) this.#walk();
    return this.#at?.get(node);
  }

  /** The scope of `node` in the walk; undefined for a node that is not in the tree. @internal */
  scopeOf(node: ConfigNode): IndexScope | undefined {
    const at = this.placeOf(node);
    return at === undefined ? undefined : this.#scopes[at];
  }

  /** Every node of the tree, in the walk's order (document order, a node before the nodes below it). @internal */
  get nodes(): readonly ConfigNode[] {
    if (!this.#at) this.#walk();
    return this.#nodes;
  }

  /** The nodes that start on the line with the `loc` number `line`. @internal */
  nodesOn(line: number): readonly ConfigNode[] {
    if (!this.#byLine) this.#walk();
    return this.#byLine?.[line] ?? NO_NODES;
  }

  /**
   * The context of a line, by its `loc` number: in an SNMP section when any node that starts on it is,
   * nested when any is, all part of another secret's value as `isWholeLine` reads it (so it masks what
   * each of them masks). `{}` for a line no node starts on.
   */
  lineContext(line: number): SecretLineContext {
    let context = this.#lineContexts.get(line);
    if (context) return context;
    const nodes = this.nodesOn(line);
    if (nodes.length === 0) {
      context = {};
    } else {
      const scopes = nodes.map((node) => this.scopeOf(node));
      const snmp = scopes.some((scope) => scope?.snmp === true);
      context = { ...(snmp ? { snmp: true } : {}), nested: scopes.some((scope) => scope?.nested === true), ...(isWholeLine(scopes) ? { whole: true } : {}) };
    }
    Object.freeze(context);
    this.#lineContexts.set(line, context);
    return context;
  }

  /**
   * The source line with the `loc` number `line`, as `ConfigDocument.lines()` splits the text (at `\n`,
   * without a `\r` before it); undefined without the text or past its end. Only where lines start is kept.
   * @internal
   */
  source(line: number): string | undefined {
    const text = this.doc.text;
    if (text === undefined) return undefined;
    if (!this.#starts) {
      const starts = [0];
      for (let at = text.indexOf('\n'); at >= 0; at = text.indexOf('\n', at + 1)) starts.push(at + 1);
      this.#starts = starts;
    }
    const at = line - this.doc.startLine;
    const start = this.#starts[at];
    if (start === undefined) return undefined;
    const next = this.#starts[at + 1];
    const end = next === undefined ? text.length : text.charCodeAt(next - 2) === 13 && next - 2 >= start ? next - 2 : next - 1;
    return text.slice(start, end);
  }

  /** The secret spans of the source line `line` (a `loc` number), in its context; `[]` without the text. Frozen, with each span. */
  lineSpans(line: number): readonly SecretSpan[] {
    let spans = this.#spanCache.get(line);
    if (spans) return spans;
    const text = this.source(line);
    if (text === undefined) spans = NO_SPANS;
    else {
      // shared by every reader of the line: no reader may change them
      const read = lineSecrets(text, this.lineContext(line)).spans;
      for (const span of read) Object.freeze(span);
      spans = Object.freeze(read);
    }
    this.#spanCache.set(line, spans);
    return spans;
  }

}

/**
 * The secrets of one configuration, by statement and by line: the contexts and spans of its walk
 * (`SecretLines`), and what the engine masks by them. `SecretIndex.of(doc)` gives the index of a document,
 * made on its first request and kept with it; it reads the document's one walk.
 */
export class SecretIndex {
  /** Made on the first request, so that a module that only reads the walk does not hold the masking. */
  static #fact: Fact<SecretIndex> | undefined;

  readonly #lines: SecretLines;
  readonly #masks: SecretMasks;

  private constructor(lines: SecretLines) {
    this.#lines = lines;
    this.#masks = new SecretMasks(lines);
  }

  /** The index of `doc`, made on its first request and kept with the document, over its walk (`SecretLines.of`). */
  static of(doc: ConfigDocument): SecretIndex {
    SecretIndex.#fact ??= defineFact('core/secret-masks', (d) => new SecretIndex(SecretLines.of(d)));
    return doc.memo(SecretIndex.#fact);
  }

  /**
   * The context of a node: whether it sits in an SNMP section, whether it sits inside a section (also a
   * top-level statement that may belong to the section before it), and whether all of it is part of
   * another secret's value. `{}` for a node that is not in the tree.
   */
  contextOf(node: ConfigNode): SecretLineContext {
    return idContextOf(this.#lines.scopeOf(node));
  }

  /** `SecretLines.lineContext`. */
  lineContext(line: number): SecretLineContext {
    return this.#lines.lineContext(line);
  }

  /** `SecretLines.lineSpans`: frozen, with each span, as every reader of the line shares them. */
  lineSpans(line: number): readonly SecretSpan[] {
    return this.#lines.lineSpans(line);
  }

  /**
   * The source line `line` with its secret words masked (`maskSecretWords` in its context and as the line
   * reads alone), and with those each statement that starts on it hides in its masked id; `''` without the text.
   */
  maskedLine(line: number): string {
    return this.#masks.maskedLine(line);
  }

  /**
   * The secret words of a statement, lower case, for masking a message by them: the span texts of its id,
   * of every line of its raw text, and of the source line it starts on, each in its context.
   */
  pieces(node: ConfigNode): ReadonlySet<string> {
    return this.#masks.pieces(node);
  }

  /** A node's id as the engine masks a result's `nodeId`: as a configuration line, then by the node's pieces. */
  maskedId(node: ConfigNode): string {
    return this.#masks.maskedId(node);
  }

  /** The indexes of `node.words` that hold any secret span. */
  secretWords(node: ConfigNode): readonly number[] {
    return this.#masks.secretWords(node);
  }

  /** Masks text of the engine's logs about `node`: its id as `maskedId`, other text as its lines and by its pieces. */
  maskForNode(node: ConfigNode, text: string): string {
    return this.#masks.maskForNode(node, text);
  }

  /** `result` (produced by checking `node`) with its message, `nodeId` and remediation masked; a new object when anything changed. */
  maskResult(result: RuleResult, node: ConfigNode): RuleResult {
    return this.#masks.maskResult(result, node);
  }
}

/** The secret index of a rule's document (`documentOf(context)`, then `SecretIndex.of`); undefined without one. */
export function secretsOf(context: Context | undefined): SecretIndex | undefined {
  const doc = documentOf(context);
  return doc ? SecretIndex.of(doc) : undefined;
}
