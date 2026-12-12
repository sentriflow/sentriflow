// packages/core/src/engine/secrets/secretIndex.ts
//
// The secret index of a document: the secret context of each statement and of each line, and the
// secrets of each line and statement, read from one walk of the tree. The walk runs once per document
// (`SecretLines`, which the config sanitiser reads); a line's or a statement's secrets are read on first
// request. The engine masks every result through the index (`SecretIndex`, its masking in
// `secretMasks.ts`), and a rule reads it with `secretsOf(context)`.

import type { ConfigNode } from '../../types/ConfigNode';
import { configText } from '../../parser/lineClass';
import { isControlChar } from '../../parser/controlChars';
import { inactiveSectionOf } from '../../parser/SchemaAwareParser';
import type { Context, RuleResult } from '../../types/IRule';
import { type ConfigDocument, type Fact, defineFact, documentOf, xmlPasswordBodyRangesOf } from '../document';
import { type ClassicSrosAuthSlot, type DeactivationMarker, type SecretLineContext, type SecretSpan, type XmlPasswordOpener, classicSrosAuthSlot, keepClassicSrosAuth, keepDeactivationMarker, keepXmlPasswordOpener, lineSecrets, xmlPasswordOpener } from './spans';
import { type ChildScope, type IndexScope, ONE_LINE_QUOTES, contextOf, idContextOf, marksDetachedSnmp, isWholeLine, lexicalParentLineOf, walkSecretScopes } from './contexts';
import { SecretMasks } from './secretMasks';

const NO_SPANS: readonly SecretSpan[] = Object.freeze([]);
const NO_NODES: readonly ConfigNode[] = Object.freeze([]);

/**
 * The walk of one configuration's secret index: each statement's context (SNMP section, nested, all part
 * of another secret's value) and each line's, from one walk of the tree, and the spans of each source
 * line, read when first asked for and kept. `SecretLines.of(doc)` gives the walk of a document, made on
 * its first request (the fact `core/secrets`); `SecretIndex.of(doc)` masks over the same walk.
 *
 * The statements the configuration marks deactivated (`ConfigDocument.inactive`) are walked after the tree,
 * by the same rules, each inside the section it was written in (in an SNMP section, or all part of a secret
 * value, when that section is; from the top level when it stands there): their lines get contexts and
 * spans as any other line, and no rule sees them.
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
  readonly #byLine: ConfigNode[][] = [];
  /** Where each line of the text starts (`source`). */
  #starts: number[] | undefined;
  #xmlOpeners: Map<number, XmlPasswordOpener> | false | undefined;
  #xmlInheritedSpans?: Map<number, readonly SecretSpan[]>;
  #deactivations?: Map<number, { marker: DeactivationMarker; prefixEnd: number }>;
  /**
   * By `loc` number, each line inside a secret value that a statement on a line above opened (`#runs`):
   * that statement's scope, `whole` and `continued`.
   */
  readonly #running: IndexScope[] = [];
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
    const byLine = this.#byLine;
    /** The places of the statements a secret value may run on from: over several lines, or with a `"` or a last `\`. */
    const open: number[] = [];
    const doc = this.doc;
    /**
     * The statement the guess below has just read as nested. The walk visits a statement right after asking
     * about it, and each visit takes the flag and clears it: a guess holds for that visit only, so a node
     * that also sits inside a section is nested there for certain, and a visit the guess was not made for
     * is never read as a guess (fail closed).
     */
    let guessed: ConfigNode | undefined;
    let inInactive = false;
    // A filtered copy can lose the enclosing header or an intervening value
    // opener. The gap is 0 for neither, 1 for a possible missing statement,
    // and 2 for a possible missing value opener.
    let nextLine = doc.startLine;
    // A slice may start exactly at its first retained command. The omitted
    // prefix can still contain a section, even without a gap in the slice.
    let gap = doc.startLine > 0 ? 1 : 0;
    const junosBrace = doc.inputFormat === 'brace' && doc.vendor?.id === 'juniper-junos';
    const visit = (node: ConfigNode, scope: IndexScope, classicSnmpChild: boolean, header: number | undefined): void => {
      if (node.blockDepth === 0) gap = 0;
      else if (gap < 2 && node.loc && header !== undefined) {
        for (let i = header < doc.startLine ? header : nextLine; i < node.loc.startLine; i++) {
          const text = this.source(i)?.trim();
          if (text === '' || text?.startsWith('!')) continue;
          gap = (!text || text.endsWith('\\') || (!doc.vendor && text.includes('"'))) ? 2 : 1;
          if (gap === 2) break;
        }
      }
      if (gap === 2) scope = { ...scope, whole: true, continued: true };
      const guess = node === guessed;
      guessed = undefined;
      const classicSrosAuth = classicSnmpChild && !guess && !scope.whole ? this.#classicSrosAuth(node) : undefined;
      places.set(node, nodes.length);
      nodes.push(node);
      scopes.push(classicSrosAuth ? { ...scope, classicSrosAuth } : guess ? { ...scope, guessed: true } : scope);
      if (node.type === 'virtual_root' || !node.loc) return;
      nextLine = node.loc.endLine + 1;
      if (inInactive && junosBrace) this.#rememberDeactivation(node);
      (byLine[node.loc.startLine] ??= []).push(node);
      // a free-text block (a banner) ends where the parser says
      if (node.type !== 'comment' && !node.block && (node.lastLine !== undefined || /"|\\$/.test(node.id))) open.push(nodes.length - 1);
    };
    let inactiveAccess: Set<ConfigNode> | undefined;
    const detached = doc.inactive.length > 0 ? { children: new Map<ConfigNode, ConfigNode[]>(), scopes: new Map<ConfigNode, ChildScope>() } : undefined;
    if (detached) {
      for (const node of doc.inactive) {
        const parent = inactiveSectionOf(node);
        if (!parent) continue;
        const children = detached.children.get(parent);
        if (children) children.push(node);
        else detached.children.set(parent, [node]);
        if (junosBrace && parent.type === 'section' && marksDetachedSnmp(node)) {
          // Only a standalone community qualifies. walkSecretScopes checks the
          // root's normalized name, so a policy community keeps its label.
          let root = parent;
          for (let owner = doc.enclosing(root); owner; owner = doc.enclosing(root)) root = owner;
          (inactiveAccess ??= new Set()).add(root);
        }
      }
    }
    // Only a command is ever placed by a guess (`uncertainTopLevel`).
    walkSecretScopes(doc.roots, visit, {
      inactiveAccess, detached,
      classicSros: doc.inputFormat === 'indent' && doc.vendor?.id === 'nokia-sros',
      mayBeNested: (node) => {
        // Check before deciding scope. A copied list of commands can lack
        // both the omitted header and its virtual root.
        if (!gap && node.type === 'command' && node.loc) {
          for (let i = nextLine; i < node.loc.startLine; i++) {
            const text = this.source(i)?.trim();
            if (text !== undefined && (doc.vendor ? configText(doc.vendor, text) === undefined : !text || text.startsWith('!'))) continue;
            gap = 1;
            break;
          }
        }
        guessed = node.type === 'command' && (gap || node.lexicalScope === 'possible' || doc.uncertainTopLevel(node)) ? node : undefined;
        return guessed !== undefined;
      },
    });
    // A detached node keeps its lexical child scope without entering the active tree or changing order.
    inInactive = true;
    for (const node of doc.inactive) walkSecretScopes([node], visit, { under: detached?.scopes.get(node) });
    this.#at = places;
    this.#runs(open, byLine);
  }

  /** Associate one complete physical statement and its unmodified ID with the parsed child. */
  #classicSrosAuth(node: ConfigNode): IndexScope['classicSrosAuth'] {
    if (node.type !== 'command' || !node.loc || node.loc.startLine !== node.loc.endLine || node.lastLine !== undefined ||
        node.placedBy !== undefined || node.words.length !== 7) return;
    const source = this.source(node.loc.startLine);
    if (source === undefined) return;
    if (source !== node.rawText) {
      // The indent parser keeps the CR that source() strips from a CRLF line ending.
      const next = this.#sourceStarts(this.doc.text ?? '')[node.loc.startLine - this.doc.startLine + 1];
      if (next === undefined || this.doc.text?.charCodeAt(next - 2) !== 13 || node.rawText !== source + '\r') return;
    }
    if (source.trim() !== node.id) return;
    const raw = classicSrosAuthSlot(source);
    const auth = node.words[3];
    if (!raw || !auth || auth.start !== raw.start || auth.end !== raw.end) return;
    const indent = source.length - source.trimStart().length;
    const id = { source: node.id, start: raw.start - indent, end: raw.end - indent };
    return {
      raw,
      id: Object.freeze(raw.algorithm
        ? { ...id, algorithm: Object.freeze([raw.algorithm[0] - indent, raw.algorithm[1] - indent] as const) }
        : id),
    };
  }

  /** The exact physical authentication operand of the proved classic child. @internal */
  classicSrosAuthAt(line: number): ClassicSrosAuthSlot | undefined {
    const nodes = this.nodesOn(line);
    const owner = nodes.length === 1 ? nodes[0] : undefined;
    return owner ? this.scopeOf(owner)?.classicSrosAuth?.raw : undefined;
  }

  /** A deactivation directive is the first raw word of a parsed inactive statement. */
  #rememberDeactivation(node: ConfigNode): void {
    const word = node.words[0];
    if (!word || word.quoted || word.start !== node.indent || word.text !== 'inactive:') return;
    const line = node.loc.startLine;
    const text = this.source(line);
    if (!text?.startsWith(word.text, word.start) || word.end - word.start !== word.text.length) return;
    // The brace parser removes these controls before recognising the directive.
    let separator = word.end;
    while (isControlChar(text.charCodeAt(separator))) separator++;
    if (!/\s/.test(text.charAt(separator))) return;
    (this.#deactivations ??= new Map()).set(line, {
      marker: Object.freeze([word.start, word.end] as const),
      prefixEnd: separator + 1,
    });
  }

  /** Raw offsets of a parsed Junos deactivation directive. @internal */
  deactivationMarker(line: number): DeactivationMarker | undefined {
    if (!this.#at) this.#walk();
    return this.#deactivations?.get(line)?.marker;
  }

  /** Exclusive end of the raw directive's first parser-visible separator. @internal */
  deactivationPrefixEnd(line: number): number | undefined {
    if (!this.#at) this.#walk();
    return this.#deactivations?.get(line)?.prefixEnd;
  }

  /**
   * The lines inside a secret value that an earlier line opened, each read as all part of that value
   * (fail closed: what else stands on the line is masked with it), from the statements `open` whose id
   * holds a secret:
   * - the lines after the first of a statement the parser joined from several lines, up to its last;
   * - after a statement whose last secret ends at a `\` that ends the line, the next line;
   * - after a statement whose last secret ends the line inside a `"` left open (`opens`), each line up to
   *   and including the one that closes it, at most to the last line of the enclosing section (for a
   *   top-level statement, of the statements below it). One line past that end is still read: a top-level
   *   line that closes the value, since the closing line of a value is not indented as the section's
   *   statements are and the parser may have taken it for a top-level statement. No such run starts on a
   *   platform whose quotes stay on one line (`ONE_LINE_QUOTES`), in `set` input (the parser joins a value
   *   quoted over lines there), or from a statement that is itself part of a value opened above it: the
   *   line that closes a value says whether another opens after it (an even number of `"`). A deactivated
   *   statement has no place in the tree: a line it starts on is read as inside the section.
   * Each such line takes the statement's scope, `whole` and `continued`; a node that starts on it keeps its
   * own scope, is in an SNMP section or nested when the statement is, and is `whole` and `continued`. The
   * quotes are counted, not read as the words of the line are: a `"` that is a character of a word
   * (`19"`) counts as one.
   */
  #runs(open: readonly number[], byLine: readonly ConfigNode[][]): void {
    const doc = this.doc;
    const scopes = this.#scopes;
    const runsOn = doc.inputFormat !== 'set' && !ONE_LINE_QUOTES.has(doc.vendor?.id ?? '');
    /** Whether `text` holds an odd number of `"`, not counting one after a `\`: it leaves one open, or closes the one it starts in. */
    const opens = (text: string): boolean => text.replace(/\\./g, '').split('"').length % 2 === 0;
    for (const at of open) {
      const node = this.#nodes[at];
      const scope = scopes[at];
      if (!node || !scope) continue;
      const id = node.id;
      const continues = id.endsWith('\\');
      const quoted = runsOn && !continues && !scope.continued && opens(id);
      // most statements with a `"` close it: their secrets are not read here
      if (node.lastLine === undefined && !continues && !quoted) continue;
      const last = lineSecrets(id, idContextOf(scope)).spans.at(-1);
      if (!last) continue;
      const mark = (line: number): void => {
        this.#running[line] = { ...scope, whole: true, continued: true };
        for (const on of byLine[line] ?? NO_NODES) {
          const place = this.#at?.get(on);
          const own = place === undefined ? undefined : scopes[place];
          if (place !== undefined && own) scopes[place] = { ...own, snmp: own.snmp || scope.snmp, nested: own.nested || scope.nested, whole: true, continued: true };
        }
      };
      let line = node.loc.startLine;
      while (++line <= (node.lastLine ?? 0)) mark(line);
      if (last.end < id.length - 1) continue;
      if (continues) mark(line);
      else if (quoted) {
        // a deactivated statement has no place in the tree: its section is the one it was written in
        const section = doc.enclosing(node) ?? inactiveSectionOf(node) ?? node;
        const sectionLine = lexicalParentLineOf(node) ?? section.loc.startLine;
        for (let text; (text = this.source(line) ?? byLine[line]?.[0]?.rawText) !== undefined || line < byLine.length; line++) {
          const closes = opens(text ?? '');
          if (byLine[line]?.some((on) => {
            const parents = doc.ancestors(on);
            const header = lexicalParentLineOf(on);
            return parents !== undefined && !parents.includes(section) &&
              header !== sectionLine && !parents.some((parent) => lexicalParentLineOf(parent) === sectionLine) &&
              (!closes || header !== undefined || doc.enclosing(on));
          })) break;
          mark(line);
          if (closes) break;
        }
      }
    }
  }

  /** Where `node` stands in the walk; undefined for a node that is neither in the tree nor deactivated. @internal */
  placeOf(node: ConfigNode): number | undefined {
    if (!this.#at) this.#walk();
    return this.#at?.get(node);
  }

  /** The scope of `node` in the walk; undefined for a node that is neither in the tree nor deactivated. @internal */
  scopeOf(node: ConfigNode): IndexScope | undefined {
    const at = this.placeOf(node);
    return at === undefined ? undefined : this.#scopes[at];
  }

  /**
   * Every node of the walk, in its order: the tree in document order, a node before the nodes below it,
   * then the deactivated statements likewise.
   * @internal
   */
  get nodes(): readonly ConfigNode[] {
    if (!this.#at) this.#walk();
    return this.#nodes;
  }

  /** The nodes that start on the line with the `loc` number `line`, deactivated statements after the tree's. @internal */
  nodesOn(line: number): readonly ConfigNode[] {
    if (!this.#at) this.#walk();
    return this.#byLine[line] ?? NO_NODES;
  }

  /**
   * The context of a line, by its `loc` number: in an SNMP section when any node that starts on it is,
   * nested when any is, all part of another secret's value as `isWholeLine` reads it (so it masks what
   * each of them masks). A line inside a secret value that a line above opened and that runs over lines
   * (quoted over lines, continued after a `\` that ends a line, XML element text on lines of its own) is
   * read in the context of the statement that opened it and whole, also when no statement starts on it.
   * `{}` for any other line no node starts on.
   */
  lineContext(line: number): SecretLineContext {
    let context = this.#lineContexts.get(line);
    if (context) return context;
    const nodes = this.nodesOn(line); // completes the walk that records running values
    const running = this.#running[line];
    const single = !running && nodes.length === 1 ? nodes[0] : undefined;
    if (single) {
      const scope = this.scopeOf(single);
      context = scope ? contextOf(scope) : { nested: false };
      if (scope?.continued || scope?.whole) context.whole = true;
      if (scope?.classicSrosAuth) keepClassicSrosAuth(context, scope.classicSrosAuth.raw);
    } else if (!running && nodes.length === 0) {
      context = {};
    } else {
      const scopes = nodes.map((node) => this.scopeOf(node));
      if (running) scopes.push(running);
      const snmp = scopes.some((scope) => scope?.snmp === true);
      context = { ...(snmp ? { snmp: true } : {}), nested: scopes.some((scope) => scope?.nested === true), ...(isWholeLine(scopes) ? { whole: true } : {}) };
    }
    const marker = context.whole ? this.#deactivations?.get(line)?.marker : undefined;
    const source = marker ? this.source(line) : undefined;
    if (marker && source !== undefined) keepDeactivationMarker(context, source, marker);
    const openers = (this.#xmlOpeners ??= this.#readXmlOpeners() ?? false);
    const opener = openers && openers.get(line);
    if (opener) keepXmlPasswordOpener(context, opener);
    Object.freeze(context);
    this.#lineContexts.set(line, context);
    return context;
  }

  /** The password row where raw payload first starts. Continuation lines retain their existing masks. */
  #readXmlOpeners(): Map<number, XmlPasswordOpener> | undefined {
    const { text, startLine } = this.doc;
    if (text === undefined) return undefined;
    const ranges = xmlPasswordBodyRangesOf(this.doc);
    if (!ranges?.length) return undefined;
    const starts = this.#sourceStarts(text);
    let at = 0;
    let openers: Map<number, XmlPasswordOpener> | undefined;
    for (const range of ranges) {
      let next = starts[at + 1];
      while (next !== undefined && next <= range.start) {
        at++;
        next = starts[at + 1];
      }
      const line = startLine + at;
      const source = this.source(line);
      const start = starts[at];
      if (source === undefined || start === undefined) continue;
      const opener = xmlPasswordOpener(source, range.start - start, Math.min(range.end - start, source.length));
      if (opener) (openers ??= new Map()).set(line, opener);
    }
    return openers;
  }

  #sourceStarts(text: string): readonly number[] {
    if (!this.#starts) {
      const starts = [0];
      for (let at = text.indexOf('\n'); at >= 0; at = text.indexOf('\n', at + 1)) starts.push(at + 1);
      this.#starts = starts;
    }
    return this.#starts;
  }

  /**
   * The source line with the `loc` number `line`, as `ConfigDocument.lines()` splits the text (at `\n`,
   * without a `\r` before it). The document owns the cache. Returns undefined without text or past its end.
   * @internal
   */
  source(line: number): string | undefined {
    return this.doc.lines()[line - this.doc.startLine];
  }

  /** The secret spans of the source line `line` (a `loc` number), in its context; `[]` without the text. Frozen, with each span. */
  lineSpans(line: number): readonly SecretSpan[] {
    let spans = this.#spanCache.get(line);
    if (spans) return spans;
    const text = this.source(line);
    if (text === undefined) spans = NO_SPANS;
    else {
      // shared by every reader of the line: no reader may change them
      const read = lineSecrets(text, this.lineContext(line));
      for (const span of read.spans) Object.freeze(span);
      spans = Object.freeze(read.spans);
      if (read.xmlOpener) {
        const { inherited } = read.xmlOpener;
        for (const span of inherited) Object.freeze(span);
        (this.#xmlInheritedSpans ??= new Map()).set(line, Object.freeze(inherited));
      }
    }
    this.#spanCache.set(line, spans);
    return spans;
  }

  /** Spans used to collect pieces for rule results, before parser-local XML masks are added. @internal */
  inheritedLineSpans(line: number): readonly SecretSpan[] {
    const spans = this.lineSpans(line);
    return this.#xmlInheritedSpans?.get(line) ?? spans;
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
