// packages/core/src/engine/secrets/results.ts
//
// Rule results: masking the message and remediation of a result by the secrets of its lines.

import type { RuleResult } from '../../types/IRule';
import type { ConfigNode } from '../../types/ConfigNode';
import { type SecretLineContext, lineSecrets } from './spans';
import { type NodeScope, contextOf, idContextOf, isXmlText, walkSecretScopes } from './contexts';
import { maskAnywhere, maskMessage, maskPieces, maskSecretText, maskTextOf, spanPieces } from './project';

/** Unmasked messages of masked results, for suppression matching only (never printed). */
const unmaskedMessages = new WeakMap<RuleResult, string>();

/**
 * The message a result had before masking. Suppressions match on it, so a
 * suppression written against a message keeps working.
 * @internal
 */
export const unmaskedMessageOf = (result: RuleResult): string => unmaskedMessages.get(result) ?? result.message;

/**
 * Masks the results of one run. Each result is masked by the secret values
 * of the lines it reports on: the node the rule checked, the nodes that
 * start on the result's line and its node id. Built once per run; the AST is
 * walked on first use.
 * @internal
 */
export class ResultMasker {
  private scopes: WeakMap<ConfigNode, NodeScope> | undefined;
  private byLine: Map<number, ConfigNode[]> | undefined;
  private readonly piecesByNode = new WeakMap<ConfigNode, ReadonlySet<string>>();
  /** A node's id masked as `maskSecretText` masks it, worked out with its pieces. */
  private readonly maskedIds = new WeakMap<ConfigNode, string>();
  /** Secret words of a section's descendants. */
  private readonly piecesBelow = new WeakMap<ConfigNode, ReadonlySet<string>>();

  constructor(private readonly nodes: readonly ConfigNode[]) {}

  /** Records every node's scope, and the nodes that start on each line. */
  private index(): void {
    const scopes = new WeakMap<ConfigNode, NodeScope>();
    const byLine = new Map<number, ConfigNode[]>();
    walkSecretScopes(this.nodes, (node, scope) => {
      scopes.set(node, scope);
      if (node.type !== 'virtual_root' && node.loc) {
        const at = byLine.get(node.loc.startLine);
        if (at) at.push(node);
        else byLine.set(node.loc.startLine, [node]);
      }
    });
    this.scopes = scopes;
    this.byLine = byLine;
  }

  private scopeOf(node: ConfigNode): NodeScope | undefined {
    if (!this.scopes) this.index();
    return this.scopes?.get(node);
  }

  private nodesOnLine(line: number): readonly ConfigNode[] {
    if (!this.byLine) this.index();
    return this.byLine?.get(line) ?? [];
  }

  /** Secret words of a source line in a context, by line: the nodes cut from one line share it. */
  private readonly piecesByLine = new Map<string, readonly string[]>();

  private linePieces(line: string, context: SecretLineContext, whole: boolean): readonly string[] {
    const key = `${context.snmp === true ? 1 : 0}${context.nested === true ? 1 : 0}${whole ? 1 : 0}${line}`;
    let pieces = this.piecesByLine.get(key);
    if (!pieces) {
      const secrets = lineSecrets(line, context, false, whole);
      pieces = spanPieces(line, secrets.spans, secrets.whole);
      this.piecesByLine.set(key, pieces);
    }
    return pieces;
  }

  /** Secret words of a node's own line (its id and raw text). */
  private piecesOf(node: ConfigNode): ReadonlySet<string> {
    const cached = this.piecesByNode.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    const scope = this.scopeOf(node);
    if (node.type !== 'virtual_root') {
      const id = lineSecrets(node.id, idContextOf(scope));
      for (const p of spanPieces(node.id, id.spans, id.whole)) pieces.add(p);
      this.maskedIds.set(node, maskTextOf(node.id, id));
      const raw = node.rawText;
      if (raw.trim() !== node.id && !isXmlText(raw)) {
        // the node's source lines in their own context: a default community name on them stays shown
        const context = contextOf(scope);
        const whole = scope?.whole === true;
        for (const line of raw.split('\n')) for (const p of this.linePieces(line, context, whole)) pieces.add(p);
      }
    }
    this.piecesByNode.set(node, pieces);
    return pieces;
  }

  /** Secret words of every line below a section. */
  private descendantPieces(node: ConfigNode): ReadonlySet<string> {
    const cached = this.piecesBelow.get(node);
    if (cached) return cached;
    const pieces = new Set<string>();
    for (const child of node.children) {
      for (const p of this.piecesOf(child)) pieces.add(p);
      if (child.children.length > 0) for (const p of this.descendantPieces(child)) pieces.add(p);
    }
    this.piecesBelow.set(node, pieces);
    return pieces;
  }

  /** `node.id` as `maskSecretText` masks it, then its secret words. */
  private maskedIdOf(node: ConfigNode): string {
    const pieces = this.piecesOf(node);
    const id = this.maskedIds.get(node) ?? maskSecretText(node.id, contextOf(this.scopeOf(node)));
    return maskPieces(id, pieces);
  }

  /** Masks text of the engine's logs about `node` (its id, an error's message and stack). */
  maskForNode(node: ConfigNode, text: string): string {
    if (text === node.id) return this.maskedIdOf(node);
    const context = contextOf(this.scopeOf(node));
    return maskAnywhere(maskMessage(maskSecretText(text, context), this.piecesOf(node)));
  }

  /** `result` (produced by checking `node`) with its message, nodeId and remediation masked; a new object when anything changed. */
  mask(result: RuleResult, node: ConfigNode): RuleResult {
    let pieces: Set<string> | undefined;
    const add = (more: ReadonlySet<string>): void => {
      if (more.size === 0) return;
      pieces ??= new Set();
      for (const p of more) pieces.add(p);
    };
    add(this.piecesOf(node));
    /** The node whose id is the result's nodeId. */
    let idNode: ConfigNode | undefined = result.nodeId === node.id ? node : undefined;
    const line = result.loc?.startLine;
    if (line !== undefined && line !== node.loc?.startLine) {
      for (const other of this.nodesOnLine(line)) {
        add(this.piecesOf(other));
        if (!idNode && other.id === result.nodeId) idNode = other;
      }
    }
    let ownId: string | undefined;
    if (!idNode && typeof result.nodeId === 'string') {
      const own = lineSecrets(result.nodeId, contextOf(this.scopeOf(node)));
      ownId = maskTextOf(result.nodeId, own);
      add(new Set(spanPieces(result.nodeId, own.spans, own.whole)));
    }
    const all: ReadonlySet<string> = pieces ?? new Set();
    // A rule that judges a section may quote a value from a line below it ("community "public" is a default")
    const below = node.type !== 'virtual_root' && node.children.length > 0 ? node : undefined;
    const text = (value: string): string =>
      maskAnywhere(maskMessage(value, all, below && /["']/.test(value) ? this.descendantPieces(below) : undefined));
    const message = typeof result.message === 'string' ? text(result.message) : result.message;
    const nodeId =
      typeof result.nodeId !== 'string'
        ? result.nodeId
        : maskPieces(idNode ? (this.maskedIds.get(idNode) ?? maskSecretText(idNode.id, contextOf(this.scopeOf(idNode)))) : (ownId ?? ''), all);
    const remediation =
      typeof result.remediation !== 'string' ? result.remediation : result.remediation === result.message ? message : text(result.remediation);
    if (message === result.message && nodeId === result.nodeId && remediation === result.remediation) return result;
    const masked: RuleResult = { ...result, message, nodeId };
    if (remediation !== undefined) masked.remediation = remediation;
    if (message !== result.message) unmaskedMessages.set(masked, unmaskedMessageOf(result));
    return masked;
  }
}

/** A thrown value as text, each of its strings masked (an object is written as JSON). */
const stringify = (value: unknown, mask: (text: string) => string): string => {
  if (typeof value === 'string') return value;
  try {
    const json = JSON.stringify(value, (_key, v: unknown) => (typeof v === 'string' ? mask(v) : v));
    if (typeof json === 'string') return json;
  } catch {
    // a cycle or a throwing toJSON: fall back to String()
  }
  try {
    return String(value);
  } catch {
    return '[unprintable value]';
  }
};

/**
 * An error with its message and stack masked, for engine logs. A thrown
 * value that is not an `Error` (an object, a string) is turned into text and
 * masked; `null` and `undefined` are passed on as they are.
 */
export const maskError = (error: unknown, mask: (text: string) => string): unknown => {
  if (error === null || error === undefined) return error;
  if (!(error instanceof Error)) return mask(stringify(error, mask));
  const copy = new Error(mask(error.message));
  copy.name = error.name;
  if (error.stack !== undefined) copy.stack = mask(error.stack);
  return copy;
};
